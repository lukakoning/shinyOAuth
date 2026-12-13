# This file contains helpers for DPoP proof creation, nonce challenges, and
# DPoP-aware request retries
# DPoP ties a token to a client key so a stolen token is harder to replay
# Used for creating DPoP proofs, handling DPoP nonce challenges, and retrying
# requests that need a fresh proof

# 1 DPoP helpers ---------------------------------------------------------------

## 1.1 Client and proof helpers ------------------------------------------------

#' Internal DPoP helpers
#'
#' Used when a client has configured DPoP proof-of-possession support.
#'
#' @param client OAuth client to inspect.
#' @return `TRUE` when the client has a configured DPoP private key; otherwise
#'   `FALSE`.
#' @keywords internal
#' @noRd
client_has_dpop <- function(client) {
  S7::check_is_S7(client, class = OAuthClient)
  !is.null(client@dpop_private_key)
}

# Cache DPoP nonces per issuer, endpoint path, request class, and client key.
# An origin can host independent tenants and resource protection spaces; reuse
# is conservatively limited to the same endpoint. Resource paths can have
# high cardinality, so they must not evict authorization-server nonces.
dpop_nonce_cache <- cachem::cache_mem(max_age = 300, max_n = 256, evict = "lru")
# RFC 9449 section 8.2 gives token nonces no time limit. Bound storage by
# client/key/endpoint count, independently of access token lifetime.
dpop_token_nonce_cache <- cachem::cache_mem(max_n = 4096, evict = "lru")

# Order parent writes and worker dispatches independently of wall clocks.
dpop_nonce_sequence <- new.env(parent = emptyenv())
dpop_nonce_sequence[["next"]] <- 0

#' Snapshot the token endpoint nonce for a single background operation
#'
#' Carry only the nonce scoped to this endpoint, client and proof key. The
#' worker records changes in the private environment attached to its copy.
#' @param client Client to dispatch.
#' @param token Optional token being refreshed.
#' @return A private environment, or NULL for clients without DPoP.
#' @keywords internal
#' @noRd
dpop_worker_nonce <- function(client, token = NULL) {
  if (!client_has_dpop(client)) {
    return(NULL)
  }
  url <- resolve_provider_endpoint_url(
    client@provider,
    "token_endpoint",
    prefer_mtls = client_uses_mtls_endpoint(client, token = token)
  )
  key <- dpop_nonce_cache_key(client, url, "token")
  if (!is_valid_string(key)) {
    return(NULL)
  }
  state <- new.env(parent = emptyenv())
  state[["key"]] <- key
  state[["nonce"]] <- dpop_token_nonce_cache[["get"]](key, missing = NULL)[[
    "nonce"
  ]]
  dpop_nonce_sequence[["next"]] <- dpop_nonce_sequence[["next"]] + 1
  state[["order"]] <- dpop_nonce_sequence[["next"]]
  state
}

#' Merge a token nonce observed by an async worker
#'
#' An earlier dispatch cannot overwrite a newer response already applied.
#' @param state Optional nonce state returned by the worker.
#' @return Invisibly returns NULL.
#' @keywords internal
#' @noRd
merge_dpop_worker_nonce <- function(state) {
  if (isTRUE(state[["updated"]])) {
    key <- state[["key"]]
    entry <- dpop_token_nonce_cache[["get"]](key, missing = NULL)
    if (state[["order"]] > (entry[["order"]] %||% 0)) {
      dpop_token_nonce_cache[["set"]](
        key,
        list(
          nonce = state[["nonce"]],
          order = state[["order"]]
        )
      )
    }
  }
  invisible(NULL)
}

#' Resolve the local DPoP nonce resource limit
#'
#' RFC 9449 specifies nonce syntax but no maximum length. Operators can raise
#' this implementation limit for their provider without unbounded cache growth.
#' @return Maximum nonce length in bytes.
#' @keywords internal
#' @noRd
dpop_nonce_max_bytes <- function() {
  limit <- getOption("shinyOAuth.dpop_nonce_max_bytes", 4096L)
  if (
    !is.numeric(limit) ||
      length(limit) != 1L ||
      !is.finite(limit) ||
      limit < 1 ||
      limit > 65536 ||
      limit != floor(limit)
  ) {
    err_config(
      "shinyOAuth.dpop_nonce_max_bytes must be an integer from 1 to 65536"
    )
  }
  as.integer(limit)
}

#' Normalize a DPoP nonce value
#'
#' Used when DPoP nonces are read from headers, caches, or caller input.
#' RFC 9449 reuses the OAuth `scope-token` syntax (`1*NQCHAR`), so valid
#' values are ASCII visible characters excluding space, `"`, and `\\`.
#'
#' @param nonce Candidate DPoP nonce value.
#' @return A validated scalar nonce string, or `NA_character_` when invalid.
#' @keywords internal
#' @noRd
normalize_dpop_nonce <- function(nonce) {
  if (!is.character(nonce) || length(nonce) != 1L || is.na(nonce)) {
    return(NA_character_)
  }

  nonce <- as.character(nonce[[1]])
  if (!nzchar(nonce) || nchar(nonce, type = "bytes") > dpop_nonce_max_bytes()) {
    return(NA_character_)
  }

  chars <- utf8ToInt(enc2utf8(nonce))
  if (!length(chars)) {
    return(NA_character_)
  }

  valid_chars <-
    chars == 0x21L |
    (chars >= 0x23L & chars <= 0x5BL) |
    (chars >= 0x5DL & chars <= 0x7EL)

  if (!all(valid_chars)) {
    return(NA_character_)
  }

  nonce
}

#' Build a DPoP nonce cache key
#'
#' Used when DPoP nonces are memoized between requests.
#'
#' @param client OAuth client carrying DPoP configuration.
#' @param url Request URL whose issuing server scopes the cached nonce.
#' @param request_kind Whether the nonce belongs to token-endpoint requests or
#'   protected-resource requests.
#' @return Cache key string, or `NA_character_` when no usable key can be
#'   derived.
#' @keywords internal
#' @noRd
dpop_nonce_cache_key <- function(
  client,
  url,
  request_kind = c("token", "resource")
) {
  if (
    !S7::S7_inherits(client, class = OAuthClient) || !client_has_dpop(client)
  ) {
    return(NA_character_)
  }
  if (!is_valid_string(url)) {
    return(NA_character_)
  }

  request_kind <- match.arg(request_kind)

  server_uri <- try(dpop_target_uri(url), silent = TRUE)
  if (inherits(server_uri, "try-error") || !is_valid_string(server_uri)) {
    return(NA_character_)
  }

  client_id_key <- string_digest(client@client_id, key = NULL)
  dpop_jkt <- try(client_dpop_jkt(client), silent = TRUE)
  if (!is_valid_string(client_id_key) || inherits(dpop_jkt, "try-error")) {
    return(NA_character_)
  }
  if (!is_valid_string(dpop_jkt)) {
    return(NA_character_)
  }

  cache_input <- paste(
    server_uri,
    client@provider@issuer,
    paste(sort(unique(client@resource)), collapse = " "),
    request_kind,
    client_id_key,
    dpop_jkt,
    sep = "::"
  )
  digest <- try(openssl::sha256(charToRaw(cache_input)), silent = TRUE)
  if (inherits(digest, "try-error")) {
    return(NA_character_)
  }

  paste0(sprintf("%02x", as.integer(digest)), collapse = "")
}

#' Read a cached DPoP nonce
#'
#' Used before building a DPoP proof when the caller did not supply a nonce.
#'
#' @param client OAuth client carrying DPoP configuration.
#' @param url Request URL whose issuing server scopes the cached nonce.
#' @param request_kind Whether the nonce belongs to token-endpoint requests or
#'   protected-resource requests.
#' @return Cached nonce string, or `NULL` when no usable cached nonce exists.
#' @keywords internal
#' @noRd
dpop_nonce_cache_get <- function(
  client,
  url,
  request_kind = c("token", "resource")
) {
  request_kind <- match.arg(request_kind)
  cache <- if (request_kind == "token") {
    dpop_token_nonce_cache
  } else {
    dpop_nonce_cache
  }
  cache_key <- dpop_nonce_cache_key(client, url, request_kind = request_kind)
  if (!is_valid_string(cache_key)) {
    return(NULL)
  }
  worker <- attr(client, "shinyOAuth.dpop_nonce", exact = TRUE)
  entry <- if (identical(worker[["key"]], cache_key)) {
    worker
  } else {
    cache[["get"]](cache_key, missing = NULL)
  }
  nonce <- normalize_dpop_nonce(entry[["nonce"]])
  if (!is_valid_string(nonce)) {
    return(NULL)
  }

  nonce
}

#' Store a DPoP nonce in the cache
#'
#' Used after a DPoP-protected response provides a fresh nonce.
#'
#' @param client OAuth client carrying DPoP configuration.
#' @param url Request URL whose issuing server scopes the cached nonce.
#' @param request_kind Whether the nonce belongs to token-endpoint requests or
#'   protected-resource requests.
#' @param nonce DPoP nonce to cache.
#' @return Invisibly returns `nonce`.
#' @keywords internal
#' @noRd
dpop_nonce_cache_set <- function(
  client,
  url,
  nonce,
  request_kind = c("token", "resource")
) {
  request_kind <- match.arg(request_kind)
  cache <- if (request_kind == "token") {
    dpop_token_nonce_cache
  } else {
    dpop_nonce_cache
  }
  cache_key <- dpop_nonce_cache_key(client, url, request_kind = request_kind)
  nonce <- normalize_dpop_nonce(nonce)
  if (!(is_valid_string(cache_key) && is_valid_string(nonce))) {
    return(invisible(nonce))
  }

  worker <- attr(client, "shinyOAuth.dpop_nonce", exact = TRUE)
  if (identical(worker[["key"]], cache_key)) {
    worker[["nonce"]] <- nonce
    worker[["updated"]] <- TRUE
  } else {
    dpop_nonce_sequence[["next"]] <- dpop_nonce_sequence[["next"]] + 1
    cache[["set"]](
      cache_key,
      list(
        nonce = nonce,
        order = dpop_nonce_sequence[["next"]]
      )
    )
  }
  invisible(nonce)
}

#' Detect a DPoP token type
#'
#' Used after token responses are parsed.
#'
#' @param token_type Token type value returned by the provider.
#' @return `TRUE` when `token_type` denotes a DPoP-bound access token;
#'   otherwise `FALSE`.
#' @keywords internal
#' @noRd
is_dpop_token_type <- function(token_type) {
  if (!is.character(token_type) || length(token_type) != 1L) {
    return(FALSE)
  }
  identical(tolower(token_type[[1]] %||% ""), "dpop")
}

#' Resolve the configured DPoP private key
#'
#' Used before DPoP proofs are signed.
#'
#' @param client OAuth client carrying DPoP configuration.
#' @return Normalized private key object.
#' @keywords internal
#' @noRd
resolve_dpop_private_key <- function(client) {
  S7::check_is_S7(client, class = OAuthClient)

  if (!client_has_dpop(client)) {
    err_config("OAuthClient dpop_private_key is not configured")
  }

  normalize_private_key_input(
    client@dpop_private_key,
    arg_name = "dpop_private_key"
  )
}

#' Compute the configured DPoP JWK thumbprint
#'
#' Used when DPoP-bound tokens must be rebound to the locally configured
#' private key.
#'
#' @param client OAuth client carrying DPoP configuration.
#' @return Base64url-encoded RFC 7638 thumbprint string.
#' @keywords internal
#' @noRd
client_dpop_jkt <- function(client) {
  S7::check_is_S7(client, class = OAuthClient)

  compute_jwk_thumbprint(
    dpop_public_jwk(resolve_dpop_private_key(client))
  )
}

#' Extract cnf.jkt from a token-like input
#'
#' Used when DPoP-bound access tokens must be rebound to a local key.
#'
#' @param token Optional [OAuthToken] object or raw access-token string.
#' @param access_token Optional raw access-token string.
#' @param cnf Optional explicit cnf claim data.
#' @return `cnf[["jkt"]]` as a scalar string, or `NA_character_` when absent.
#' @keywords internal
#' @noRd
token_cnf_jkt <- function(token = NULL, access_token = NULL, cnf = NULL) {
  if (S7::S7_inherits(token, class = OAuthToken)) {
    cnf <- token@cnf
    access_token <- token@access_token
  } else if (is_valid_string(token)) {
    access_token <- token
  }

  cnf <- resolve_token_cnf(
    cnf = cnf,
    access_token = access_token
  )
  dpop_jkt <- cnf[["jkt"]] %||% NA_character_
  if (!is_valid_string(dpop_jkt)) {
    return(NA_character_)
  }

  dpop_jkt
}

#' Detect whether DPoP cnf.jkt was observable on a token surface
#'
#' Used to defer a required binding observation until introspection when no
#' actual `cnf[["jkt"]]` has been supplied by a configured token surface.
#'
#' @param access_token Optional raw access-token string.
#' @param cnf Optional explicit cnf claim data.
#' @param introspection_result Optional introspection payload.
#' @return `TRUE` when token confirmation data was observable; otherwise
#'   `FALSE`.
#' @keywords internal
#' @noRd
token_dpop_cnf_observable <- function(
  access_token = NULL,
  cnf = NULL,
  introspection_result = NULL
) {
  resolved <- resolve_token_cnf(cnf, access_token, introspection_result)
  is_valid_string(resolved[["jkt"]])
}

#' Require observable DPoP cnf.jkt in strict mode
#'
#' Used only when `dpop_require_observed_cnf = TRUE`. Token type enforcement
#' is independent of the access token's internal representation.
#'
#' @param oauth_client Optional [OAuthClient] expected to own the DPoP key.
#' @param token Optional [OAuthToken] object.
#' @param access_token Optional raw access-token string.
#' @param cnf Optional explicit cnf claim data.
#' @param introspection_result Optional introspection payload.
#' @param error_context Whether failures should raise input or token errors.
#' @param phase Optional token-processing phase for token errors.
#' @return Invisibly returns `TRUE` on success.
#' @keywords internal
#' @noRd
validate_observed_dpop_cnf_required <- function(
  oauth_client,
  token = NULL,
  access_token = NULL,
  token_type = NULL,
  cnf = NULL,
  introspection_result = NULL,
  error_context = c("input", "token"),
  phase = NULL
) {
  error_context <- match.arg(error_context)

  if (S7::S7_inherits(token, class = OAuthToken)) {
    cnf <- token@cnf
    access_token <- token@access_token
    if (is_valid_string(token@token_type)) {
      token_type <- token@token_type
    }
  }

  if (!S7::S7_inherits(oauth_client, class = OAuthClient)) {
    return(invisible(TRUE))
  }

  require_observed_cnf <- isTRUE(oauth_client@dpop_require_observed_cnf)
  if (!require_observed_cnf) {
    return(invisible(TRUE))
  }
  if (
    require_observed_cnf && !is_dpop_token_type(token_type %||% NA_character_)
  ) {
    return(invisible(TRUE))
  }

  fail <- switch(
    error_context,
    input = function(message) err_input(message),
    token = function(message) {
      err_token(message, context = compact_list(list(phase = phase)))
    }
  )

  if (
    !token_dpop_cnf_observable(
      access_token = access_token,
      cnf = cnf,
      introspection_result = introspection_result
    )
  ) {
    if (require_observed_cnf) {
      fail(c(
        "x" = "Expected observable token cnf.jkt for a DPoP access token",
        "i" = paste(
          "dpop_require_observed_cnf = TRUE rejects DPoP access tokens",
          "unless cnf.jkt is visible in the token or introspection response."
        )
      ))
    }
    return(invisible(TRUE))
  }

  validate_token_cnf_consistency(
    access_token = access_token,
    cnf = cnf,
    introspection_result = introspection_result,
    error_context = error_context,
    phase = phase
  )

  resolved_cnf <- resolve_token_cnf(
    cnf = cnf,
    access_token = access_token,
    introspection_result = introspection_result
  )
  if (is_valid_string(resolved_cnf[["jkt"]] %||% NA_character_)) {
    return(invisible(TRUE))
  }

  fail(c(
    "x" = "Expected observable token cnf.jkt for a strict DPoP access token",
    "i" = paste(
      "dpop_require_observed_cnf = TRUE requires a local cnf.jkt binding",
      "from a configured token surface."
    )
  ))
}

#' Validate DPoP-bound token binding against the configured key
#'
#' Used after token responses are parsed and before outbound DPoP proofs are
#' attached so mismatched local keys fail closed instead of relying on a later
#' server rejection.
#'
#' @param oauth_client Optional [OAuthClient] expected to own the DPoP key.
#' @param token Optional [OAuthToken] object or raw access-token string.
#' @param access_token Optional raw access-token string.
#' @param cnf Optional explicit cnf claim data.
#' @param error_context Whether binding failures should raise input or token
#'   errors.
#' @param phase Optional token-processing phase for token errors.
#' @return Invisibly returns `TRUE` on success. Otherwise this function raises
#'   an input or token error.
#' @keywords internal
#' @noRd
validate_token_dpop_binding <- function(
  oauth_client,
  token = NULL,
  access_token = NULL,
  cnf = NULL,
  error_context = c("input", "token"),
  phase = NULL
) {
  error_context <- match.arg(error_context)

  validate_token_cnf_consistency(
    token = token,
    access_token = access_token,
    cnf = cnf,
    error_context = error_context,
    phase = phase
  )

  expected_jkt <- token_cnf_jkt(
    token = token,
    access_token = access_token,
    cnf = cnf
  )
  if (!is_valid_string(expected_jkt)) {
    return(invisible(TRUE))
  }

  fail <- switch(
    error_context,
    input = function(message) err_input(message),
    token = function(message) {
      err_token(message, context = compact_list(list(phase = phase)))
    }
  )

  if (!S7::S7_inherits(oauth_client, class = OAuthClient)) {
    fail(
      "oauth_client must be an OAuthClient when using DPoP-bound access tokens"
    )
  }

  if (!client_has_dpop(oauth_client)) {
    fail(
      paste(
        "oauth_client with dpop_private_key is required when token cnf.jkt",
        "binds the access token"
      )
    )
  }

  actual_jkt <- client_dpop_jkt(oauth_client)
  if (!identical(actual_jkt, expected_jkt)) {
    fail(
      "oauth_client dpop_private_key does not match token cnf.jkt thumbprint"
    )
  }

  invisible(TRUE)
}

#' Resolve the DPoP signing algorithm
#'
#' Used by DPoP proof builders.
#'
#' @param client OAuth client carrying DPoP configuration.
#' @return Resolved JOSE algorithm string.
#' @keywords internal
#' @noRd
resolve_dpop_alg <- function(client) {
  S7::check_is_S7(client, class = OAuthClient)

  alg_cfg <- client@dpop_signing_alg %||% NA_character_
  if (!is.character(alg_cfg) || length(alg_cfg) != 1L) {
    alg_cfg <- NA_character_
  }
  alg <- canonicalize_jws_alg(alg_cfg)
  if (nzchar(alg)) {
    return(alg)
  }

  choose_default_alg_for_private_key(resolve_dpop_private_key(client))
}

#' Build the public JWK used in a DPoP proof header
#'
#' Used when constructing a DPoP proof JWT header.
#'
#' @param key Private key used for DPoP signing.
#' @return Public JWK list suitable for the DPoP header.
#' @keywords internal
#' @noRd
dpop_public_jwk <- function(key) {
  private_key_public_jwk(key, arg_name = "dpop_private_key")
}

# Export only public members, including OKP keys unsupported by jose's exporter.
# Share this representation with assertion/JAR policy binding so the signed
# transaction binds the same key that is used for outbound signatures.
private_key_public_jwk <- function(key, arg_name = "private key") {
  pub <- try(openssl::read_pubkey(openssl::write_pem(key)), silent = TRUE)
  if (inherits(pub, "try-error")) {
    err_config(paste0("Failed to derive public key from ", arg_name))
  }
  if (inherits(pub, "ed25519")) {
    public_bytes <- as.list(pub)[["data"]]
    if (!is.raw(public_bytes) || length(public_bytes) != 32L) {
      err_config("Invalid Ed25519 public key")
    }
    return(canonicalize_local_public_jwk(list(
      kty = "OKP",
      crv = "Ed25519",
      x = base64url_encode(public_bytes)
    )))
  }

  jwk_json <- try(jose::jwk_write(pub), silent = TRUE)
  if (inherits(jwk_json, "try-error")) {
    err_config("Failed to serialize public key as JWK")
  }

  jwk <- try(
    jsonlite::parse_json(jwk_json, simplifyVector = FALSE),
    silent = TRUE
  )
  if (inherits(jwk, "try-error") || !is.list(jwk)) {
    err_parse("Failed to parse serialized public JWK")
  }

  private_members <- intersect(
    names(jwk),
    c("d", "p", "q", "dp", "dq", "qi", "oth", "k")
  )
  if (length(private_members) > 0L) {
    err_config(
      "Serialized public JWK unexpectedly contained private key material"
    )
  }

  canonicalize_local_public_jwk(jwk)
}

#' Normalize a DPoP target URI
#'
#' Used when DPoP proof claims are assembled.
#'
#' @param url Request URL to normalize.
#' @return Absolute URL string without query string or fragment, normalized for
#'   scheme/host case, default HTTP(S) ports, and literal dot path segments.
#' @keywords internal
#' @noRd
dpop_target_uri <- function(url) {
  if (!is_valid_string(url)) {
    err_input("DPoP target URL must be a non-empty string")
  }
  url <- normalize_dpop_request_url(url)

  parsed <- try(httr2::url_parse(url), silent = TRUE)
  if (inherits(parsed, "try-error")) {
    err_input("Failed to parse DPoP target URL")
  }

  parsed[["query"]] <- NULL
  parsed[["fragment"]] <- NULL
  parsed[["scheme"]] <- tolower(parsed[["scheme"]] %||% "")
  parsed[["hostname"]] <- tolower(
    parsed[["hostname"]] %||% ""
  )

  port <- as.character(parsed[["port"]] %||% "")
  if (
    identical(parsed[["scheme"]], "https") &&
      identical(port, "443")
  ) {
    parsed[["port"]] <- NULL
  }
  if (identical(parsed[["scheme"]], "http") && identical(port, "80")) {
    parsed[["port"]] <- NULL
  }

  # url_parse() decodes the path, and url_build() can turn an escaped reserved
  # delimiter into a literal one. Retain the wire path for RFC 9449 binding.
  hostname <- parsed[["hostname"]]
  if (grepl(":", hostname, fixed = TRUE) && !startsWith(hostname, "[")) {
    hostname <- paste0("[", hostname, "]")
  }
  port <- parsed[["port"]]
  paste0(
    parsed[["scheme"]],
    "://",
    hostname,
    if (!is.null(port) && nzchar(port)) paste0(":", port) else "",
    url_raw_path(url)
  )
}

#' Normalize a DPoP request path for proof construction and transport
#'
#' Used before proof construction and transport so the proof binds to the same
#' path even when curl's path_as_is option is enabled. Applies RFC 3986 section
#' 5.2.4 to the escaped absolute path without decoding percent-encoded segments
#' or changing the query or fragment. Unicode DNS hosts are converted to ASCII
#' A-labels and non-ASCII path characters are percent-encoded as UTF-8 (RFC 3987
#' section 3.1) before signing and transport.
#'
#' @param url Validated absolute request URL.
#' @return Request URL with literal dot segments removed and a URI-encoded path.
#' @keywords internal
#' @noRd
normalize_dpop_request_url <- function(url) {
  parsed <- httr2::url_parse(url)
  host <- text_force_utf8(parsed[["hostname"]])
  if (!is.null(host) && any(utf8ToInt(host) > 127L)) {
    ascii_host <- host_normalize_idna(host)
    # Host comparisons drop a final root dot; transport and proof binding must
    # preserve it because it is part of the actual request authority.
    if (endsWith(host, ".")) {
      ascii_host <- paste0(ascii_host, ".")
    }
    if (any(utf8ToInt(ascii_host) > 127L)) {
      err_input("Failed to convert DPoP target hostname to ASCII")
    }
    parsed[["hostname"]] <- ascii_host
    parsed[["path"]] <- ""
    parsed[["query"]] <- NULL
    parsed[["fragment"]] <- NULL
    url <- paste0(
      sub("/$", "", httr2::url_build(parsed)),
      url_raw_path(url),
      sub("^[^?#]*", "", url)
    )
  }
  path <- url_raw_path(url)
  # RFC 3987: convert non-ASCII path characters to percent-encoded UTF-8 before
  # signing and sending. Preserve existing escapes and reserved delimiters.
  bytes <- as.integer(charToRaw(enc2utf8(path)))
  if (any(bytes > 127L)) {
    path <- paste0(
      vapply(
        bytes,
        function(byte) {
          if (byte > 127L) sprintf("%%%02X", byte) else rawToChar(as.raw(byte))
        },
        character(1)
      ),
      collapse = ""
    )
    url <- paste0(
      sub("^([A-Za-z][A-Za-z0-9+.-]*://[^/?#]*).*", "\\1", url),
      path,
      sub("^[^?#]*", "", url)
    )
  }
  if (!grepl("(^|/)\\.\\.?(/|$)", path)) {
    return(url)
  }
  segments <- strsplit(path, "/", fixed = TRUE)[[1L]]
  if (endsWith(path, "/")) {
    segments <- c(segments, "")
  }
  # Reserve space once. Growing or slicing the stack on each push/pop copies
  # progressively larger vectors for long paths with literal dot segments.
  normalized <- character(length(segments) + 1L)
  position <- 0L
  for (segment in segments) {
    if (identical(segment, ".")) {
      next
    }
    if (identical(segment, "..")) {
      if (position > 1L) {
        position <- position - 1L
      }
    } else {
      position <- position + 1L
      normalized[[position]] <- segment
    }
  }
  if (segments[[length(segments)]] %in% c(".", "..")) {
    position <- position + 1L
    normalized[[position]] <- ""
  }
  paste0(
    sub("^([A-Za-z][A-Za-z0-9+.-]*://[^/?#]*).*", "\\1", url),
    paste(normalized[seq_len(position)], collapse = "/"),
    sub("^[^?#]*", "", url)
  )
}

#' Compute the DPoP access-token hash
#'
#' Used when a DPoP proof binds an access token via `ath`.
#'
#' @param access_token Access-token string.
#' @return Base64url-encoded SHA-256 hash of the access token.
#' @keywords internal
#' @noRd
dpop_access_token_hash <- function(access_token) {
  if (!is_valid_string(access_token)) {
    err_input("DPoP access_token must be a non-empty string")
  }

  token_raw <- charToRaw(enc2utf8(access_token))
  if (any(token_raw > as.raw(0x7f))) {
    err_input("DPoP access_token must contain only ASCII characters")
  }

  base64url_encode(openssl::sha256(token_raw))
}

## 1.2 Proof building and retry helpers ----------------------------------------

#' Build a DPoP proof JWT
#'
#' Used before DPoP-protected requests are sent.
#'
#' @param client OAuth client carrying DPoP configuration.
#' @param method HTTP method.
#' @param url Target request URL.
#' @param access_token Optional access token bound into the proof.
#' @param nonce Optional nonce supplied by the server.
#' @return Signed DPoP proof JWT string.
#' @keywords internal
#' @noRd
build_dpop_proof <- function(
  client,
  method,
  url,
  access_token = NULL,
  nonce = NULL
) {
  S7::check_is_S7(client, class = OAuthClient)

  nonce_supplied <- !(is.null(nonce) ||
    (is.character(nonce) && length(nonce) == 1L && is.na(nonce)))
  nonce <- normalize_dpop_nonce(nonce)
  if (isTRUE(nonce_supplied) && !is_valid_string(nonce)) {
    err_input(
      paste(
        "DPoP nonce must be a single RFC 9449 nonce using visible ASCII",
        "without spaces, double quotes, or backslashes, and no more than",
        dpop_nonce_max_bytes(),
        "bytes"
      )
    )
  }

  key <- resolve_dpop_private_key(client)
  alg <- resolve_dpop_alg(client)
  check_client_rsa_algorithm(client, key, alg, "DPoP signing")
  if (!private_key_can_sign_jws_alg(key, alg, typ = "dpop+jwt")) {
    err_config(
      c(
        "x" = paste0(
          "dpop_signing_alg '",
          alg,
          "' is incompatible with the configured dpop_private_key"
        )
      ),
      context = list(alg = alg)
    )
  }
  header <- list(
    typ = "dpop+jwt",
    alg = alg,
    jwk = dpop_public_jwk(key)
  )

  kid <- client@dpop_private_key_kid %||% NA_character_
  if (is.character(kid) && length(kid) == 1L && !is.na(kid) && nzchar(kid)) {
    header[["kid"]] <- kid
  }

  claims <- list(
    jti = random_urlsafe(32),
    htm = toupper(as.character(method %||% "GET")[[1]]),
    htu = dpop_target_uri(as.character(url)[[1]]),
    iat = floor(as.numeric(Sys.time()))
  )
  if (is_valid_string(access_token)) {
    claims[["ath"]] <- dpop_access_token_hash(access_token)
  }
  if (is_valid_string(nonce)) {
    claims[["nonce"]] <- nonce
  }

  clm <- do.call(jose::jwt_claim, claims)
  proof <- try(
    encode_asymmetric_jwt_with_header(clm, key = key, header = header),
    silent = TRUE
  )
  if (inherits(proof, "try-error")) {
    err_config(
      c(
        "x" = "Failed to sign DPoP proof",
        "i" = paste0(
          "Tried alg '",
          alg,
          "' with the configured dpop_private_key"
        )
      ),
      context = list(alg = alg)
    )
  }

  proof
}

#' Enforce the DPoP redirect policy before signing or entering the retry loop
#'
#' A proof applies only to its original target.
#' @param req An httr2 request.
#' @return The request with redirects disabled.
#' @keywords internal
#' @noRd
dpop_no_redirect <- function(req) {
  follow <- req[["options"]][["followlocation"]] %||% allow_redirect()
  if (
    !identical(follow, FALSE) && !identical(follow, 0L) && !identical(follow, 0)
  ) {
    err_input(c(
      "DPoP requests cannot follow HTTP redirects because each target requires a new proof",
      "i" = "Use follow_redirect = FALSE for resource requests and disable shinyOAuth.allow_redirect for provider requests."
    ))
  }
  httr2::req_options(req, followlocation = FALSE)
}

#' Add a DPoP proof header to a request
#'
#' Used by outbound request builders when DPoP is enabled.
#'
#' @param req httr2 request object.
#' @param client OAuth client carrying DPoP configuration.
#' @param access_token Optional access token bound into the proof.
#' @param nonce Optional nonce supplied by the server.
#' @return Updated request object.
#' @keywords internal
#' @noRd
req_add_dpop_proof <- function(
  req,
  client,
  access_token = NULL,
  nonce = NULL
) {
  if (!inherits(req, "httr2_request") || !client_has_dpop(client)) {
    return(req)
  }

  req <- dpop_no_redirect(req)

  method <- resolve_client_bearer_method(req = req)
  url <- httr2::req_get_url(req)
  if (!is_valid_string(url)) {
    err_config("Request URL missing while building DPoP proof")
  }
  url <- normalize_dpop_request_url(url)
  # Literal dot segments are already removed; preserve escaped segments on wire.
  req <- httr2::req_url(req, url) |>
    httr2::req_options(path_as_is = TRUE)
  if (!is_valid_string(nonce)) {
    request_kind <- if (is_valid_string(access_token)) "resource" else "token"
    nonce <- dpop_nonce_cache_get(
      client,
      url,
      request_kind = request_kind
    ) %||%
      NULL
  }

  httr2::req_headers_redacted(
    req,
    DPoP = build_dpop_proof(
      client,
      method = method,
      url = url,
      access_token = access_token,
      nonce = nonce
    )
  )
}

#' Read a DPoP nonce from a response
#'
#' Used by DPoP retry helpers.
#'
#' @param resp httr2 response object.
#' @return DPoP nonce string, or `NA_character_` when no usable nonce is
#'   present.
#' @keywords internal
#' @noRd
resp_get_dpop_nonce <- function(resp) {
  headers <- httr2::resp_headers(resp)
  fields <- headers[tolower(names(headers)) == "dpop-nonce"]
  # A comma is legal within a single nonce. Count fields before decoding.
  if (length(fields) != 1L || !is_valid_string(fields[[1L]])) {
    return(NA_character_)
  }
  nonce <- fields[[1L]]
  if (
    is_valid_string(nonce) &&
      nchar(nonce, type = "bytes") > dpop_nonce_max_bytes()
  ) {
    err_token(paste0(
      "DPoP-Nonce response header exceeds the configured ",
      "shinyOAuth.dpop_nonce_max_bytes limit (",
      dpop_nonce_max_bytes(),
      " bytes)"
    ))
  }
  normalize_dpop_nonce(nonce)
}

#' Parse HTTP authentication challenges
#'
#' Splits a `WWW-Authenticate` field without treating commas inside quoted
#' strings as challenge separators, then associates authentication parameters
#' with their scheme. This is intentionally small, but follows the challenge
#' and auth-param shape from RFC 9110 Section 11.2 closely enough to avoid
#' substring matching across schemes or parameter values.
#'
#' @param value A `WWW-Authenticate` field value.
#' @return A list of challenges, each containing `scheme` and named `params`.
#' @keywords internal
#' @noRd
parse_http_auth_challenges <- function(value) {
  if (!is_valid_string(value)) {
    return(list())
  }

  parts <- http_field_parts(
    value,
    "WWW-Authenticate",
    "challenge/parameter parts"
  )
  token_pattern <- "[!#$%&'*+.^_`|~0-9A-Za-z-]+"
  challenges <- list()
  current_challenge <- NULL
  for (part in parts) {
    scheme_match <- regexec(
      paste0("^(?i:((?:", token_pattern, ")))(?:[ \\t]+(.*))?$"),
      part,
      perl = TRUE
    )
    scheme_fields <- regmatches(part, scheme_match)[[1]]
    is_new_challenge <- length(scheme_fields) > 0L
    if (is_new_challenge && length(scheme_fields) >= 3L) {
      remainder <- trimws(scheme_fields[[3]])
      if (startsWith(remainder, "=")) {
        is_new_challenge <- FALSE
      }
    }

    if (is_new_challenge) {
      if (!is.null(current_challenge)) {
        challenges[[length(challenges) + 1L]] <- current_challenge
      }
      current_challenge <- list(
        scheme = scheme_fields[[2]],
        param_parts = character()
      )
      if (length(scheme_fields) >= 3L && nzchar(trimws(scheme_fields[[3]]))) {
        current_challenge[["param_parts"]] <- trimws(scheme_fields[[3]])
      }
    } else if (!is.null(current_challenge)) {
      current_challenge[["param_parts"]] <- c(
        current_challenge[["param_parts"]],
        part
      )
    }
  }
  if (!is.null(current_challenge)) {
    challenges[[length(challenges) + 1L]] <- current_challenge
  }

  lapply(challenges, function(challenge) {
    params <- list()
    for (part in challenge[["param_parts"]]) {
      param_match <- regexec(
        paste0(
          "^(",
          token_pattern,
          ")\\s*=\\s*(?:\"((?:\\\\.|[^\"\\\\])*)\"|(",
          token_pattern,
          "))\\s*$"
        ),
        part,
        perl = TRUE
      )
      fields <- regmatches(part, param_match)[[1]]
      if (length(fields) == 0L || tolower(fields[[2]]) %in% names(params)) {
        return(list(scheme = challenge[["scheme"]], params = list()))
      }
      param_value <- if (nzchar(fields[[3]])) {
        gsub("\\\\(.)", "\\1", fields[[3]], perl = TRUE)
      } else {
        fields[[4]]
      }
      params[[tolower(fields[[2]])]] <- param_value
    }
    list(scheme = challenge[["scheme"]], params = params)
  })
}

#' Detect a DPoP nonce challenge
#'
#' Used after DPoP-protected requests return 4xx challenges.
#'
#' @param resp httr2 response object.
#' @param request_kind `"token"` for authorization server requests or
#'   `"resource"` for protected resources.
#' @return `TRUE` when the response challenges the caller to send a fresh DPoP
#'   nonce; otherwise `FALSE`.
#' @keywords internal
#' @noRd
resp_is_dpop_nonce_challenge <- function(resp, request_kind = "token") {
  nonce <- resp_get_dpop_nonce(resp)
  if (!is_valid_string(nonce)) {
    return(FALSE)
  }

  status <- try(httr2::resp_status(resp), silent = TRUE)
  expected <- if (identical(request_kind, "resource")) 401L else 400L
  if (!identical(status, expected)) {
    return(FALSE)
  }

  if (identical(status, 400L)) {
    body <- try(
      jsonlite::parse_json(
        httr2::resp_body_string(resp),
        simplifyVector = FALSE
      ),
      silent = TRUE
    )
    if (is.list(body) && !anyDuplicated(names(body))) {
      err <- body[["error"]] %||% NA_character_
      if (
        is.character(err) &&
          length(err) == 1L &&
          identical(err, "use_dpop_nonce")
      ) {
        return(TRUE)
      }
    }
    return(FALSE)
  }

  www_authenticate <- try(
    paste(
      unlist(
        httr2::resp_headers(resp, "^www-authenticate$"),
        use.names = FALSE
      ),
      collapse = ", "
    ),
    silent = TRUE
  )
  if (inherits(www_authenticate, "try-error")) {
    return(FALSE)
  }
  challenges <- Filter(
    function(x) identical(tolower(x[["scheme"]]), "dpop"),
    parse_http_auth_challenges(www_authenticate)
  )
  length(challenges) == 1L &&
    identical(challenges[[1L]][["params"]][["error"]], "use_dpop_nonce")
}

#' Retry a DPoP-protected request once with a fresh nonce
#'
#' Used by outbound request helpers after a DPoP nonce challenge.
#'
#' @param req httr2 request object.
#' @param client OAuth client carrying DPoP configuration.
#' @param access_token Optional access token used when building the DPoP proof.
#' @param idempotent Whether generic transport/HTTP retries may run for the
#'   request. DPoP nonce challenges are replayed once with the server-provided
#'   nonce regardless, as required by RFC 9449.
#' @param nonce Optional nonce to use for the initial DPoP proof before any
#'   server challenge is received.
#' @param track_start Attach the successful attempt's conservative start time
#'   to the response for short-lived PAR request URI accounting.
#' @return httr2 response object.
#' @keywords internal
#' @noRd
req_with_dpop_retry <- function(
  req,
  client,
  access_token = NULL,
  idempotent = TRUE,
  nonce = NULL,
  track_start = FALSE
) {
  started_at <- as.numeric(Sys.time())
  finish <- function(resp) {
    if (isTRUE(track_start)) {
      attr(resp, "shinyOAuth.request_started_at") <- started_at
    }
    resp
  }
  if (!client_has_dpop(client)) {
    return(finish(req_with_retry(req, idempotent = idempotent)))
  }

  req <- dpop_no_redirect(req)
  url <- req[["url"]] %||% NA_character_
  request_kind <- if (is_valid_string(access_token)) "resource" else "token"
  prior_prepare_attempt <- req[["shinyOAuth_prepare_attempt"]] %||% NULL
  prior_response_observer <- req[["shinyOAuth_response_observer"]] %||% NULL
  current_nonce <- nonce

  # RFC 9449 permits a fresh nonce on any response, including transient errors.
  # Observe each response before the generic loop builds the next proof.
  req[["shinyOAuth_response_observer"]] <- function(resp) {
    received_nonce <- resp_get_dpop_nonce(resp)
    if (is_valid_string(received_nonce)) {
      current_nonce <<- received_nonce
      dpop_nonce_cache_set(
        client,
        url,
        received_nonce,
        request_kind = request_kind
      )
    }
    if (is.function(prior_response_observer)) prior_response_observer(resp)
  }

  req[["shinyOAuth_prepare_attempt"]] <- function(attempt_req, attempt) {
    if (is.function(prior_prepare_attempt)) {
      attempt_req <- prior_prepare_attempt(attempt_req, attempt)
    }
    req_add_dpop_proof(
      attempt_req,
      client,
      access_token = access_token,
      nonce = current_nonce
    )
  }

  resp <- req_with_retry(req, idempotent = idempotent)
  nonce <- resp_get_dpop_nonce(resp)
  if (is_valid_string(nonce)) {
    dpop_nonce_cache_set(client, url, nonce, request_kind = request_kind)
  }

  if (!resp_is_dpop_nonce_challenge(resp, request_kind)) {
    return(finish(resp))
  }

  attr(resp, "shinyOAuth.otel_attributes") <- compact_list(c(
    attr(resp, "shinyOAuth.otel_attributes", exact = TRUE) %||% list(),
    list(
      oauth.dpop.nonce_challenge = TRUE,
      oauth.dpop.nonce_retry = FALSE
    )
  ))

  if (!is_valid_string(nonce)) {
    return(finish(resp))
  }

  current_nonce <- nonce
  started_at <- as.numeric(Sys.time())
  resp <- req_with_retry(req, idempotent = idempotent)

  next_nonce <- resp_get_dpop_nonce(resp)
  if (is_valid_string(next_nonce)) {
    dpop_nonce_cache_set(
      client,
      url,
      next_nonce,
      request_kind = request_kind
    )
  }

  attr(resp, "shinyOAuth.otel_attributes") <- compact_list(c(
    attr(resp, "shinyOAuth.otel_attributes", exact = TRUE) %||% list(),
    list(
      oauth.dpop.nonce_challenge = TRUE,
      oauth.dpop.nonce_retry = TRUE
    )
  ))

  finish(resp)
}
