# This file contains the helpers for mutual TLS client authentication,
# certificate-bound access tokens, and mTLS endpoint selection
# Mutual TLS uses client certificates so the server can verify which client is
# making the request
# Used for choosing mTLS endpoints, attaching client certificates, and
# checking that a certificate-bound token matches the certificate

# 1 Mutual TLS helpers ---------------------------------------------------------

## 1.1 Policy constants and thumbprint cache -----------------------------------

# Constants and cache objects in this subsection keep mTLS policy decisions and
# certificate thumbprint lookups in one place.
#
# Token auth styles that mean "authenticate the client with mutual TLS".
MTLS_TOKEN_AUTH_STYLES <- c(
  "tls_client_auth",
  "self_signed_tls_client_auth"
)

# Cache mTLS certificate thumbprints so repeated requests avoid rereading the
# same certificate files. Bound rotations and changing paths in long-lived
# workers; recently used certificates remain cached.
mtls_thumbprint_cache <- cachem::cache_mem(
  max_n = 128L,
  max_size = Inf,
  max_age = Inf
)

#' Build a file signature for the mTLS thumbprint cache
#'
#' Used by mTLS thumbprint cache-key helpers.
#'
#' @param path Certificate or key file path.
#' @return Cacheable signature string, or `NA_character_`.
#' @keywords internal
#' @noRd
mtls_thumbprint_cache_file_signature <- function(path) {
  if (!is_valid_string(path)) {
    return(NA_character_)
  }

  normalized <- normalizePath(path, winslash = "/", mustWork = TRUE)
  info <- file.info(normalized)

  paste(
    normalized,
    as.character(info[["size"]][[1]]),
    as.character(as.numeric(info[["mtime"]][[1]])),
    as.character(as.numeric(info[["ctime"]][[1]])),
    sep = "::"
  )
}

#' Build an mTLS thumbprint cache key
#'
#' Used when certificate thumbprints are memoized.
#'
#' @param cert_file Client certificate path.
#' @param key_file Optional private-key path.
#' @param key_password Optional key password.
#' @return Cache key string.
#' @keywords internal
#' @noRd
mtls_thumbprint_cache_key <- function(
  cert_file,
  key_file = NULL,
  key_password = NULL
) {
  string_digest(
    paste(
      mtls_thumbprint_cache_file_signature(cert_file),
      mtls_thumbprint_cache_file_signature(key_file),
      string_digest(key_password %||% NA_character_, key = NULL),
      sep = "::"
    ),
    key = NULL
  )
}

#' Read a cached mTLS thumbprint
#'
#' Used before recomputing certificate thumbprints.
#'
#' @param cache_key Cache entry key.
#' @return Cached thumbprint string, or `NULL`.
#' @keywords internal
#' @noRd
mtls_thumbprint_cache_get <- function(cache_key) {
  if (!is_valid_string(cache_key)) {
    return(NULL)
  }
  mtls_thumbprint_cache[["get"]](cache_key, missing = NULL)
}

#' Store an mTLS thumbprint in the cache
#'
#' Used after certificate thumbprints are computed.
#'
#' @param cache_key Cache entry key.
#' @param thumbprint Thumbprint string to store.
#' @return Invisibly returns `thumbprint`.
#' @keywords internal
#' @noRd
mtls_thumbprint_cache_set <- function(cache_key, thumbprint) {
  if (!(is_valid_string(cache_key) && is_valid_string(thumbprint))) {
    return(invisible(thumbprint))
  }

  mtls_thumbprint_cache[["set"]](cache_key, thumbprint)
  invisible(thumbprint)
}

## 1.2 Decide when mTLS applies ------------------------------------------------

#' Check whether a client has mTLS certificate material
#'
#' Used by mTLS endpoint, auth, and sender-constrained token helpers.
#'
#' @param oauth_client OAuthClient-like object.
#' @return `TRUE` when both certificate and private-key paths are configured;
#'   otherwise `FALSE`.
#' @keywords internal
#' @noRd
client_has_mtls_certificate <- function(oauth_client) {
  if (!S7::S7_inherits(oauth_client, class = OAuthClient)) {
    return(FALSE)
  }

  is_valid_string(oauth_client@mtls_client_cert_file) &&
    is_valid_string(oauth_client@mtls_client_key_file)
}

#' Check whether a client uses mTLS client authentication
#'
#' Used by authorization-server request builders.
#'
#' @param oauth_client OAuthClient-like object.
#' @return `TRUE` when the provider token auth style is one of the mTLS styles;
#'   otherwise `FALSE`.
#' @keywords internal
#' @noRd
client_uses_mtls_auth <- function(oauth_client) {
  if (!S7::S7_inherits(oauth_client, class = OAuthClient)) {
    return(FALSE)
  }

  token_auth_style <- normalize_token_auth_style(
    oauth_client@provider@token_auth_style %||% "header"
  )
  token_auth_style %in% MTLS_TOKEN_AUTH_STYLES
}

#' Check whether a client requests certificate-bound tokens
#'
#' Used by mTLS endpoint-selection helpers.
#'
#' @param oauth_client OAuthClient-like object.
#' @return `TRUE` when the client explicitly requests certificate-bound tokens,
#'   the provider advertises that capability, and the client can present a
#'   certificate; otherwise `FALSE`.
#' @keywords internal
#' @noRd
client_requests_certificate_bound_tokens <- function(oauth_client) {
  if (!S7::S7_inherits(oauth_client, class = OAuthClient)) {
    return(FALSE)
  }

  isTRUE(oauth_client@mtls_certificate_bound_access_tokens) &&
    isTRUE(oauth_client@provider@mtls_client_certificate_bound_access_tokens) &&
    client_has_mtls_certificate(oauth_client)
}

#' Check whether certificate binding must be locally observable
#'
#' Presentation and alias selection depend on certificate-bound intent. This
#' separate policy only controls whether missing confirmation is rejected.
#' Observed confirmation must always match, even when this policy is disabled.
#' @param oauth_client OAuthClient-like object.
#' @return `TRUE` when local confirmation is required; otherwise `FALSE`.
#' @keywords internal
#' @noRd
client_requires_observed_mtls_cnf <- function(oauth_client) {
  client_requests_certificate_bound_tokens(oauth_client) &&
    isTRUE(oauth_client@mtls_require_observed_cnf)
}

#' Check whether a call should use mTLS endpoints
#'
#' Used before token, revocation, introspection, and PAR URLs are resolved.
#'
#' @param oauth_client OAuthClient instance.
#' @param token Optional token or token string.
#' @return `TRUE` when the request should use mTLS endpoints; otherwise `FALSE`.
#' @keywords internal
#' @noRd
client_uses_mtls_endpoint <- function(oauth_client, token = NULL) {
  client_uses_mtls_auth(oauth_client) ||
    client_requests_certificate_bound_tokens(oauth_client) ||
    (!is.null(token) &&
      token_requires_mtls_sender_constraint(token, oauth_client))
}

#' Resolve a provider endpoint URL
#'
#' Used by outbound request builders when mTLS aliases may apply.
#'
#' @param provider OAuthProvider instance.
#' @param endpoint Logical endpoint name.
#' @param prefer_mtls Whether mTLS aliases should be preferred.
#' @return Resolved endpoint URL string.
#' @keywords internal
#' @noRd
resolve_provider_endpoint_url <- function(
  provider,
  endpoint,
  prefer_mtls = FALSE
) {
  resolution <- provider_endpoint_resolution(provider, endpoint, prefer_mtls)
  if (!is.null(resolution[["problem"]])) {
    err_config(resolution[["problem"]])
  }
  resolution[["url"]]
}

provider_endpoint_resolution <- function(provider, endpoint, prefer_mtls) {
  base_url <- switch(
    endpoint,
    token_endpoint = provider@token_url,
    userinfo_endpoint = provider@userinfo_url,
    introspection_endpoint = provider@introspection_url,
    revocation_endpoint = provider@revocation_url,
    par_endpoint = provider@par_url,
    err_input(paste0("Unsupported provider endpoint: ", endpoint))
  )

  if (!isTRUE(prefer_mtls)) {
    return(list(url = base_url, problem = NULL))
  }

  alias_names <- switch(
    endpoint,
    par_endpoint = c("par_endpoint", "pushed_authorization_request_endpoint"),
    endpoint
  )

  for (alias_name in alias_names) {
    problem <- provider_discovery_problem(
      provider,
      paste0("mtls_endpoint_aliases.", alias_name)
    )
    if (!is.null(problem)) {
      return(list(url = NA_character_, problem = problem))
    }
    alias_url <- provider@mtls_endpoint_aliases[[alias_name]] %||% NA_character_
    if (is_valid_string(alias_url)) {
      return(list(url = alias_url, problem = NULL))
    }
  }

  list(url = base_url, problem = NULL)
}

## 1.3 Apply client certificates to requests -----------------------------------

#' Attach an mTLS client certificate to a request
#'
#' Used before outbound calls to authorization-server or resource endpoints.
#'
#' @param req httr2 request object.
#' @param oauth_client OAuthClient providing certificate configuration.
#' @return Updated request.
#' @keywords internal
#' @noRd
req_apply_mtls_client_certificate <- function(req, oauth_client) {
  if (!inherits(req, "httr2_request")) {
    return(req)
  }

  cert_file <- oauth_client@mtls_client_cert_file %||% NA_character_
  key_file <- oauth_client@mtls_client_key_file %||% NA_character_
  key_password <- oauth_client@mtls_client_key_password %||% NA_character_
  ca_file <- oauth_client@mtls_client_ca_file %||% NA_character_

  if (!(is_valid_string(cert_file) && is_valid_string(key_file))) {
    return(req)
  }

  validate_mtls_tls_backend()
  # Revalidate after certificate rotation, using the same leaf as binding and
  # registration. curl presents the first certificate in the configured file.
  read_keyed_client_certificate(cert_file, key_file, key_password)

  options <- compact_list(list(
    sslcert = cert_file,
    sslkey = key_file,
    keypasswd = if (is_valid_string(key_password)) key_password else NULL,
    cainfo = if (is_valid_string(ca_file)) ca_file else NULL
  ))

  do.call(httr2::req_options, c(list(req), options))
}

# curl reports inactive alternatives in parentheses, e.g.
# "(OpenSSL/3.5.0) Schannel". Only the active backend determines PEM support.
validate_mtls_tls_backend <- function(
  ssl_version = curl::curl_version()[["ssl_version"]]
) {
  if (!mtls_pem_backend_supported(ssl_version)) {
    err_config(c(
      "PEM mTLS certificate/key files require the OpenSSL curl backend on Windows",
      "i" = paste(
        "Set CURL_SSL_BACKEND=openssl before loading curl, httr2, or shinyOAuth.",
        "Restart R if curl is already loaded; install an OpenSSL-enabled curl build if needed."
      )
    ))
  }
  invisible(TRUE)
}

mtls_pem_backend_supported <- function(
  ssl_version = curl::curl_version()[["ssl_version"]]
) {
  active <- gsub("\\([^)]*\\)", "", ssl_version)
  !grepl("Schannel", active, ignore.case = TRUE)
}

#' Attach mTLS client authentication to authorization-server requests
#'
#' Used by token, revocation, introspection, and PAR request builders.
#'
#' @param req httr2 request object.
#' @param oauth_client OAuthClient instance.
#' @param token Optional token context.
#' @return Request with the client certificate applied when needed.
#' @keywords internal
#' @noRd
req_apply_authorization_server_mtls <- function(
  req,
  oauth_client,
  token = NULL
) {
  if (!client_uses_mtls_endpoint(oauth_client, token = token)) {
    return(req)
  }
  if (!S7::S7_inherits(oauth_client, class = OAuthClient)) {
    err_input(
      paste(
        "oauth_client must be an OAuthClient when an authorization-server",
        "request requires mTLS"
      )
    )
  }
  if (!client_has_mtls_certificate(oauth_client)) {
    err_input(
      paste(
        "oauth_client must include mtls_client_cert_file and mtls_client_key_file",
        "when an authorization-server request requires mTLS"
      )
    )
  }

  # RFC 8705 applies the certificate-thumbprint check when a certificate-bound
  # access token is presented to a protected resource, not when calling AS
  # endpoints such as token, revocation, or introspection.
  req_apply_mtls_client_certificate(req, oauth_client)
}

## 1.4 Resolve token certificate bindings --------------------------------------

#' Read an mTLS certificate thumbprint from a token
#'
#' @param token Optional [OAuthToken] object or raw token string.
#' @param access_token Optional raw access-token string.
#' @param cnf Optional explicit cnf claim data.
#' @return Thumbprint string, or `NA_character_` when none is available.
#' @keywords internal
#' @noRd
token_cnf_x5t_s256 <- function(token = NULL, access_token = NULL, cnf = NULL) {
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
  thumbprint <- cnf[["x5t#S256"]] %||% NA_character_
  if (!is_valid_string(thumbprint)) {
    return(NA_character_)
  }

  thumbprint
}

#' Normalize observable token confirmation thumbprints
#' @param cnf cnf-like value from a token or introspection payload.
#' @return Normalized list.
#' @keywords internal
#' @noRd
normalize_token_cnf <- function(cnf) {
  if (is.null(cnf)) {
    return(list())
  }
  if (
    !is.list(cnf) || is.data.frame(cnf) ||
      (length(cnf) && (is.null(names(cnf)) || anyNA(names(cnf)) ||
        !all(nzchar(names(cnf))) || anyDuplicated(names(cnf))))
  ) {
    err_token("Invalid token cnf: expected a JSON object")
  }

  # SHA-256 thumbprints contain 32 bytes in canonical unpadded base64url.
  # Reject malformed observed bindings rather than treating them as omitted.
  for (field in intersect(c("x5t#S256", "jkt"), names(cnf))) {
    value <- cnf[[field]]
    if (
      !is_valid_string(value) ||
        nchar(value, type = "bytes") != 43L ||
        !grepl("^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$", value)
    ) {
      err_token(paste0(
        "Invalid token cnf.",
        field,
        " thumbprint: expected a canonical base64url-encoded SHA-256 value"
      ))
    }
  }
  thumbprint <- cnf[["x5t#S256"]] %||% NA_character_
  dpop_jkt <- cnf[["jkt"]] %||% NA_character_

  normalized <- compact_list(list(
    `x5t#S256` = if (is_valid_string(thumbprint)) thumbprint else NULL,
    jkt = if (is_valid_string(dpop_jkt)) dpop_jkt else NULL
  ))

  if (!length(normalized)) {
    return(list())
  }

  normalized
}

#' Parse observable cnf data from an access token
#'
#' Used only to observe `cnf` on self-contained JWT access tokens. This does
#' not verify the access-token signature and therefore is not independent proof
#' that the token was issued by the authorization server.
#'
#' @param access_token Raw access-token string.
#' @return Normalized cnf list.
#' @keywords internal
#' @noRd
token_cnf_from_access_token <- function(access_token) {
  # RFC 9068 section 6 requires clients to treat access tokens as opaque.
  # Decoding is an explicit compatibility choice for other provider contracts.
  format <- getOption("shinyOAuth.access_token_cnf", "opaque")
  if (
    !is.character(format) ||
      length(format) != 1L ||
      is.na(format) ||
      !format %in% c("jwt", "opaque")
  ) {
    err_config("shinyOAuth.access_token_cnf must be 'jwt' or 'opaque'")
  }
  if (identical(format, "opaque")) {
    return(list())
  }
  if (!is_valid_string(access_token)) {
    return(list())
  }

  payload <- parse_jwt_payload_or_null(access_token)
  if (!is.list(payload)) {
    return(list())
  }

  normalize_token_cnf(payload[["cnf"]] %||% NULL)
}

#' Parse cnf data from an introspection result
#'
#' @param introspection_result Introspection result object or raw payload list.
#' @return Normalized cnf list.
#' @keywords internal
#' @noRd
token_cnf_from_introspection <- function(introspection_result) {
  if (!is.list(introspection_result)) {
    return(list())
  }

  raw <- introspection_result[["raw"]] %||% introspection_result
  if (is.data.frame(raw)) {
    raw <- as.list(raw)
  }
  if (!is.list(raw)) {
    return(list())
  }

  normalize_token_cnf(raw[["cnf"]] %||% NULL)
}

#' Collect observable cnf data by token surface
#'
#' @param cnf Optional explicit cnf data.
#' @param access_token Optional raw access-token string.
#' @param introspection_result Optional introspection payload.
#' @return Named list of normalized cnf values by token surface.
#' @keywords internal
#' @noRd
token_cnf_sources <- function(
  cnf = NULL,
  access_token = NULL,
  introspection_result = NULL
) {
  list(
    token_response = normalize_token_cnf(cnf),
    introspection = token_cnf_from_introspection(introspection_result),
    access_token = token_cnf_from_access_token(access_token)
  )
}

#' Detect conflicting cnf values across token surfaces
#'
#' @param sources Named list returned by `token_cnf_sources()`.
#' @return Named list of conflicting cnf members.
#' @keywords internal
#' @noRd
token_cnf_conflicts <- function(sources) {
  if (!is.list(sources)) {
    return(list())
  }

  conflicts <- list()
  for (field in c("x5t#S256", "jkt")) {
    observed <- lapply(sources, function(source) {
      value <- source[[field]] %||% NA_character_
      if (is_valid_string(value)) {
        as.character(value)[[1]]
      } else {
        NULL
      }
    })
    observed <- compact_list(observed)

    if (length(unique(unname(unlist(observed, use.names = FALSE)))) > 1L) {
      conflicts[[field]] <- observed
    }
  }

  conflicts
}

#' Summarize conflicting cnf observations
#'
#' @param conflicts Named list returned by `token_cnf_conflicts()`.
#' @return Scalar summary string, or `NA_character_` when no conflicts exist.
#' @keywords internal
#' @noRd
token_cnf_conflict_summary <- function(conflicts) {
  if (!length(conflicts)) {
    return(NA_character_)
  }

  details <- vapply(
    names(conflicts),
    function(field) {
      observed <- conflicts[[field]]
      paste0(
        field,
        ": ",
        paste(
          vapply(
            names(observed),
            function(source_name) {
              if (allow_expose_error_body()) {
                paste0(
                  source_name,
                  "=",
                  sanitize_diagnostic_text(observed[[source_name]])
                )
              } else {
                source_name
              }
            },
            character(1)
          ),
          collapse = ", "
        )
      )
    },
    character(1)
  )

  paste(details, collapse = "; ")
}

#' Reject conflicting cnf values across token surfaces
#'
#' @param token Optional [OAuthToken] object or raw access-token string.
#' @param access_token Optional raw access-token string.
#' @param cnf Optional explicit cnf claim data.
#' @param introspection_result Optional introspection payload.
#' @param error_context Whether conflicts should raise input or token errors.
#' @param phase Optional token-processing phase for token errors.
#' @return Invisibly returns `TRUE` when cnf observations agree.
#' @keywords internal
#' @noRd
validate_token_cnf_consistency <- function(
  token = NULL,
  access_token = NULL,
  cnf = NULL,
  introspection_result = NULL,
  error_context = c("input", "token"),
  phase = NULL
) {
  error_context <- match.arg(error_context)

  if (S7::S7_inherits(token, class = OAuthToken)) {
    cnf <- token@cnf
    access_token <- token@access_token
  } else if (is_valid_string(token)) {
    access_token <- token
  }

  conflicts <- token_cnf_conflicts(
    token_cnf_sources(
      cnf = cnf,
      access_token = access_token,
      introspection_result = introspection_result
    )
  )
  if (!length(conflicts)) {
    return(invisible(TRUE))
  }

  fail <- switch(
    error_context,
    input = function(message) err_input(message),
    token = function(message) {
      err_token(message, context = compact_list(list(phase = phase)))
    }
  )

  fail(c(
    "x" = "Conflicting token cnf values were observed across token surfaces",
    "!" = token_cnf_conflict_summary(conflicts),
    "i" = paste(
      "Reject tokens whose confirmation metadata disagrees between the token",
      "response, access token, and introspection."
    )
  ))
}

#' Resolve the effective cnf claim
#'
#' @param cnf Optional explicit cnf data.
#' @param access_token Optional raw access-token string.
#' @param introspection_result Optional introspection payload.
#' @return Normalized cnf list. Preference order is introspection `cnf`, then
#'   explicit token-response `cnf`, then locally observed JWT `cnf`.
#' @keywords internal
#' @noRd
resolve_token_cnf <- function(
  cnf = NULL,
  access_token = NULL,
  introspection_result = NULL
) {
  sources <- token_cnf_sources(
    cnf = cnf,
    access_token = access_token,
    introspection_result = introspection_result
  )

  compact_list(list(
    `x5t#S256` = sources[["introspection"]][["x5t#S256"]] %||%
      sources[["token_response"]][["x5t#S256"]] %||%
      sources[["access_token"]][["x5t#S256"]] %||%
      NULL,
    jkt = sources[["introspection"]][["jkt"]] %||%
      sources[["token_response"]][["jkt"]] %||%
      sources[["access_token"]][["jkt"]] %||%
      NULL
  ))
}

#' Resolve cnf for a refreshed token
#'
#' @param cnf Optional explicit cnf data returned by the refresh response.
#' @param access_token Optional raw refreshed access-token string.
#' @param introspection_result Optional introspection payload for the refreshed
#'   token.
#' @return Normalized cnf list. Refreshes only trust fresh binding data from
#'   the new token or its introspection response; prior token state is not
#'   carried forward as proof for the refreshed access token.
#' @keywords internal
#' @noRd
resolve_refresh_token_cnf <- function(
  cnf = NULL,
  access_token = NULL,
  introspection_result = NULL
) {
  resolve_token_cnf(
    cnf = cnf,
    access_token = access_token,
    introspection_result = introspection_result
  )
}

#' Check whether mTLS sender constraints are required
#'
#' @param token Optional token or token string.
#' @param oauth_client Optional OAuthClient.
#' @return `TRUE` when sender-constrained mTLS is required; otherwise `FALSE`.
#' @keywords internal
#' @noRd
token_requires_mtls_sender_constraint <- function(
  token = NULL,
  oauth_client = NULL
) {
  if (is_valid_string(token_cnf_x5t_s256(token))) {
    return(TRUE)
  }

  if (client_requests_certificate_bound_tokens(oauth_client)) {
    return(TRUE)
  }

  FALSE
}

## 1.5 Read certificates and enforce binding -----------------------------------

#' Read client certificates
#'
#' @param cert_file Certificate file path.
#' @return List of certificate objects.
#' @keywords internal
#' @noRd
read_client_certificates <- function(cert_file) {
  certs <- try(openssl::read_cert_bundle(cert_file), silent = TRUE)
  if (!inherits(certs, "try-error") && length(certs) > 0) {
    return(certs)
  }

  cert <- try(openssl::read_cert(cert_file), silent = TRUE)
  if (!inherits(cert, "try-error")) {
    return(list(cert))
  }

  err_config(
    "Failed to parse mtls_client_cert_file as a PEM certificate",
    context = list(mtls_client_cert_file = cert_file)
  )
}

#' Read a client private key
#'
#' @param key_file Private-key file path.
#' @param key_password Optional key passphrase.
#' @return Openssl key object.
#' @keywords internal
#' @noRd
read_client_private_key <- function(key_file, key_password = NULL) {
  key <- try(
    openssl::read_key(
      key_file,
      password = if (is_valid_string(key_password)) key_password else NULL
    ),
    silent = TRUE
  )
  if (!inherits(key, "try-error")) {
    return(key)
  }

  err_config(
    "Failed to parse mtls_client_key_file as a PEM private key",
    context = list(mtls_client_key_file = key_file)
  )
}

#' Read the keyed client certificate
#'
#' @param cert_file Certificate or bundle path.
#' @param key_file Optional private-key path.
#' @param key_password Optional key passphrase.
#' @return Matching certificate object.
#' @keywords internal
#' @noRd
read_keyed_client_certificate <- function(
  cert_file,
  key_file = NULL,
  key_password = NULL
) {
  certs <- read_client_certificates(cert_file)
  if (!is_valid_string(key_file)) {
    return(certs[[1]])
  }

  key <- read_client_private_key(key_file, key_password = key_password)
  key_fingerprint <- tryCatch(
    {
      key_pubkey <- as.list(key)[["pubkey"]]
      as.list(key_pubkey)[["fingerprint"]] %||% NULL
    },
    error = function(...) NULL
  )

  for (i in seq_along(certs)) {
    cert <- certs[[i]]
    cert_fingerprint <- tryCatch(
      {
        cert_pubkey <- as.list(cert)[["pubkey"]]
        as.list(cert_pubkey)[["fingerprint"]] %||% NULL
      },
      error = function(...) NULL
    )
    if (
      !is.null(cert_fingerprint) && identical(cert_fingerprint, key_fingerprint)
    ) {
      if (i != 1L) {
        err_config(
          "mtls_client_cert_file must put the client certificate matching mtls_client_key_file first, followed by its issuer chain"
        )
      }
      return(cert)
    }
  }

  err_config(
    paste(
      "mtls_client_cert_file does not contain a certificate matching",
      "mtls_client_key_file"
    ),
    context = list(
      mtls_client_cert_file = cert_file,
      mtls_client_key_file = key_file
    )
  )
}

#' Compute a client certificate thumbprint
#'
#' @param cert_file Certificate path.
#' @param key_file Optional private-key path.
#' @param key_password Optional key passphrase.
#' @return Base64url-encoded certificate thumbprint string.
#' @keywords internal
#' @noRd
tls_client_cert_thumbprint_s256 <- function(
  cert_file,
  key_file = NULL,
  key_password = NULL
) {
  cache_key <- try(
    mtls_thumbprint_cache_key(
      cert_file,
      key_file = key_file,
      key_password = key_password
    ),
    silent = TRUE
  )
  if (!inherits(cache_key, "try-error")) {
    cached_thumbprint <- mtls_thumbprint_cache_get(cache_key)
    if (is_valid_string(cached_thumbprint)) {
      return(cached_thumbprint)
    }
  }

  # Validate the leaf-first transport contract before hashing the certificate.
  cert <- read_keyed_client_certificate(
    cert_file,
    key_file = key_file,
    key_password = key_password
  )
  der <- try(openssl::write_der(cert), silent = TRUE)
  if (inherits(der, "try-error")) {
    err_config(
      "Failed to serialize mtls_client_cert_file for thumbprint calculation",
      context = list(mtls_client_cert_file = cert_file)
    )
  }

  thumbprint <- base64url_encode(openssl::sha256(der))
  if (!inherits(cache_key, "try-error")) {
    mtls_thumbprint_cache_set(cache_key, thumbprint)
  }

  thumbprint
}

#' Validate certificate-bound token binding
#'
#' @param token Optional token or token object to validate.
#' @param access_token Optional raw access-token string.
#' @param cnf Optional explicit cnf claim data.
#' @param oauth_client OAuthClient whose certificate should match.
#' @param error_context Whether binding failures should raise input or token
#'   errors.
#' @param phase Optional token-processing phase for token errors.
#' @return Invisibly returns `TRUE` on success. Otherwise this function raises
#'   an input or token error.
#' @keywords internal
#' @noRd
validate_token_certificate_binding <- function(
  token = NULL,
  oauth_client,
  access_token = NULL,
  cnf = NULL,
  error_context = c("input", "token"),
  phase = NULL
) {
  error_context <- match.arg(error_context)

  fail <- switch(
    error_context,
    input = function(message) err_input(message),
    token = function(message) {
      err_token(message, context = compact_list(list(phase = phase)))
    }
  )

  validate_token_cnf_consistency(
    token = token,
    access_token = access_token,
    cnf = cnf,
    error_context = error_context,
    phase = phase
  )

  expected_thumbprint <- token_cnf_x5t_s256(
    token = token,
    access_token = access_token,
    cnf = cnf
  )
  if (!is_valid_string(expected_thumbprint)) {
    # Only the strict local policy requires client-visible confirmation.
    # Server-enforced opaque bindings still require certificate presentation.
    if (client_requires_observed_mtls_cnf(oauth_client)) {
      fail(
        paste(
          "oauth_client requires certificate-bound access tokens, but the token",
          "does not include the required cnf x5t#S256 thumbprint"
        )
      )
    }
    return(invisible(TRUE))
  }

  if (!S7::S7_inherits(oauth_client, class = OAuthClient)) {
    fail(
      "oauth_client must be an OAuthClient when using certificate-bound access tokens"
    )
  }

  if (
    !(is_valid_string(oauth_client@mtls_client_cert_file) &&
      is_valid_string(oauth_client@mtls_client_key_file))
  ) {
    fail(
      paste(
        "oauth_client must include mtls_client_cert_file and mtls_client_key_file",
        "when using certificate-bound access tokens"
      )
    )
  }

  actual_thumbprint <- tls_client_cert_thumbprint_s256(
    oauth_client@mtls_client_cert_file,
    key_file = oauth_client@mtls_client_key_file,
    key_password = oauth_client@mtls_client_key_password
  )
  if (!identical(actual_thumbprint, expected_thumbprint)) {
    fail(
      "oauth_client TLS certificate does not match token cnf x5t#S256 thumbprint"
    )
  }

  invisible(TRUE)
}

#' Attach sender-constrained mTLS to a resource request
#'
#' @param req Outgoing request.
#' @param token Optional token or token string.
#' @param oauth_client Optional OAuthClient.
#' @return Updated request.
#' @keywords internal
#' @noRd
req_apply_sender_constrained_mtls <- function(
  req,
  token = NULL,
  oauth_client = NULL
) {
  if (!token_requires_mtls_sender_constraint(token, oauth_client)) {
    return(req)
  }

  if (!S7::S7_inherits(oauth_client, class = OAuthClient)) {
    err_input(
      "oauth_client must be an OAuthClient when using certificate-bound access tokens"
    )
  }

  validate_token_certificate_binding(token, oauth_client)
  req_apply_mtls_client_certificate(req, oauth_client)
}
