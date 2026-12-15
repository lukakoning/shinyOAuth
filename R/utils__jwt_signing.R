# This file contains the outbound JWT signing helpers used for client
# assertions, signed authorization requests, and related signing decisions
# A JWT is a compact token format that can be signed to prove who created it
# Used for creating signed JWTs, choosing a compatible signing algorithm, and
# normalizing private-key input before signing

# 1 Outbound JWT signing helpers -----------------------------------------------

## 1.1 Client assertions -------------------------------------------------------

# jose's StringOrURI validator only accepts HTTP-style URLs containing a colon.
# Validate URI schemes without rewriting identifiers, while retaining jose's
# NumericDate validation and claim representation for the signing functions.
outbound_jwt_claim <- function(claims) {
  identifiers <- intersect(c("iss", "sub", "aud"), names(claims))
  for (field in identifiers) {
    value <- claims[[field]]
    if (!is.character(value) || !length(value) || anyNA(value)) {
      err_config(paste0("Invalid StringOrURI claim: ", field))
    }
    uri <- value[grepl(":", value, fixed = TRUE)]
    if (
      !all(grepl("^[A-Za-z][A-Za-z0-9+.-]*:[^[:space:]]+$", uri)) ||
        any(grepl('[<>"{}|\\\\^`]|%(?![0-9A-Fa-f]{2})', uri, perl = TRUE))
    ) {
      err_config(paste0("Invalid URI claim: ", field))
    }
  }
  # Passing extensions through do.call() would let R partially match
  # names such as "su" and "au" to jose's standard claim arguments.
  standard <- intersect(c("exp", "nbf", "iat", "jti"), names(claims))
  result <- do.call(jose::jwt_claim, claims[standard])
  for (field in setdiff(names(claims), standard)) {
    result[[field]] <- claims[[field]]
  }
  result
}

#' Build and sign OAuth client assertion (RFC 7523)
#'
#' Constructs a JWT with claims suitable for `client_secret_jwt` or
#' `private_key_jwt` token endpoint authentication and returns the compact
#' serialization. The JWT uses the client's configured credentials to sign
#' the assertion. Header will include alg and optional kid (when provided).
#' Used by token request builders when JWT client auth is configured.
#'
#' Claims:
#'  - iss: client_id
#'  - sub: client_id
#'  - aud: token endpoint URL (passed as `aud`)
#'  - iat: current epoch seconds
#'  - exp: iat + ttl (default 120s; override with options(shinyOAuth.client_assertion_ttl))
#'  - jti: random unique identifier
#'
#' @param client OAuth client carrying assertion credentials.
#' @param aud Audience value for the assertion.
#' @return Compact signed client-assertion JWT.
#' @keywords internal
#' @noRd
build_client_assertion <- function(client, aud) {
  S7::check_is_S7(client, class = OAuthClient)
  stopifnot(is_valid_string(aud))

  style <- normalize_token_auth_style(
    client@provider@token_auth_style %||% "header"
  )
  alg_cfg <- client@client_assertion_alg %||% NA_character_
  # Defense-in-depth: ensure scalar before indexing (validator should already
  # enforce this, but runtime callers may bypass validation).
  if (!is.character(alg_cfg) || length(alg_cfg) != 1L) {
    alg_cfg <- NA_character_ # nolint
  }
  alg_chr <- as.character(alg_cfg)
  alg <- canonicalize_jws_alg(alg_chr)
  # Resolve default algorithm with key-aware logic for private_key_jwt.
  # Previous behavior always fell back to RS256 which breaks EC/OKP keys.
  if (!nzchar(alg)) {
    if (identical(style, "client_secret_jwt")) {
      alg <- "HS256"
    } else if (identical(style, "private_key_jwt")) {
      # Pick a sensible default based on the private key type/curve.
      key0 <- normalize_private_key_input(client@client_assertion_private_key)
      alg <- choose_default_alg_for_private_key(key0)
    }
  }
  # TTL (seconds) for client assertion; default 2 minutes
  ttl <- numeric_option_or_default(
    "shinyOAuth.client_assertion_ttl",
    120L,
    integer = TRUE
  )
  if (!is.finite(ttl) || is.na(ttl)) {
    ttl <- 120L
  } else if (ttl < 60L) {
    ttl <- 60L
  } else if (ttl > 300L) {
    warn_pkg(
      "Client assertion TTL clamped to 300 seconds",
      c(
        "!" = "`shinyOAuth.client_assertion_ttl` above 300 seconds is not allowed; clamping to 300 seconds.",
        "i" = paste0("Configured value: ", ttl)
      ),
      .frequency = "once",
      .frequency_id = "client-assertion-ttl-max"
    )
    ttl <- 300L
  }
  now <- floor(as.numeric(Sys.time()))
  claims <- list(
    iss = client@client_id,
    sub = client@client_id,
    aud = aud,
    iat = now,
    exp = now + ttl,
    jti = random_urlsafe(32)
  )

  # Header base; jose helpers set alg automatically for HS* (via size) but we
  # include explicit alg to be clear. Include kid if configured for private keys.
  header <- list(
    typ = client@client_assertion_typ,
    alg = alg
  )
  if (identical(style, "private_key_jwt")) {
    kid <- client@client_assertion_private_key_kid %||% NA_character_
    if (is.character(kid) && length(kid) == 1L && !is.na(kid) && nzchar(kid)) {
      header[["kid"]] <- kid
    }
  }

  if (identical(style, "client_secret_jwt")) {
    check_client_hmac_algorithm(client, alg, "client assertion signing")
    min_secret_bytes <- min_hmac_key_bytes(alg)
    size <- min_secret_bytes * 8L
    secret <- client@client_secret %||%
      err_config("client_secret missing for client_secret_jwt")
    if (length(hmac_secret_bytes(secret)) < min_secret_bytes) {
      err_config(
        paste0(
          "client_secret_jwt with client_assertion_alg '",
          alg,
          "' requires client_secret >= ",
          min_secret_bytes,
          " bytes"
        )
      )
    }
    # Retain claim validation, then use the existing explicit-header encoder.
    # jose::jwt_encode_hmac prepends typ=JWT and can create duplicate typ/alg
    # members when an explicit header is supplied.
    clm <- outbound_jwt_claim(claims)
    jwt <- encode_hmac_jwt_with_header(
      claims = unclass(clm),
      secret = secret,
      header = header,
      size = size,
      alg = alg
    )
    return(jwt)
  }

  if (identical(style, "private_key_jwt")) {
    key <- normalize_private_key_input(client@client_assertion_private_key)
    check_client_rsa_algorithm(client, key, alg, "client assertion signing")
    clm <- outbound_jwt_claim(claims)
    # Hard-fail impossible alg/key pairs before signing. jose::jwt_encode_sig()
    # can otherwise emit mismatched JOSE alg headers instead of rejecting them.
    if (
      !private_key_can_sign_jws_alg(key, alg, typ = client@client_assertion_typ)
    ) {
      err_config(
        c(
          "x" = paste0(
            "client_assertion_alg '",
            alg,
            "' is incompatible with the provided private key"
          )
        ),
        context = list(
          phase = "build_client_assertion",
          alg = alg
        )
      )
    }
    jwt <- try(
      encode_asymmetric_jwt_with_header(clm, key = key, header = header),
      silent = TRUE
    )
    if (inherits(jwt, "try-error")) {
      err_config(
        c(
          "x" = "Failed to sign client assertion",
          "i" = paste0("Tried alg '", alg, "' with the configured private key")
        ),
        context = list(
          phase = "build_client_assertion",
          alg = alg
        )
      )
    }
    return(jwt)
  }

  err_config(
    c("x" = "build_client_assertion called for non-JWT auth style"),
    context = list(style = as.character(style))
  )
}

#' Resolve the audience (`aud`) value for a JWT client assertion.
#'
#' Uses an explicit client override when present. For PAR requests, this then
#' resolves the audience ambiguity at the pushed authorization request
#' endpoint, even when the request itself is sent to an RFC 8705 mTLS alias.
#' Without an issuer, PAR requests fall back to the provider's canonical
#' `par_url` so the audience stays stable across conventional and mTLS alias
#' endpoints. Non-PAR requests use the exact URL on the httr2 request (so any
#' URL normalization/modification stays consistent with the audience claim).
#' Falls back to the provider token_url for non-httr2 request doubles used in
#' tests.
#' Used by `build_client_assertion()`.
#'
#' @param client OAuth client carrying the assertion configuration.
#' @param req httr2 request object or request double.
#' @return Audience string for the client assertion.
#' @keywords internal
#' @noRd
resolve_client_assertion_audience <- function(client, req) {
  S7::check_is_S7(client, class = OAuthClient)
  url <- if (inherits(req, "httr2_request")) req[["url"]] else NULL
  resolve_client_assertion_audience_url(
    client@provider,
    url,
    client@client_assertion_audience
  )
}

# Pure settings resolver shared with the optional configuration assessment.
resolve_client_assertion_audience_url <- function(
  provider,
  url,
  override = NULL
) {
  if (is_valid_string(override)) {
    return(override)
  }
  if (!is_valid_string(url)) {
    return(provider@token_url)
  }
  par_urls <- c(
    provider@par_url,
    provider@mtls_endpoint_aliases[["par_endpoint"]],
    provider@mtls_endpoint_aliases[["pushed_authorization_request_endpoint"]]
  )
  par_urls <- par_urls[vapply(par_urls, is_valid_string, logical(1))]
  if (url %in% par_urls) {
    if (is_valid_string(provider@issuer)) {
      return(provider@issuer)
    }
    return(provider@par_url)
  }
  url
}

valid_client_assertion_typ <- function(value) {
  is_valid_string(value) &&
    nchar(value, type = "bytes") <= 256L &&
    grepl("^[A-Za-z0-9][A-Za-z0-9!#$&^_.+/-]*$", value)
}

## 1.2 Signed authorization requests -------------------------------------------

#' Resolve the signing algorithm for a signed authorization request.
#'
#' Used when request objects are built for authorization requests.
#'
#' @param client OAuth client carrying request-object signing configuration.
#' @return JOSE signing algorithm string.
#' @keywords internal
#' @noRd
resolve_request_object_signing_alg <- function(client) {
  S7::check_is_S7(client, class = OAuthClient)

  alg_cfg <- client@request_object_signing_alg %||% NA_character_
  if (!is.character(alg_cfg) || length(alg_cfg) != 1L) {
    alg_cfg <- NA_character_
  }
  alg <- canonicalize_jws_alg(alg_cfg)

  allowed_hmac <- c("HS256", "HS384", "HS512")
  allowed_asym <- c(
    "RS256",
    "RS384",
    "ES256",
    "ES384",
    "ES512",
    "Ed25519",
    "EdDSA"
  )

  if (!nzchar(alg)) {
    if (!is.null(client@client_assertion_private_key)) {
      key0 <- normalize_private_key_input(client@client_assertion_private_key)
      return(choose_default_alg_for_private_key(key0))
    }
    if (!is_valid_string(client@client_secret)) {
      err_config(
        paste(
          "request_object_mode = 'request' or 'request_uri' requires",
          "client_assertion_private_key or client_secret"
        )
      )
    }
    if (length(hmac_secret_bytes(client@client_secret)) < 32) {
      err_config(
        paste(
          "request_object_mode = 'request' or 'request_uri' requires",
          "client_secret >= 32 bytes when no client_assertion_private_key is",
          "configured"
        )
      )
    }
    return("HS256")
  }

  if (identical(toupper(alg), "NONE")) {
    err_config("request_object_signing_alg = 'none' is not supported")
  }

  if (alg %in% allowed_hmac) {
    if (!is_valid_string(client@client_secret)) {
      err_config("HS* request_object_signing_alg requires client_secret")
    }
    if (length(hmac_secret_bytes(client@client_secret)) < 32) {
      err_config(
        "HS* request_object_signing_alg requires client_secret >= 32 bytes"
      )
    }
    return(alg)
  }

  if (alg %in% allowed_asym) {
    if (is.null(client@client_assertion_private_key)) {
      err_config(
        "asymmetric request_object_signing_alg requires client_assertion_private_key"
      )
    }
    return(alg)
  }

  err_config(paste0(
    "Unsupported request_object_signing_alg: ",
    as.character(alg)
  ))
}

#' Resolve the audience (`aud`) value for a signed authorization request.
#'
#' Uses an explicit client override when present. Otherwise, uses the provider
#' issuer when available, per RFC 9101 Section 4. OAuthClient validation is
#' expected to reject request-object modes that have neither source configured.
#'
#' @param client OAuth client carrying request-object signing configuration.
#' @return Audience string for the signed authorization request, or `NULL` when
#'   called on an invalid client lacking both an explicit override and provider
#'   issuer.
#' @keywords internal
#' @noRd
resolve_request_object_audience <- function(client) {
  S7::check_is_S7(client, class = OAuthClient)

  override <- client@request_object_audience %||% NA_character_
  if (!is.character(override) || length(override) != 1L) {
    override <- NA_character_
  }
  override_chr <- as.character(override)
  if (!is.na(override_chr) && nzchar(override_chr)) {
    return(override_chr)
  }

  provider_issuer <- client@provider@issuer %||% NA_character_
  if (is_valid_string(provider_issuer)) {
    return(provider_issuer)
  }

  NULL
}

## 1.3 Signing algorithm and key helpers ---------------------------------------

#' Canonicalize a JWS alg name for JOSE headers.
#'
#' Used by the signing and verification helpers in this file.
#'
#' @param alg Algorithm name to normalize.
#' @return Canonicalized JOSE algorithm string, or `""` when unavailable.
#' @keywords internal
#' @noRd
canonicalize_jws_alg <- function(alg) {
  if (!is.character(alg) || length(alg) != 1L) {
    return("")
  }

  alg_chr <- trimws(as.character(alg)[[1]])
  if (is.na(alg_chr) || !nzchar(alg_chr)) {
    return("")
  }

  alg_upper <- toupper(alg_chr)
  if (identical(alg_upper, "ED25519")) {
    return("Ed25519")
  }
  if (identical(alg_upper, "EDDSA")) {
    return("EdDSA")
  }

  alg_upper
}

#' Return the minimum HMAC key length in bytes for a JWS alg.
#'
#' Used before HS* JWTs are signed or verified.
#'
#' @param alg JOSE HMAC algorithm name.
#' @return Minimum key length in bytes.
#' @keywords internal
#' @noRd
min_hmac_key_bytes <- function(alg) {
  alg <- canonicalize_jws_alg(alg)

  switch(
    alg,
    HS256 = 32L,
    HS384 = 48L,
    HS512 = 64L,
    err_config(paste0("Unsupported HMAC alg for key length check: ", alg))
  )
}

#' Normalize an HMAC secret to the exact bytes used for signing and verification
#'
#' @param secret Scalar character secret.
#' @return UTF-8 key bytes.
#' @keywords internal
#' @noRd
hmac_secret_bytes <- function(secret) {
  charToRaw(enc2utf8(secret))
}

#' Check whether a private key can sign a JWT with a given alg.
#'
#' @param key Private key object.
#' @param alg JOSE algorithm name.
#' @param typ JWT `typ` header used for compatibility probes.
#' @return `TRUE` when the key can sign with `alg`; otherwise `FALSE`.
#' @keywords internal
#' @noRd
private_key_can_sign_jws_alg <- function(key, alg, typ = "JWT") {
  compatible <- private_key_jws_alg_compatibility(key, alg)
  if (!is.na(compatible)) {
    return(compatible)
  }
  # Preserve runtime fallbacks; read-only assessment never invokes them.
  if (inherits(key, "rsa")) {
    return(FALSE)
  }
  if (inherits(key, "ecdsa")) {
    return(canonicalize_jws_alg(alg) %in% c("ES256", "ES384", "ES512"))
  }
  clm <- jose::jwt_claim(jti = "compatibility-check", iat = 1L)
  hdr <- list(typ = typ, alg = canonicalize_jws_alg(alg))
  sig_try <- try(
    jose::jwt_encode_sig(clm, key = key, header = hdr),
    silent = TRUE
  )
  !inherits(sig_try, "try-error")
}

# Inspect known key capabilities without signing, parsing key input, or errors.
# NA means that runtime would need a fallback or a signing probe.
private_key_jws_alg_compatibility <- function(key, alg) {
  alg <- canonicalize_jws_alg(alg)

  if (inherits(key, "rsa")) {
    bits <- jwe_rsa_key_size_bits(key)
    return(bits >= 2048L && alg %in% c("RS256", "RS384"))
  }

  if (inherits(key, "ecdsa")) {
    jwk <- try(
      jsonlite::parse_json(jose::write_jwk(key), simplifyVector = TRUE),
      silent = TRUE
    )
    if (!inherits(jwk, "try-error") && is.list(jwk)) {
      crv <- jwk[["crv"]] %||% NA_character_
      if (identical(crv, "P-256")) {
        return(identical(alg, "ES256"))
      }
      if (identical(crv, "P-384")) {
        return(identical(alg, "ES384"))
      }
      if (identical(crv, "P-521")) {
        return(identical(alg, "ES512"))
      }
    }

    return(if (alg %in% c("ES256", "ES384", "ES512")) NA else FALSE)
  }

  if (inherits(key, "ed25519")) {
    return(alg %in% c("Ed25519", "EdDSA"))
  }
  if (inherits(key, "ed448")) {
    return(FALSE)
  }

  NA
}

# Serialize all algorithms identically with full numeric precision. jose's
# encoder rounds nested numbers to four decimal places, which changes OIDC
# claims requests. OpenSSL signs the exact serialized input; ECDSA signatures
# use fixed-width R || S rather than ASN.1 DER (RFC 7518 section 3.4).
encode_asymmetric_jwt_with_header <- function(claims, key, header) {
  alg <- canonicalize_jws_alg(header[["alg"]])
  if (!private_key_can_sign_jws_alg(key, alg)) {
    err_config("JWT signing algorithm is incompatible with the private key")
  }
  encode <- function(value) {
    base64url_encode(charToRaw(enc2utf8(jsonlite::toJSON(
      unclass(value),
      auto_unbox = TRUE,
      null = "null",
      digits = 17
    ))))
  }
  header[["alg"]] <- alg
  signing_input <- paste(encode(header), encode(claims), sep = ".")
  if (alg %in% c("Ed25519", "EdDSA")) {
    signature <- openssl::ed25519_sign(charToRaw(signing_input), key)
    if (length(signature) != 64L) {
      err_config("Ed25519 produced an invalid signature length")
    }
  } else {
    hash <- switch(alg,
      RS256 = openssl::sha256, RS384 = openssl::sha384,
      ES256 = openssl::sha256, ES384 = openssl::sha384, ES512 = openssl::sha512
    )
    signature <- openssl::signature_create(
      charToRaw(signing_input), hash = hash, key = key
    )
    if (inherits(key, "ecdsa")) {
      params <- openssl::ecdsa_parse(signature)
      width <- switch(alg, ES256 = 32L, ES384 = 48L, ES512 = 66L)
      pad <- function(value) {
        if (length(value) > width) {
          err_config("ECDSA produced an invalid signature component length")
        }
        c(raw(width - length(value)), value)
      }
      signature <- c(pad(params[["r"]]), pad(params[["s"]]))
    }
  }
  paste(signing_input, base64url_encode(signature), sep = ".")
}

#' Encode a compact HMAC JWS while preserving a custom JOSE header.
#'
#' @param claims Named claims list.
#' @param secret Shared HMAC secret.
#' @param header JOSE header list.
#' @param size HMAC digest size in bits.
#' @param alg Optional JOSE algorithm name.
#' @return Compact signed JWS string.
#' @keywords internal
#' @noRd
encode_hmac_jwt_with_header <- function(
  claims,
  secret,
  header,
  size,
  alg = NULL
) {
  if (!is.list(claims) || !length(claims)) {
    err_config("encode_hmac_jwt_with_header requires a non-empty claims list")
  }
  if (!is_valid_string(secret)) {
    err_config("encode_hmac_jwt_with_header requires a non-empty secret")
  }
  if (!is.list(header) || !length(header)) {
    err_config("encode_hmac_jwt_with_header requires a non-empty header list")
  }

  alg <- canonicalize_jws_alg(alg)
  if (!nzchar(alg)) {
    alg <- switch(
      as.character(size),
      `256` = "HS256",
      `384` = "HS384",
      `512` = "HS512",
      err_config(paste0(
        "Unsupported HMAC signing size for encode_hmac_jwt_with_header: ",
        as.character(size)
      ))
    )
  }

  key_raw <- hmac_secret_bytes(secret)
  min_secret_bytes <- min_hmac_key_bytes(alg)
  if (length(key_raw) < min_secret_bytes) {
    err_config(paste0(
      alg,
      " requires client_secret >= ",
      min_secret_bytes,
      " bytes"
    ))
  }

  header_json <- jsonlite::toJSON(
    header,
    auto_unbox = TRUE,
    null = "null",
    digits = 17
  )
  payload_json <- jsonlite::toJSON(
    claims,
    auto_unbox = TRUE,
    null = "null",
    digits = 17
  )

  encoded_header <- base64url_encode(charToRaw(enc2utf8(header_json)))
  encoded_payload <- base64url_encode(charToRaw(enc2utf8(payload_json)))
  signing_input <- paste0(encoded_header, ".", encoded_payload)

  signature_raw <- switch(
    as.character(size),
    `256` = openssl::sha256(charToRaw(signing_input), key = key_raw),
    `384` = openssl::sha384(charToRaw(signing_input), key = key_raw),
    `512` = openssl::sha512(charToRaw(signing_input), key = key_raw),
    err_config(paste0(
      "Unsupported HMAC signing size for encode_hmac_jwt_with_header: ",
      as.character(size)
    ))
  )

  paste0(signing_input, ".", base64url_encode(signature_raw))
}

## 1.4 Authorization request object signing ------------------------------------

#' Build, sign, and optionally encrypt a Request Object (RFC 9101).
#'
#' @param client OAuth client carrying request-object signing configuration.
#' @param params Authorization request parameters to embed as claims.
#' @param issued_at Whole-second issue time shared with the redirect deadline.
#' @return Compact signed authorization-request object JWT, or a nested compact
#'   JWE when Request Object encryption is configured.
#' @keywords internal
#' @noRd
build_authorization_request_object <- function(
  client,
  params,
  issued_at = floor(as.numeric(Sys.time()))
) {
  S7::check_is_S7(client, class = OAuthClient)

  if (!is.list(params) || !length(params)) {
    err_config(
      "build_authorization_request_object requires a non-empty params list"
    )
  }

  param_names <- tolower(trimws(names(params) %||% character(0)))
  if (any(param_names %in% c("request", "request_uri"))) {
    err_config(
      "Authorization request parameters must not already include request or request_uri"
    )
  }

  # RFC 9101 Section 10.8 recommends avoiding client_id as Request Object sub
  # so the JWT cannot be repurposed as a client authentication assertion.
  if (
    is_valid_string(params[["sub"]] %||% NULL) &&
      identical(params[["sub"]], client@client_id)
  ) {
    err_config(
      paste(
        "Authorization request object sub must not equal client_id;",
        "omit sub or use a distinct subject value"
      )
    )
  }

  alg <- resolve_request_object_signing_alg(client)
  check_client_hmac_algorithm(client, alg, "JAR signing")
  aud <- resolve_request_object_audience(client)
  if (!is_valid_string(aud)) {
    err_config(
      paste(
        "request_object_mode = 'request' or 'request_uri' requires either",
        "provider issuer or request_object_audience so Request Objects stay audience-bound"
      )
    )
  }
  now <- issued_at
  ttl <- as.numeric(client@request_object_ttl %||% 45)
  nbf_skew <- as.numeric(client@request_object_nbf_skew %||% NA_real_)

  claims_param <- params[["claims"]] %||% NULL
  if (
    is.character(claims_param) &&
      length(claims_param) == 1L &&
      nzchar(claims_param)
  ) {
    parsed_claims <- tryCatch(
      jsonlite::parse_json(claims_param, simplifyVector = FALSE),
      error = function(...) NULL
    )
    if (is.list(parsed_claims)) {
      params[["claims"]] <- parsed_claims
    }
  }

  managed_claim_names <- c("iss", "aud", "iat", "exp", "nbf", "jti")

  params[intersect(
    names(params) %||% character(0),
    managed_claim_names
  )] <- NULL

  claims <- compact_list(c(
    params,
    list(
      iss = client@client_id,
      aud = aud,
      iat = now,
      exp = now + ttl,
      nbf = if (!is.na(nbf_skew)) now - nbf_skew else NULL,
      jti = random_urlsafe(32)
    )
  ))

  header <- list(
    typ = "oauth-authz-req+jwt",
    alg = alg
  )

  if (!(alg %in% c("HS256", "HS384", "HS512"))) {
    kid <- client@client_assertion_private_key_kid %||% NA_character_
    if (is.character(kid) && length(kid) == 1L && !is.na(kid) && nzchar(kid)) {
      header[["kid"]] <- kid
    }
  }

  clm <- outbound_jwt_claim(claims)

  signed_request_object <- if (alg %in% c("HS256", "HS384", "HS512")) {
    size <- min_hmac_key_bytes(alg) * 8L

    encode_hmac_jwt_with_header(
      claims = claims,
      secret = client@client_secret,
      header = header,
      size = size,
      alg = alg
    )
  } else {
    key <- normalize_private_key_input(client@client_assertion_private_key)
    check_client_rsa_algorithm(client, key, alg, "JAR signing")
    if (!private_key_can_sign_jws_alg(key, alg, typ = "oauth-authz-req+jwt")) {
      err_config(
        c(
          "x" = paste0(
            "request_object_signing_alg '",
            alg,
            "' is incompatible with the provided private key"
          )
        ),
        context = list(alg = alg)
      )
    }
    jwt <- try(
      encode_asymmetric_jwt_with_header(clm, key = key, header = header),
      silent = TRUE
    )
    if (inherits(jwt, "try-error")) {
      err_config(
        c(
          "x" = "Failed to sign authorization request object",
          "i" = paste0("Tried alg '", alg, "' with the configured private key")
        ),
        context = list(alg = alg)
      )
    }

    jwt
  }

  encryption_config <- resolve_authorization_request_encryption_config(client)
  if (is.null(encryption_config)) {
    return(signed_request_object)
  }

  encryption_key <- resolve_authorization_request_encryption_public_key(
    client = client,
    alg = encryption_config[["alg"]],
    kid = encryption_config[["kid"]]
  )

  jwe_compact_encrypt(
    plaintext = signed_request_object,
    public_key = encryption_key[["public_key"]],
    alg = encryption_config[["alg"]],
    enc = encryption_config[["enc"]],
    kid = encryption_key[["kid"]],
    typ = "oauth-authz-req+jwt",
    cty = "JWT"
  )
}

## 1.5 Private key normalization -----------------------------------------------

#' Normalize a client private key input to an openssl::key
#'
#' Accepts either an openssl::key-like object or a PEM string. Password-protected
#' keys are not supported in this helper; supply an openssl::key unlocked in R
#' if needed.
#' @param key Private key input to normalize.
#' @param arg_name Argument name used in error messages.
#' @return Normalized OpenSSL private-key object.
#' @keywords internal
#' @noRd
normalize_private_key_input <- function(
  key,
  arg_name = "client_assertion_private_key"
) {
  if (inherits(key, "key") || inherits(key, "rsa") || inherits(key, "ecdsa")) {
    return(key)
  }
  if (is.character(key) && length(key) >= 1L) {
    pem <- paste(key, collapse = "\n")
    k <- try(openssl::read_key(pem), silent = TRUE)
    if (inherits(k, "try-error")) {
      err_config(paste0("Failed to parse ", arg_name, " PEM"))
    }
    return(k)
  }
  err_config(paste0(arg_name, " must be an openssl::key or PEM string"))
}

#' Choose a default JWT alg compatible with a given private key
#'
#' For RSA keys, prefer RS256. For EC keys, try ES256/384/512 to match P-256/384/521.
#' Ed25519 keys use EdDSA.
#' Other key types are not currently supported for outbound JWT signing and
#' fall back to a configuration error.
#' @param key Private key object.
#' @return Compatible default JOSE signing algorithm string.
#' @keywords internal
#' @noRd
choose_default_alg_for_private_key <- function(key) {
  if (inherits(key, "ed25519")) {
    return("EdDSA")
  }
  if (inherits(key, "rsa")) {
    return("RS256")
  }

  if (inherits(key, "ecdsa")) {
    for (alg in c("ES256", "ES384", "ES512")) {
      if (private_key_can_sign_jws_alg(key, alg, typ = "JWT")) {
        return(alg)
      }
    }
  }

  # Unknown key classes still go through the same compatibility guard so we do
  # not infer defaults from jose::jwt_encode_sig() accepting impossible pairs.
  for (alg in c("RS256", "ES256", "ES384", "ES512")) {
    if (private_key_can_sign_jws_alg(key, alg, typ = "JWT")) {
      return(canonicalize_jws_alg(alg))
    }
  }
  err_config(
    c(
      "x" = "Could not determine a compatible default outbound JWT signing algorithm for the provided private key",
      "i" = paste(
        "shinyOAuth currently supports RSA, ECDSA, and Ed25519 private keys for",
        "outbound client assertions, request objects, and DPoP proofs"
      ),
      "i" = "Ed448 is not supported by the current backend"
    )
  )
}
