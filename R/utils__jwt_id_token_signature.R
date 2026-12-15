# 1 ID token signatures --------------------------------------------------------

#' Check the ID token header and signature
#'
#' Resolve the issuer before selecting keys. Return the signature evidence
#' needed for claim validation, including the actual curve for EdDSA.
#'
#' @param client Client whose provider supplies the validation rules.
#' @param id_token Compact ID token returned by the provider.
#' @return A list with the payload, expected issuer, algorithm, curve and
#'   verification status.
#' @keywords internal
#' @noRd
verify_id_token_signature <- function(client, id_token) {
  # Detect JWE (encrypted JWT): 5 dot-separated parts per RFC 7516 §3.
  # OIDC Core §3.1.3.7 step 1: "If the ID Token is encrypted, decrypt it..."
  # We do not support JWE decryption; surface a clear error rather than

  # letting a confusing alg/typ/parse failure propagate.
  n_parts <- length(strsplit(id_token, ".", fixed = TRUE)[[1]])
  if (n_parts == 5L) {
    err_id_token(c(
      "x" = "ID token is an encrypted JWT (JWE)",
      "i" = "Encrypted ID tokens (JWE) are not supported by shinyOAuth",
      "i" = "Configure the provider to return signed-only (JWS) ID tokens"
    ))
  }

  prov <- client@provider
  issuer <- prov@issuer
  asymmetric <- c(
    "RS256",
    "RS384",
    "RS512",
    "ES256",
    "ES384",
    "ES512",
    "Ed25519",
    "EdDSA"
  )
  symmetric <- c("HS256", "HS384", "HS512")
  allowed_algs <- vapply(
    prov@allowed_algs %||% asymmetric,
    canonicalize_jws_alg,
    character(1)
  )
  skip_signature <- isTRUE(allow_skip_signature())

  # Parse header to inspect alg/kid; map all parse failures to ID token errors
  header <- tryCatch(
    parse_jwt_header(id_token),
    error = function(e) {
      err_id_token(c(
        "Invalid ID token: cannot parse header",
        "i" = conditionMessage(e)
      ))
    }
  )
  header_fields <- validate_jose_header_fields(header, err_id_token)
  # Defense-in-depth: if a typ header is present, require it to be exactly
  # "JWT" per RFC 7519. Many providers omit typ; that is still allowed.
  # RFC 7515 s4.1.11: also reject critical header parameters we do not support.
  enforce_inbound_jwt_header_policy(header_fields, err_id_token)

  alg <- header_fields[["alg"]]
  supported_algs <- c(asymmetric, symmetric, "none")
  if (!(alg %in% supported_algs)) {
    err_id_token(protocol_diagnostic_message("Unsupported JWT alg", alg))
  }
  if (!isTRUE(skip_signature) && !(alg %in% allowed_algs)) {
    err_id_token(
      paste0("JWT alg not allowed by provider: ", header_fields[["alg"]]),
      context = list(reason = "disallowed_algorithm")
    )
  }

  parsed_payload <- tryCatch(
    parse_jwt_payload(id_token),
    error = function(e) {
      err_id_token(c(
        "Invalid ID token: cannot parse payload",
        "i" = conditionMessage(e)
      ))
    }
  )
  issuer_expectation <- resolve_expected_id_token_issuer(issuer, parsed_payload)

  curve <- NULL
  if (!skip_signature) {
    if (alg %in% asymmetric) {
      curve <- verify_id_token_jwks(
        client,
        id_token,
        header_fields,
        allowed_algs,
        parsed_payload[["iss"]],
        issuer_expectation
      )
    } else if (alg %in% symmetric) {
      verify_id_token_hmac(client, id_token, alg, symmetric, allowed_algs)
    } else {
      err_id_token(paste0("Unsupported JWT alg: ", alg))
    }
  }

  list(
    payload = parsed_payload,
    expected_issuer = issuer_expectation[["expected_issuer"]],
    alg = alg,
    curve = curve,
    signature_verified = !skip_signature
  )
}

#' Verify the signature with a provider key
#'
#' Filter the original and rotated key sets using the same issuer and algorithm
#' constraints.
#'
#' @param client Client whose provider supplies the validation rules.
#' @param id_token Compact ID token returned by the provider.
#' @param header_fields Checked JOSE header fields.
#' @param allowed_algs Allowed algorithms for this provider.
#' @param token_issuer Issuer in the token payload.
#' @param issuer_expectation Issuer and key restrictions for the tenant.
#' @return The verified EdDSA curve or `NULL` for other algorithms.
#' @keywords internal
#' @noRd
verify_id_token_jwks <- function(
  client,
  id_token,
  header_fields,
  allowed_algs,
  token_issuer,
  issuer_expectation
) {
  prov <- client@provider
  issuer <- prov@issuer
  alg <- header_fields[["alg"]]
  kid <- header_fields[["kid"]]
  jwks_cache <- prov@jwks_cache
  pins <- prov@jwks_pins %||% character()
  pin_mode <- prov@jwks_pin_mode %||% "any"
  jwks <- fetch_client_jwks(
    client,
    issuer,
    jwks_cache,
    pins = pins,
    pin_mode = pin_mode,
    provider = prov
  )
  checked <- verify_jwt_with_rotation(
    id_token,
    alg,
    kid,
    jwks,
    pins,
    filter_keys = function(keys) {
      keys <- filter_jwks_for_alg(
        keys,
        alg,
        client_rsa_signature_algorithms(client, allowed_algs)
      )
      filter_microsoft_jwks_for_token_issuer(
        keys,
        provider_issuer = issuer,
        token_issuer = token_issuer,
        token_tid = issuer_expectation[["token_tid"]]
      )
    },
    refresh = function() {
      force_refresh_client_jwks(
        client,
        issuer,
        jwks_cache,
        pins = pins,
        pin_mode = pin_mode,
        provider = prov
      )
    },
    unknown_kid = function(limited) {
      if (limited) {
        err_id_token("No JWKS key matches kid (JWKS refresh rate-limited)")
      }
      err_id_token("No JWKS key matches kid")
    }
  )
  verified_key <- checked[["verified"]]
  if (is.null(verified_key)) {
    if (
      checked[["candidates"]] == 0L &&
        isTRUE(issuer_expectation[["enforce_key_issuer"]])
    ) {
      err_id_token("No Microsoft JWKS key matches token issuer scope")
    }
    err_id_token(
      "ID token signature invalid",
      context = list(reason = "invalid_signature")
    )
  }
  if (identical(alg, "EdDSA")) {
    resolve_verified_eddsa_curve(
      jwk = verified_key[["jwk"]],
      key = verified_key[["key"]]
    )
  }
}

#' Verify a shared-secret ID token signature
#'
#' Require explicit opt-in and one configured HMAC algorithm for the credential.
#'
#' @param client Client whose provider supplies the validation rules.
#' @param id_token Compact ID token returned by the provider.
#' @param alg Signing algorithm from the checked header.
#' @param symmetric Supported HMAC algorithms.
#' @param allowed_algs Allowed algorithms for this provider.
#' @return Invisibly returns `NULL` on success.
#' @keywords internal
#' @noRd
verify_id_token_hmac <- function(
  client,
  id_token,
  alg,
  symmetric,
  allowed_algs
) {
  client_secret <- client@client_secret
  # Gate HMAC verification behind an explicit, opt-in option
  allow_hs <- isTRUE(getOption("shinyOAuth.allow_hs", FALSE))

  if (!allow_hs) {
    err_id_token(c(
      "x" = "HS* requires `options(shinyOAuth.allow_hs = TRUE)`",
      "i" = paste0(
        "Enable only when your client_secret is strictly server-side, ",
        "is rotated regularly, and you accept the trade-offs of symmetric tokens"
      )
    ))
  }

  # Restored objects may bypass constructor/property validation. Bind the
  # shared verification key to one trusted algorithm, never to a choice
  # between several token-header algorithms (RFC 8725 section 3.1).
  if (length(intersect(allowed_algs, symmetric)) != 1L) {
    err_id_token(
      "HS* ID token validation requires exactly one HS algorithm per client_secret (RFC 8725 section 3.1)"
    )
  }

  if (!is_valid_string(client_secret)) {
    err_input("HS* validation requires client_secret")
  }

  check_client_hmac_algorithm(
    client,
    alg,
    "ID token verification",
    err_id_token
  )

  min_secret_bytes <- min_hmac_key_bytes(alg)
  if (length(hmac_secret_bytes(client_secret)) < min_secret_bytes) {
    err_input(paste0(
      alg,
      " requires client_secret >= ",
      min_secret_bytes,
      " bytes"
    ))
  }

  if (
    !isTRUE(verify_hmac_jws_signature_no_time(
      id_token,
      client_secret,
      alg
    ))
  ) {
    err_id_token("ID token HMAC invalid")
  }
  invisible(NULL)
}
