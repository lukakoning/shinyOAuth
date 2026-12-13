# This file contains the helpers that apply ID token validation rules on top of
# the generic JWT parsing and signature checks
# An ID token is the signed token that tells the app who logged in
# Used for checking that token against the expected issuer, audience, nonce,
# and other provider rules

# 1 Inbound ID token helpers ---------------------------------------------------

## 1.1 Main ID token validation ------------------------------------------------

#' Internal: validate ID token
#'
#' This function validates an ID token, by checking its signature and claims.
#' Used after token exchange and refresh when an ID token is present.
#'
#' @param client OAuth client providing provider configuration and credentials.
#' @param id_token Compact JWS ID token string.
#' @param expected_nonce If provided, the `nonce` claim MUST match this value.
#' @param expected_sub If provided, the `sub` claim MUST match this value.
#'   Used during refresh to ensure the new ID token is for the same user
#'   (OIDC Core section 12.2 requirement).
#' @param expected_access_token If provided and the ID token contains an
#'   `at_hash` claim, the claim is validated against this access token per
#'   OIDC Core section 3.1.3.8. When the claim is present but no access token is
#'   supplied, validation fails.
#' @param max_age If provided (numeric, seconds), validates that the ID token
#'   contains an `auth_time` claim and that the elapsed time since authentication
#'   does not exceed `max_age + leeway` (OIDC Core section 3.1.2.1 / section 2).
#'
#' @return The claims list, invisibly. Its logical `signature_verified`
#'   attribute records whether the signature was checked.
#' @keywords internal
#' @noRd
validate_id_token <- function(
  client,
  id_token,
  expected_nonce = NULL,
  expected_sub = NULL,
  expected_access_token = NULL,
  max_age = NULL
) {
  S7::check_is_S7(client, class = OAuthClient)
  stopifnot(is_valid_string(id_token))

  signed <- verify_id_token_signature(client, id_token)
  payload <- validate_id_token_identity(
    client,
    signed[["payload"]],
    signed[["expected_issuer"]],
    expected_sub,
    signed[["signature_verified"]]
  )

  # Use one clock reading for lifetime and login freshness checks.
  now <- floor(as.numeric(Sys.time()))
  leeway <- as.numeric(
    client@provider@leeway %||% getOption("shinyOAuth.leeway", 30) %||% 0
  )
  if (length(leeway) != 1L || !is.finite(leeway)) {
    leeway <- 0
  }
  validate_id_token_lifetime(payload, now, leeway)
  validate_id_token_login(
    payload,
    client@client_id,
    expected_nonce,
    max_age,
    now,
    leeway
  )
  validate_id_token_access_hash(
    signed,
    expected_access_token,
    client@provider@id_token_at_hash_required
  )
  attr(payload, "signature_verified") <- signed[["signature_verified"]]
  invisible(payload)
}

#' Check the ID token issuer, audiences and subject
#'
#' Validate identity before applying provider-specific claim normalization.
#'
#' @param client Client whose provider supplies the validation rules.
#' @param payload Parsed ID token claims.
#' @param expected_issuer Issuer selected for this provider and tenant.
#' @param expected_sub Original subject during refresh, if known.
#' @param signature_verified Whether signature verification succeeded.
#' @return The normalized claims list.
#' @keywords internal
#' @noRd
validate_id_token_identity <- function(
  client,
  payload,
  expected_issuer,
  expected_sub,
  signature_verified
) {
  client_id <- client@client_id
  if (
    !is_valid_string(payload[["iss"]]) ||
      !identical(payload[["iss"]], expected_issuer)
  ) {
    err_id_token("Issuer mismatch/invalid", context = list(claim = "iss"))
  }
  aud <- normalize_jwt_audience(payload[["aud"]])
  # OIDC: aud MAY be a string or an array of strings. Accept length >= 1.
  if (
    !(is.character(aud) &&
      length(aud) >= 1 &&
      !anyNA(aud) &&
      all(nzchar(aud)))
  ) {
    err_id_token("Audience invalid", context = list(claim = "aud"))
  }
  if (!(client_id %in% aud)) {
    err_id_token(
      "Audience does not include client_id",
      context = list(claim = "aud")
    )
  }
  if (!all(aud %in% c(client_id, client@trusted_id_token_audiences))) {
    err_id_token(
      "ID token contains untrusted additional audiences",
      context = list(claim = "aud")
    )
  }
  if (!is_valid_oidc_sub(payload[["sub"]])) {
    err_id_token(
      "ID token sub claim must be 1 to 255 ASCII characters",
      context = list(claim = "sub")
    )
  }
  payload <- normalize_authenticated_id_token_claims(
    payload,
    client@provider@issuer,
    signature_verified
  )
  validate_oidc_standard_claim_types(payload, err_id_token, "ID token")
  # OIDC Core 12.2: During refresh, sub MUST match the original ID token's sub
  if (
    is_valid_string(expected_sub) &&
      !identical(payload[["sub"]], expected_sub)
  ) {
    err_id_token(
      "ID token sub claim does not match original (OIDC 12.2)",
      context = list(claim = "sub")
    )
  }
  payload
}

#' Check when the ID token may be used
#'
#' Check expiry, issuance, maximum lifetime and the optional not-before claim.
#'
#' @param payload Parsed ID token claims.
#' @param now Current time in whole seconds since the Unix epoch.
#' @param leeway Allowed clock skew in seconds.
#' @return Invisibly returns `NULL` on success.
#' @keywords internal
#' @noRd
validate_id_token_lifetime <- function(payload, now, leeway) {
  if (is.null(payload[["exp"]])) {
    err_id_token("ID token missing exp claim", context = list(claim = "exp"))
  }
  # Validate temporal claims are single, finite numerics before arithmetic
  if (!jwt_is_single_finite_number(payload[["exp"]])) {
    err_id_token(
      "exp claim must be a single finite number",
      context = list(claim = "exp")
    )
  }
  exp_val <- as.numeric(payload[["exp"]])
  if (exp_val <= (now - leeway)) {
    err_id_token("ID token expired", context = list(claim = "exp"))
  }
  # OIDC Core requires iat to be present on ID Tokens
  if (is.null(payload[["iat"]])) {
    err_id_token("ID token missing iat claim", context = list(claim = "iat"))
  }
  if (!jwt_is_single_finite_number(payload[["iat"]])) {
    err_id_token(
      "iat claim must be a single finite number when present",
      context = list(claim = "iat")
    )
  }
  iat_val <- as.numeric(payload[["iat"]])
  if (iat_val > exp_val) {
    err_id_token("ID token iat claim must not be after exp")
  }
  if (iat_val > (now + leeway)) {
    err_id_token("ID token issued in the future")
  }
  # Package hardening: reject tokens with unreasonably long lifetimes.
  # OIDC Core §3.1.3.7 rule 9 requires exp to be in the future, but does not
  # prescribe an exp - iat cap. A misconfigured or malicious provider could
  # otherwise issue an ID token valid for years.
  max_lifetime <- getOption("shinyOAuth.max_id_token_lifetime", 86400)
  if (
    !is.numeric(max_lifetime) ||
      is.complex(max_lifetime) ||
      length(max_lifetime) != 1L ||
      is.na(max_lifetime) ||
      max_lifetime <= 0
  ) {
    err_config(
      "shinyOAuth.max_id_token_lifetime must be a single positive numeric value or Inf"
    )
  }
  if (is.finite(max_lifetime)) {
    if ((exp_val - iat_val) > max_lifetime) {
      err_id_token(c(
        "x" = "ID token lifetime exceeds max_id_token_lifetime",
        "i" = paste0(
          "exp=",
          exp_val,
          ", iat=",
          iat_val,
          ", lifetime=",
          exp_val - iat_val,
          "s",
          ", max_id_token_lifetime=",
          max_lifetime,
          "s"
        )
      ))
    }
  }
  if ("nbf" %in% names(payload)) {
    if (!jwt_is_single_finite_number(payload[["nbf"]])) {
      err_id_token("nbf claim must be a single finite number when present")
    }
    nbf_val <- as.numeric(payload[["nbf"]])
    if (nbf_val > exp_val) {
      err_id_token("ID token nbf claim must not be after exp")
    }
    # Token is not yet valid when the not-before time is beyond allowed clock skew.
    # Use a > comparison for consistency with exp/iat boundary handling.
    if (nbf_val > (now + leeway)) {
      err_id_token("ID token not yet valid (nbf)")
    }
  }
  invisible(NULL)
}

#' Match an ID token to its login
#'
#' Check the nonce, authorized party and authentication time for this request.
#'
#' @param payload Parsed ID token claims.
#' @param client_id Registered client identifier.
#' @param expected_nonce Nonce sent with the login, if any.
#' @param max_age Requested maximum age of the login, if any.
#' @param now Current time in whole seconds since the Unix epoch.
#' @param leeway Allowed clock skew in seconds.
#' @return Invisibly returns `NULL` on success.
#' @keywords internal
#' @noRd
validate_id_token_login <- function(
  payload,
  client_id,
  expected_nonce,
  max_age,
  now,
  leeway
) {
  # OIDC Core section 2 defines nonce as a string even when the request omitted
  # it. Test membership so an explicit JSON null cannot masquerade as absence.
  if (
    "nonce" %in%
      names(payload) &&
      !(is.character(payload[["nonce"]]) &&
        length(payload[["nonce"]]) == 1L &&
        !is.na(payload[["nonce"]]))
  ) {
    err_id_token(
      "ID token nonce claim must be a JSON string when present",
      context = list(claim = "nonce")
    )
  }
  if (is_valid_string(expected_nonce)) {
    if (is.null(payload[["nonce"]])) {
      err_id_token(
        "ID token missing nonce claim",
        context = list(claim = "nonce")
      )
    }
    if (!identical(payload[["nonce"]], expected_nonce)) {
      err_id_token("ID token nonce mismatch", context = list(claim = "nonce"))
    }
  }
  # OIDC Core §3.1.3.7 permits extension-specific azp validation. Our policy
  # requires client_id when azp is present, without requiring its presence.
  # Additional audiences must independently satisfy the
  # explicit allowlist above; azp alone never grants audience trust.
  if ("azp" %in% names(payload)) {
    if (!identical(payload[["azp"]], client_id)) {
      err_id_token("azp claim does not match client_id")
    }
  }

  # auth_time validation per OIDC Core §2 / §3.1.2.1:
  # When present, auth_time is a NumericDate and must therefore be a JSON
  # number and cannot be beyond the allowed clock skew. When max_age was
  # requested, it MUST also be present and satisfy
  # now - auth_time <= max_age + leeway.
  auth_time_present <- "auth_time" %in% names(payload)
  if (
    auth_time_present &&
      !jwt_is_single_finite_number(payload[["auth_time"]])
  ) {
    err_id_token("auth_time claim must be a single finite number")
  }
  if (auth_time_present && payload[["auth_time"]] > (now + leeway)) {
    err_id_token("auth_time is in the future")
  }

  if (!is.null(max_age)) {
    max_age_val <- suppressWarnings(as.numeric(max_age))
    if (
      !is.numeric(max_age_val) ||
        length(max_age_val) != 1L ||
        !is.finite(max_age_val) ||
        max_age_val < 0
    ) {
      err_id_token("max_age must be a non-negative finite number")
    }
    if (!auth_time_present) {
      err_id_token(
        "ID token missing auth_time claim (required when max_age is requested, OIDC Core 3.1.2.1)"
      )
    }
    auth_time_val <- as.numeric(payload[["auth_time"]])
    elapsed <- now - auth_time_val
    if (elapsed > (max_age_val + leeway)) {
      err_id_token(c(
        "x" = "Authentication too old (auth_time exceeded max_age)",
        "i" = paste0(
          "auth_time=",
          auth_time_val,
          ", now=",
          now,
          ", elapsed=",
          elapsed,
          "s, max_age=",
          max_age_val,
          "s, leeway=",
          leeway,
          "s"
        )
      ))
    }
  }
  invisible(NULL)
}

#' Check the ID token binding to the access token
#'
#' Check any supplied hash with the signing algorithm and verified curve.
#'
#' @param signed Signature evidence and claims from the ID token.
#' @param expected_access_token Access token received with the ID token.
#' @param at_hash_required Whether the provider must supply an access token
#'   hash.
#' @return Invisibly returns `NULL` on success.
#' @keywords internal
#' @noRd
validate_id_token_access_hash <- function(
  signed,
  expected_access_token,
  at_hash_required
) {
  payload <- signed[["payload"]]
  alg <- signed[["alg"]]
  verified_eddsa_curve <- signed[["curve"]]
  if (isTRUE(at_hash_required) && !"at_hash" %in% names(payload)) {
    err_id_token(
      "ID token missing required at_hash claim (id_token_at_hash_required = TRUE)"
    )
  }
  if ("at_hash" %in% names(payload)) {
    if (!is_valid_string(payload[["at_hash"]])) {
      err_id_token(
        "at_hash claim must be a single non-empty string when present"
      )
    }
    if (!is_valid_string(expected_access_token)) {
      err_id_token(
        "ID token contains at_hash claim but no access token was provided for validation"
      )
    }
    if (identical(alg, "EdDSA") && !signed[["signature_verified"]]) {
      err_id_token(c(
        "x" = paste(
          "Cannot validate EdDSA at_hash when signature verification is skipped"
        ),
        "i" = "Exact EdDSA at_hash validation requires a verified key or JWK to resolve the concrete curve"
      ))
    }
    if (
      identical(alg, "EdDSA") &&
        identical(canonicalize_eddsa_curve(verified_eddsa_curve), "Ed448")
    ) {
      err_id_token(c(
        "x" = "Cannot validate Ed448 at_hash with the current crypto bindings",
        "i" = "A present at_hash claim must be validated even when its presence was not required",
        "i" = "Current crypto bindings do not expose the exact SHAKE256 mapping needed for Ed448"
      ))
    } else {
      computed <- compute_at_hash(
        expected_access_token,
        alg,
        eddsa_curve = verified_eddsa_curve
      )
      if (!constant_time_compare(computed, payload[["at_hash"]])) {
        err_id_token(
          "at_hash claim does not match the access token (OIDC Core 3.1.3.8)"
        )
      }
    }
  }
  invisible(NULL)
}

# Apple documents Boolean and exact string representations. Apply the same
# accommodation during validation and public claim access, only for an
# authenticated Apple issuer. The compact signed JWT remains unchanged.
normalize_authenticated_id_token_claims <- function(
  payload,
  issuer,
  signature_verified
) {
  if (
    isTRUE(signature_verified) &&
      identical(issuer, "https://appleid.apple.com") &&
      identical(payload[["iss"]], issuer) &&
      is.character(payload[["email_verified"]]) &&
      length(payload[["email_verified"]]) == 1L &&
      payload[["email_verified"]] %in% c("true", "false")
  ) {
    payload[["email_verified"]] <- identical(
      payload[["email_verified"]],
      "true"
    )
  }
  payload
}

## 1.2 Numeric claim helpers ---------------------------------------------------

#' Internal: validate an OpenID Connect Subject Identifier
#'
#' @param x Candidate `sub` claim value.
#' @return `TRUE` for a non-empty ASCII string of at most 255 characters.
#' @keywords internal
#' @noRd
is_valid_oidc_sub <- function(x) {
  if (!is_valid_string(x) || nchar(x, type = "chars") > 255L) {
    return(FALSE)
  }

  bytes <- as.integer(charToRaw(enc2utf8(x)))
  length(bytes) > 0L && all(bytes <= 127L)
}

#' Internal: check for one finite numeric scalar
#'
#' Used by `validate_id_token()` to keep repeated numeric-claim checks concise
#' while preserving a single shared definition of "single finite number".
#'
#' @param x Candidate value.
#' @return `TRUE` when `x` is numeric, length 1, finite, and not `NA`;
#'   otherwise `FALSE`.
#' @keywords internal
#' @noRd
jwt_is_single_finite_number <- function(x) {
  is.numeric(x) && length(x) == 1 && is.finite(x) && !is.na(x)
}

## 1.3 EdDSA and at_hash helpers -----------------------------------------------

#' Normalize an EdDSA curve label
#'
#' Used by `resolve_verified_eddsa_curve()` and EdDSA `at_hash` helpers so
#' curve-dependent digest rules operate on one canonical label.
#'
#' @param eddsa_curve Curve name to normalize.
#' @return Normalized curve label, or `NULL` when the curve is unsupported.
#' @keywords internal
#' @noRd
canonicalize_eddsa_curve <- function(eddsa_curve) {
  if (
    !is.character(eddsa_curve) ||
      length(eddsa_curve) != 1L ||
      is.na(eddsa_curve) ||
      !nzchar(eddsa_curve)
  ) {
    return(NULL)
  }

  if (identical(eddsa_curve, "Ed25519")) {
    return("Ed25519")
  }
  if (identical(eddsa_curve, "Ed448")) {
    return("Ed448")
  }

  NULL
}

#' Resolve the verified EdDSA curve
#'
#' Used by `validate_id_token()` before EdDSA `at_hash` validation needs the
#' concrete verified curve rather than the generic `EdDSA` algorithm label.
#'
#' @param jwk Optional JWK used for verification.
#' @param key Optional openssl key object used for verification.
#' @return Normalized curve label, or `NULL` when the verified curve cannot be
#'   determined.
#' @keywords internal
#' @noRd
resolve_verified_eddsa_curve <- function(jwk = NULL, key = NULL) {
  # Prefer the JWK curve because it is explicit and survives key conversion.
  if (is.list(jwk)) {
    curve <- canonicalize_eddsa_curve(jwk[["crv"]] %||% NULL)
    if (!is.null(curve)) {
      return(curve)
    }
  }

  if (!is.null(key)) {
    if (inherits(key, "ed25519")) {
      return("Ed25519")
    }
    if (inherits(key, "ed448")) {
      return("Ed448")
    }
  }

  NULL
}

#' Compute at_hash value per OIDC Core section 3.1.3.8
#'
#' Takes the left-most half of the hash of the access token ASCII octets
#' using the hash algorithm from the JWT alg header, then base64url-encodes it.
#' For `EdDSA`, the generic JWT alg is not sufficient; callers must provide the
#' concrete verified curve so the digest policy is explicit.
#'
#' @param access_token The access token string.
#' @param alg The JWT algorithm (e.g., "RS256", "ES384", "RS512").
#' @param eddsa_curve Optional concrete EdDSA curve (`"Ed25519"` or `"Ed448"`).
#' @return A base64url-encoded string representing the at_hash.
#' @keywords internal
#' @noRd
compute_at_hash <- function(access_token, alg, eddsa_curve = NULL) {
  stopifnot(is_valid_string(access_token), is_valid_string(alg))
  alg <- toupper(alg)

  # Map JWT alg to hash function per RFC 7518:
  # *256 -> SHA-256, *384 -> SHA-384, *512 -> SHA-512
  hash_fn <- if (identical(alg, "ED25519")) {
    openssl::sha512
  } else if (grepl("256", alg, fixed = TRUE)) {
    openssl::sha256
  } else if (grepl("384", alg, fixed = TRUE)) {
    openssl::sha384
  } else if (grepl("512", alg, fixed = TRUE)) {
    openssl::sha512
  } else if (identical(alg, "EDDSA")) {
    curve <- canonicalize_eddsa_curve(eddsa_curve)
    if (is.null(curve)) {
      err_id_token(c(
        "x" = "Cannot validate EdDSA at_hash without the resolved verified curve",
        "i" = "Expected Ed25519 or Ed448 from the key or JWK that verified the token"
      ))
    }

    if (identical(curve, "Ed25519")) {
      openssl::sha512
    } else {
      err_id_token(c(
        "x" = "Ed448 at_hash validation is not yet supported",
        "i" = "This runtime does not expose the SHAKE256 helper needed for exact Ed448 mapping"
      ))
    }
  } else {
    err_id_token(paste0(
      "Cannot determine hash algorithm for at_hash from alg: ",
      alg
    ))
  }
  full_hash <- hash_fn(charToRaw(access_token))
  # Take the left-most half of the hash octets
  hash_bytes <- as.raw(full_hash)
  left_half <- hash_bytes[seq_len(length(hash_bytes) %/% 2L)]
  base64url_encode(left_half)
}
