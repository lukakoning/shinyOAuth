# 1 Verify a signed UserInfo response ------------------------------------------

#' Internal: decode JWT-encoded userinfo response (OIDC Core §5.3.2)
#'
#' When the UserInfo endpoint returns Content-Type: application/jwt, the
#' response body is a signed (and optionally encrypted) JWT whose payload
#' contains the claims.
#'
#' Per §5.3.2, if the JWT is signed, the claims MUST include `iss` (matching
#' the OP's Issuer Identifier) and `aud` (matching or including the RP's
#' Client ID). These are validated after successful signature verification.
#'
#' Encrypted JWTs (JWE, 5-part compact serialization) are detected and
#' rejected with a clear error since JWE decryption is not supported.
#'
#' Signature verification uses the provider's `userinfo_allowed_algs` (filtered to
#' asymmetric algorithms) and fail-closes unconditionally: if the JWKS
#' cannot be fetched, no compatible keys exist, or all candidate keys fail
#' verification, an error is raised.
#'
#' Verification is always enforced when a JWT response is received,
#' regardless of `userinfo_signed_jwt_required`. That flag only controls
#' whether the response *must* be `application/jwt` (vs. JSON).
#' `alg=none` is always rejected unless the testing-only softener
#' `allow_unsigned_userinfo_jwt()` permits it (requires test or interactive mode).
#' Unparseable headers, missing issuer/JWKS infrastructure, and algorithms
#' not in `userinfo_allowed_algs` all raise errors with audit events.
#'
#' @param resp An httr2 response object with a JWT body.
#' @param oauth_client An OAuthClient object (used for JWKS-based verification).
#' @param shiny_session Optional pre-captured Shiny session context for audit
#'   events emitted during JWT validation.
#' @return A named list of userinfo claims.
#' @keywords internal
#' @noRd
decode_userinfo_jwt <- function(
  resp,
  oauth_client,
  shiny_session = NULL
) {
  jwt_str <- httr2::resp_body_string(resp)

  if (!is_valid_string(jwt_str)) {
    err_userinfo("UserInfo JWT response body is empty")
  }

  # Trim whitespace that some servers may include
  jwt_str <- trimws(jwt_str)

  # Detect JWE (encrypted JWT): 5 dot-separated parts per RFC 7516 §3.
  # We do not support JWE decryption; surface a clear error.
  n_parts <- length(strsplit(jwt_str, ".", fixed = TRUE)[[1]])
  if (n_parts == 5L) {
    audit_userinfo_event(
      oauth_client,
      status = "userinfo_jwt_encrypted",
      shiny_session = shiny_session
    )
    err_userinfo(c(
      "x" = "UserInfo response is an encrypted JWT (JWE)",
      "i" = "JWE decryption is not supported; configure the provider to return signed-only or plain JSON userinfo"
    ))
  }

  prov <- oauth_client@provider

  # Parse JWT header — always required for application/jwt responses.
  # If the header cannot be parsed, the JWT cannot be verified or trusted.
  header <- try(parse_jwt_header(jwt_str), silent = TRUE)

  if (inherits(header, "try-error")) {
    audit_userinfo_event(
      oauth_client,
      status = "userinfo_jwt_header_parse_failed",
      shiny_session = shiny_session
    )
    err_userinfo(
      c(
        "x" = "UserInfo JWT header could not be parsed",
        "i" = "A well-formed JWT header is required for verification (OIDC Core 5.3.2)"
      ),
      context = safe_parse_failure_context(
        jwt_str,
        "userinfo_jwt_header",
        attr(header, "condition", exact = TRUE)
      )
    )
  }

  header_fields <- tryCatch(
    validate_jose_header_fields(header, err_userinfo),
    shinyOAuth_userinfo_error = function(e) {
      audit_userinfo_event(
        oauth_client,
        status = "userinfo_jwt_header_invalid",
        shiny_session = shiny_session
      )
      stop(e)
    }
  )
  # Defense-in-depth: if a typ header is present, require it to be exactly
  # "JWT" per RFC 7519. Many providers omit typ; that is still allowed.
  # RFC 7515 s4.1.11: also reject critical header parameters we do not support.
  enforce_inbound_jwt_header_policy(
    header_fields,
    err_userinfo,
    on_typ_invalid = function() {
      audit_userinfo_event(
        oauth_client,
        status = "userinfo_jwt_typ_invalid",
        shiny_session = shiny_session
      )
    }
  )

  alg <- header_fields[["alg"]]
  kid <- header_fields[["kid"]]

  # Always reject alg=none — unsigned JWTs cannot be trusted for userinfo.

  # Testing-only escape hatch, gated via allow_unsigned_userinfo_jwt() softener
  if (identical(alg, "none")) {
    if (allow_unsigned_userinfo_jwt()) {
      payload <- parse_jwt_payload(jwt_str)
      return(as.list(payload))
    }
    audit_userinfo_event(
      oauth_client,
      status = "userinfo_jwt_unsigned",
      shiny_session = shiny_session,
      extra = list(jwt_alg = alg)
    )
    err_userinfo(c(
      "x" = "UserInfo JWT uses alg=none which is not allowed (OIDC Core 5.3.2)",
      "i" = "The provider must sign userinfo JWTs with an asymmetric algorithm"
    ))
  }

  # Use provider's UserInfo signing policy for algorithm enforcement (filtering to
  # asymmetric only, since HMAC is not supported for userinfo JWTs)
  asymmetric_algs <- intersect(
    vapply(
      prov@userinfo_allowed_algs %||% prov@allowed_algs,
      canonicalize_jws_alg,
      character(1)
    ),
    c(
      "RS256",
      "RS384",
      "RS512",
      "ES256",
      "ES384",
      "ES512",
      "Ed25519",
      "EdDSA"
    )
  )

  # Always enforce algorithm is in allowed asymmetric algs
  if (!(alg %in% asymmetric_algs)) {
    audit_userinfo_event(
      oauth_client,
      status = "userinfo_jwt_alg_rejected",
      shiny_session = shiny_session,
      extra = list(jwt_alg = alg)
    )
    err_userinfo(c(
      protocol_diagnostic_message(
        "UserInfo JWT algorithm is not in provider's allowed asymmetric algorithms",
        alg
      ),
      "i" = paste0(
        "Allowed algorithms: ",
        paste(asymmetric_algs, collapse = ", ")
      ),
      "i" = "Adjust the provider's userinfo_allowed_algs if this algorithm should be permitted"
    ))
  }

  # Issuer must be configured for JWKS-based verification
  if (!is_valid_string(prov@issuer) || is.na(prov@issuer)) {
    audit_userinfo_event(
      oauth_client,
      status = "userinfo_jwt_no_issuer",
      shiny_session = shiny_session
    )
    err_userinfo(c(
      "x" = "Provider issuer is not configured but is required for UserInfo JWT verification",
      "i" = "A valid issuer URL is required for JWKS-based signature verification (OIDC Core 5.3.2)",
      "i" = "Set the provider's issuer (or use OIDC discovery) to enable JWKS verification"
    ))
  }

  # Verify signature against JWKS
  jwks <- try(
    fetch_client_jwks(
      oauth_client,
      prov@issuer,
      prov@jwks_cache,
      pins = prov@jwks_pins %||% character(),
      pin_mode = prov@jwks_pin_mode %||% "any",
      provider = prov
    ),
    silent = TRUE
  )
  if (inherits(jwks, "try-error")) {
    # JWKS fetch failed — fail closed.
    audit_userinfo_event(
      oauth_client,
      status = "userinfo_jwt_jwks_fetch_failed",
      shiny_session = shiny_session
    )
    err_userinfo(c(
      "x" = "UserInfo JWT signature could not be verified: JWKS fetch failed",
      "i" = "The provider JWKS endpoint could not be reached or returned an error",
      "i" = "Signature verification is required for signed UserInfo JWTs (OIDC Core 5.3.2)"
    ))
  }
  checked <- verify_jwt_with_rotation(
    jwt_str,
    alg,
    kid,
    jwks,
    prov@jwks_pins %||% character(),
    filter_keys = function(keys) {
      filter_jwks_for_alg(
        keys,
        alg,
        client_rsa_signature_algorithms(oauth_client, asymmetric_algs)
      )
    },
    refresh = function() {
      refreshed <- try(
        force_refresh_client_jwks(
          oauth_client,
          prov@issuer,
          prov@jwks_cache,
          pins = prov@jwks_pins %||% character(),
          pin_mode = prov@jwks_pin_mode %||% "any",
          provider = prov
        ),
        silent = TRUE
      )
      if (!inherits(refreshed, "try-error")) refreshed
    },
    unknown_kid = NULL
  )
  verified_key <- checked[["verified"]]
  if (!is.null(verified_key)) {
    claims <- try(parse_jwt_payload(jwt_str), silent = TRUE)
    if (inherits(claims, "try-error")) {
      audit_userinfo_event(
        oauth_client,
        status = "userinfo_jwt_payload_parse_failed",
        shiny_session = shiny_session
      )
      err_userinfo(
        "UserInfo JWT payload could not be parsed",
        context = safe_parse_failure_context(
          jwt_str,
          "userinfo_jwt_payload",
          attr(claims, "condition", exact = TRUE)
        )
      )
    }

    claims <- as.list(claims)
    # §5.3.2 MUST: signed userinfo MUST contain iss matching the
    # OP's Issuer Identifier and aud matching/including the RP's
    # Client ID. Temporal validation is delegated here so provider leeway
    # is applied consistently across signed UserInfo JWT verification.
    validate_signed_userinfo_claims(
      claims,
      expected_issuer = prov@issuer,
      expected_client_id = oauth_client@client_id,
      oauth_client = oauth_client,
      shiny_session = shiny_session
    )
    validate_userinfo_json_claim_types(claims, oauth_client, shiny_session)
    return(claims)
  }

  if (checked[["candidates"]] > 0L) {
    # Candidate keys existed but none verified the signature —
    # this indicates tampering or serious misconfiguration.
    audit_userinfo_event(
      oauth_client,
      status = "userinfo_jwt_signature_invalid",
      shiny_session = shiny_session
    )
    err_userinfo(c(
      "x" = "UserInfo JWT signature is invalid",
      "i" = "Signature could not be verified against any candidate JWKS key"
    ))
  }
  # No compatible candidate keys in JWKS — fail closed.
  audit_userinfo_event(
    oauth_client,
    status = "userinfo_jwt_no_matching_key",
    shiny_session = shiny_session
  )
  err_userinfo(c(
    "x" = "UserInfo JWT signature could not be verified: no compatible keys in provider JWKS",
    "i" = "Signature verification is required for signed UserInfo JWTs (OIDC Core 5.3.2)"
  ))
}

# 2 Validate signed UserInfo claims --------------------------------------------

#' Internal: validate required and temporal claims in a signed UserInfo JWT
#'
#' Used after a signed UserInfo JWT has been parsed and its signature has been
#' verified.
#'
#' @param claims Named list of JWT claims.
#' @param expected_issuer The OP's Issuer Identifier URL.
#' @param expected_client_id The RP's Client ID.
#' @param oauth_client Optional OAuth client used for policy and auditing.
#' @param shiny_session Optional Shiny session context for audit events.
#' @return Invisibly returns `TRUE` on success. Otherwise this function raises a
#'   UserInfo error.
#' @keywords internal
#' @noRd
validate_signed_userinfo_claims <- function(
  claims,
  expected_issuer,
  expected_client_id,
  oauth_client = NULL,
  shiny_session = NULL
) {
  now <- floor(as.numeric(Sys.time()))
  lwe <- if (!is.null(oauth_client)) {
    as.numeric(oauth_client@provider@leeway %||% 0)
  } else {
    0
  }
  if (!is.finite(lwe) || is.na(lwe) || length(lwe) != 1L) {
    lwe <- 0
  }

  # sub MUST always be returned in the UserInfo Response (OIDC Core §5.3)
  sub <- claims[["sub"]]
  if (!is_valid_oidc_sub(sub)) {
    if (!is.null(oauth_client)) {
      audit_userinfo_event(
        oauth_client,
        status = "userinfo_jwt_missing_sub",
        shiny_session = shiny_session
      )
    }
    err_userinfo(c(
      "x" = "Signed UserInfo JWT has a missing or invalid 'sub' claim"
    ))
  }

  # iss MUST be present and match the OP's Issuer Identifier
  iss <- claims[["iss"]]
  if (!is_valid_string(iss)) {
    if (!is.null(oauth_client)) {
      audit_userinfo_event(
        oauth_client,
        status = "userinfo_jwt_missing_iss",
        shiny_session = shiny_session
      )
    }
    err_userinfo(c(
      "x" = "Signed UserInfo JWT missing required 'iss' claim (OIDC Core 5.3.2)"
    ))
  }
  # Strict string equality — no trailing-slash normalization (OIDC Core §3.1.3.7).
  if (!identical(iss, expected_issuer)) {
    if (!is.null(oauth_client)) {
      audit_userinfo_event(
        oauth_client,
        status = "userinfo_jwt_iss_mismatch",
        shiny_session = shiny_session
      )
    }
    err_claim_validation(
      "Signed UserInfo JWT 'iss' claim does not match provider issuer (OIDC Core 5.3.2)",
      claim = "iss",
      expected = expected_issuer,
      received = iss,
      error = err_userinfo
    )
  }

  # aud MUST be or include the RP's Client ID
  aud <- normalize_jwt_audience(claims[["aud"]])
  if (
    is.null(aud) ||
      (is.character(aud) && (length(aud) == 0L || !any(nzchar(aud))))
  ) {
    if (!is.null(oauth_client)) {
      audit_userinfo_event(
        oauth_client,
        status = "userinfo_jwt_missing_aud",
        shiny_session = shiny_session
      )
    }
    err_userinfo(c(
      "x" = "Signed UserInfo JWT missing required 'aud' claim (OIDC Core 5.3.2)"
    ))
  }
  if (!is.character(aud) || !(expected_client_id %in% aud)) {
    if (!is.null(oauth_client)) {
      audit_userinfo_event(
        oauth_client,
        status = "userinfo_jwt_aud_mismatch",
        shiny_session = shiny_session
      )
    }
    err_claim_validation(
      "Signed UserInfo JWT 'aud' claim does not include client_id (OIDC Core 5.3.2)",
      claim = "aud",
      expected = expected_client_id,
      received = aud,
      error = err_userinfo
    )
  }

  required_temporal_claims <- if (!is.null(oauth_client)) {
    unique(tolower(
      oauth_client@userinfo_jwt_required_time_claims %||% character(0)
    ))
  } else {
    character(0)
  }
  claim_names <- names(claims) %||% character(0)
  missing_temporal_claims <- setdiff(
    required_temporal_claims,
    claim_names
  )
  if (length(missing_temporal_claims) > 0) {
    fail_signed_userinfo_claim_validation(
      status = "userinfo_jwt_missing_required_temporal_claims",
      bullets = c(
        "x" = paste0(
          "Signed UserInfo JWT missing required temporal claim(s): ",
          paste(missing_temporal_claims, collapse = ", ")
        ),
        "i" = paste(
          "Configure userinfo_jwt_required_time_claims = character(0) to accept signed UserInfo JWTs without those temporal claims."
        )
      ),
      oauth_client = oauth_client,
      shiny_session = shiny_session
    )
  }

  if ("exp" %in% claim_names) {
    if (!jwt_is_single_finite_number(claims[["exp"]])) {
      fail_signed_userinfo_claim_validation(
        status = "userinfo_jwt_invalid_exp",
        bullets = c(
          "x" = "Signed UserInfo JWT 'exp' claim must be a single finite number when present"
        ),
        oauth_client = oauth_client,
        shiny_session = shiny_session
      )
    }

    exp_val <- as.numeric(claims[["exp"]])
    if (exp_val <= (now - lwe)) {
      fail_signed_userinfo_claim_validation(
        status = "userinfo_jwt_expired",
        bullets = c(
          "x" = "Signed UserInfo JWT expired",
          "i" = paste0(
            "exp=",
            exp_val,
            ", now=",
            now,
            ", leeway=",
            lwe,
            "s"
          )
        ),
        oauth_client = oauth_client,
        shiny_session = shiny_session
      )
    }
  }

  if ("iat" %in% claim_names) {
    if (!jwt_is_single_finite_number(claims[["iat"]])) {
      fail_signed_userinfo_claim_validation(
        status = "userinfo_jwt_invalid_iat",
        bullets = c(
          "x" = "Signed UserInfo JWT 'iat' claim must be a single finite number when present"
        ),
        oauth_client = oauth_client,
        shiny_session = shiny_session
      )
    }

    iat_val <- as.numeric(claims[["iat"]])
    if ("exp" %in% claim_names && iat_val > exp_val) {
      fail_signed_userinfo_claim_validation(
        status = "userinfo_jwt_invalid_iat",
        bullets = c(
          "x" = "Signed UserInfo JWT iat claim must not be after exp"
        ),
        oauth_client = oauth_client,
        shiny_session = shiny_session
      )
    }
    if (iat_val > (now + lwe)) {
      fail_signed_userinfo_claim_validation(
        status = "userinfo_jwt_iat_future",
        bullets = c(
          "x" = "Signed UserInfo JWT issued in the future",
          "i" = paste0(
            "iat=",
            iat_val,
            ", now=",
            now,
            ", leeway=",
            lwe,
            "s"
          )
        ),
        oauth_client = oauth_client,
        shiny_session = shiny_session
      )
    }
  }

  if ("nbf" %in% claim_names) {
    if (!jwt_is_single_finite_number(claims[["nbf"]])) {
      fail_signed_userinfo_claim_validation(
        status = "userinfo_jwt_invalid_nbf",
        bullets = c(
          "x" = "Signed UserInfo JWT 'nbf' claim must be a single finite number when present"
        ),
        oauth_client = oauth_client,
        shiny_session = shiny_session
      )
    }

    nbf_val <- as.numeric(claims[["nbf"]])
    if ("exp" %in% claim_names && nbf_val > exp_val) {
      fail_signed_userinfo_claim_validation(
        status = "userinfo_jwt_invalid_nbf",
        bullets = c(
          "x" = "Signed UserInfo JWT nbf claim must not be after exp"
        ),
        oauth_client = oauth_client,
        shiny_session = shiny_session
      )
    }
    if (nbf_val > (now + lwe)) {
      fail_signed_userinfo_claim_validation(
        status = "userinfo_jwt_nbf_future",
        bullets = c(
          "x" = "Signed UserInfo JWT not yet valid (nbf)",
          "i" = paste0(
            "nbf=",
            nbf_val,
            ", now=",
            now,
            ", leeway=",
            lwe,
            "s"
          )
        ),
        oauth_client = oauth_client,
        shiny_session = shiny_session
      )
    }
  }

  invisible(TRUE)
}

#' Internal: fail one signed UserInfo claim validation check
#'
#' Used by `validate_signed_userinfo_claims()` so audit status emission and the
#' final `err_userinfo()` call stay aligned for every claim-validation failure.
#'
#' @param status Audit status string.
#' @param bullets Bullet vector passed to `err_userinfo()`.
#' @param oauth_client Optional OAuth client used for auditing.
#' @param shiny_session Optional Shiny session context for audit events.
#' @return No return value; always raises a UserInfo error.
#' @keywords internal
#' @noRd
fail_signed_userinfo_claim_validation <- function(
  status,
  bullets,
  oauth_client = NULL,
  shiny_session = NULL
) {
  if (!is.null(oauth_client)) {
    audit_userinfo_event(
      oauth_client,
      status = status,
      shiny_session = shiny_session
    )
  }
  err_userinfo(bullets)
}
