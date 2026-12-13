# 1 Token endpoint credentials -------------------------------------------------

#' Check token endpoint credentials
#'
#' Use the authentication style and PKCE policy to determine which
#' credentials are required.
#'
#' @param self The [OAuthClient] being validated.
#' @param tok_style Normalized token endpoint authentication style.
#' @return The first validation problem or `NULL`.
#' @keywords internal
#' @noRd
client_credentials_problem <- function(self, tok_style) {
  signing_algs_problem <- endpoint_auth_signing_algs_problem(
    self@provider,
    "token",
    tok_style
  )
  if (!is.null(signing_algs_problem)) {
    return(signing_algs_problem)
  }
  if (client_uses_mtls_endpoint(self)) {
    problem <- provider_discovery_problem(
      self@provider,
      "mtls_endpoint_aliases.token_endpoint"
    )
    if (!is.null(problem)) {
      return(problem)
    }
  }
  uses_pkce <- isTRUE(self@provider@use_pkce)
  if (identical(tok_style, "header")) {
    # For client_secret_basic (header) auth, a non-empty secret is required
    if (!is_valid_string(self@client_secret)) {
      return(
        "OAuthClient: client_secret is required when token_auth_style = 'header'"
      )
    }
  } else if (identical(tok_style, "body")) {
    # Manual PKCE providers may accept client_id alone. Discovery must
    # advertise public authentication for that form of the request.
    if (uses_pkce && !is_valid_string(self@client_secret)) {
      method <- resolve_endpoint_auth_method(
        self@provider,
        "token",
        client = self
      )
      if (!is.null(method[["problem"]])) {
        return(paste("OAuthClient: token", method[["problem"]]))
      }
    }
    if (!uses_pkce && !is_valid_string(self@client_secret)) {
      return(
        "OAuthClient: client_secret is required unless using PKCE with token_auth_style = 'body'"
      )
    }
  } else if (identical(tok_style, "public")) {
    # Public clients send only client_id at the token endpoint.
  } else if (identical(tok_style, "client_secret_jwt")) {
    # JWT HMAC client assertion requires a non-empty client_secret
    if (!is_valid_string(self@client_secret)) {
      return(
        "OAuthClient: client_secret is required when token_auth_style = 'client_secret_jwt'"
      )
    }
  } else if (identical(tok_style, "private_key_jwt")) {
    # Asymmetric client assertion requires a private key
    if (is.null(self@client_assertion_private_key)) {
      return(
        "OAuthClient: client_assertion_private_key is required when token_auth_style = 'private_key_jwt'"
      )
    }
    # Basic sanity: if a character was supplied, must look like a PEM
    if (is.character(self@client_assertion_private_key)) {
      pem <- paste(self@client_assertion_private_key, collapse = "\n")
      # Accept PKCS#1 ("BEGIN RSA PRIVATE KEY" / "BEGIN EC PRIVATE KEY")
      # and PKCS#8 ("BEGIN PRIVATE KEY"). Make the RSA/EC prefix optional.
      if (
        !grepl(
          "BEGIN (?:RSA |EC )?PRIVATE KEY",
          pem,
          ignore.case = TRUE,
          perl = TRUE
        )
      ) {
        return(
          "OAuthClient: client_assertion_private_key must be a PEM string (BEGIN ... PRIVATE KEY) or an openssl::key"
        )
      }
    }
  }
  NULL
}

#' Check secrets for ID token validation
#'
#' Check the secret against the selected HMAC verification algorithm.
#'
#' @param self The [OAuthClient] being validated.
#' @return The first validation problem or `NULL`.
#' @keywords internal
#' @noRd
client_id_token_secret_problem <- function(self) {
  # Fail fast: HS* ID token verification requires a strong client_secret.
  #
  # For PKCE/public clients, client_secret may legitimately be empty for token
  # exchange (token_auth_style = 'body' with PKCE or token_auth_style =
  # 'public'), but if the provider allows HS* ID token algs and the flow may
  # validate ID tokens (id_token_validation or use_nonce), validate_id_token()
  # will later error when client_secret is missing/too short.
  aa <- toupper(as.character(self@provider@allowed_algs %||% character(0)))
  hs_algs <- c("HS256", "HS384", "HS512")
  hs_algs_enabled <- intersect(hs_algs, aa)
  should_validate_id_token <-
    isTRUE(self@provider@id_token_validation) ||
    isTRUE(self@provider@use_nonce)
  if (should_validate_id_token) {
    problem <- provider_discovery_problem(
      self@provider,
      "id_token_signing_alg_values_supported"
    )
    if (!is.null(problem)) {
      return(problem)
    }
  }
  if (length(hs_algs_enabled) > 0 && isTRUE(should_validate_id_token)) {
    if (length(hs_algs_enabled) != 1L) {
      return(
        "OAuthClient: HS* ID token validation requires exactly one HS algorithm per client_secret (RFC 8725 section 3.1)"
      )
    }
    if (!is_valid_string(self@client_secret)) {
      return(
        "OAuthClient: client_secret is required for HS* ID token validation when id_token_validation or use_nonce is enabled"
      )
    }
    required_hs_bytes <- max(vapply(
      hs_algs_enabled,
      min_hmac_key_bytes,
      integer(1)
    ))
    if (length(hmac_secret_bytes(self@client_secret)) < required_hs_bytes) {
      return(
        paste0(
          "OAuthClient: HS* ID token validation requires client_secret >= ",
          required_hs_bytes,
          " bytes for the configured allowed_algs"
        )
      )
    }
  }
  NULL
}

#' Check client assertion settings
#'
#' Check the signing algorithm, key and audience against the token endpoint
#' policy.
#'
#' @param self The [OAuthClient] being validated.
#' @param tok_style Normalized token endpoint authentication style.
#' @return The first validation problem or `NULL`.
#' @keywords internal
#' @noRd
client_assertion_problem <- function(self, tok_style) {
  # If an explicit client_assertion_alg is provided, validate compatibility
  # with the configured token authentication style so we fail fast with a
  # clear input error rather than later inside JWT signing.
  client_assertion_alg <- NA_character_
  if (!is.null(self@client_assertion_alg)) {
    caa_raw <- self@client_assertion_alg
    if (!is.character(caa_raw) || length(caa_raw) != 1L) {
      return(
        "OAuthClient: client_assertion_alg must be a scalar character string (or NULL to omit)"
      )
    }
    alg_chr <- caa_raw
    if (!is.na(alg_chr) && nzchar(alg_chr)) {
      client_assertion_alg <- canonicalize_jws_alg(alg_chr)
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
      if (
        identical(tok_style, "client_secret_jwt") &&
          !(client_assertion_alg %in% allowed_hmac)
      ) {
        return(paste0(
          "OAuthClient: client_assertion_alg '",
          client_assertion_alg,
          "' is incompatible with token_auth_style = 'client_secret_jwt' (expected one of: ",
          paste(allowed_hmac, collapse = ", "),
          ")"
        ))
      }
      if (
        identical(tok_style, "private_key_jwt") &&
          !(client_assertion_alg %in% allowed_asym)
      ) {
        return(paste0(
          "OAuthClient: client_assertion_alg '",
          client_assertion_alg,
          "' is incompatible with token_auth_style = 'private_key_jwt' (expected one of: ",
          paste(allowed_asym, collapse = ", "),
          ")"
        ))
      }
      if (identical(tok_style, "private_key_jwt")) {
        key0 <- try(
          normalize_private_key_input(self@client_assertion_private_key),
          silent = TRUE
        )
        if (inherits(key0, "try-error")) {
          return(
            "OAuthClient: client_assertion_private_key could not be parsed for client_assertion_alg validation"
          )
        }
        if (
          !private_key_can_sign_jws_alg(
            key0,
            client_assertion_alg,
            typ = "JWT"
          )
        ) {
          return(paste0(
            "OAuthClient: client_assertion_alg '",
            client_assertion_alg,
            "' is incompatible with the provided private key"
          ))
        }
      }
    }
  }

  if (
    identical(tok_style, "private_key_jwt") &&
      (is.na(client_assertion_alg) || !nzchar(client_assertion_alg))
  ) {
    key0 <- try(
      normalize_private_key_input(self@client_assertion_private_key),
      silent = TRUE
    )
    if (inherits(key0, "try-error")) {
      return(
        "OAuthClient: client_assertion_private_key could not be parsed for client_assertion_alg validation"
      )
    }

    inferred_alg <- try(
      choose_default_alg_for_private_key(key0),
      silent = TRUE
    )
    if (inherits(inferred_alg, "try-error")) {
      return(paste(
        "OAuthClient: could not determine a compatible default",
        "client_assertion_alg from client_assertion_private_key",
        "(outbound private-key JWT signing currently supports RSA, ECDSA, and Ed25519 private keys only)"
      ))
    }
  }

  resolved_client_assertion_alg <- if (
    identical(tok_style, "client_secret_jwt")
  ) {
    if (!is.na(client_assertion_alg) && nzchar(client_assertion_alg)) {
      client_assertion_alg
    } else {
      "HS256"
    }
  } else {
    client_assertion_alg
  }

  provider_client_assertion_algs <- toupper(as.character(
    self@provider@token_endpoint_auth_signing_alg_values_supported %||%
      character(0)
  ))
  if (
    length(provider_client_assertion_algs) > 0 &&
      (identical(tok_style, "client_secret_jwt") ||
        identical(tok_style, "private_key_jwt"))
  ) {
    resolved_client_assertion_alg <- if (
      !is.na(resolved_client_assertion_alg) &&
        nzchar(resolved_client_assertion_alg)
    ) {
      resolved_client_assertion_alg
    } else {
      inferred_alg <- try(
        {
          key0 <- normalize_private_key_input(self@client_assertion_private_key)
          choose_default_alg_for_private_key(key0)
        },
        silent = TRUE
      )
      if (inherits(inferred_alg, "try-error")) {
        return(
          paste(
            "OAuthClient: could not determine a compatible default",
            "client_assertion_alg from client_assertion_private_key"
          )
        )
      }
      toupper(as.character(inferred_alg))
    }

    if (
      !(toupper(resolved_client_assertion_alg) %in%
        provider_client_assertion_algs)
    ) {
      return(paste0(
        "OAuthClient: client_assertion_alg '",
        resolved_client_assertion_alg,
        "' is not supported by provider token_endpoint_auth_signing_alg_values_supported"
      ))
    }
  }

  if (identical(tok_style, "client_secret_jwt")) {
    min_secret_bytes <- min_hmac_key_bytes(resolved_client_assertion_alg)
    if (length(hmac_secret_bytes(self@client_secret)) < min_secret_bytes) {
      return(paste0(
        "OAuthClient: client_secret_jwt with client_assertion_alg '",
        resolved_client_assertion_alg,
        "' requires client_secret >= ",
        min_secret_bytes,
        " bytes"
      ))
    }
  }

  if (!valid_client_assertion_typ(self@client_assertion_typ)) {
    return(
      "OAuthClient: client_assertion_typ must be a non-empty JWT media type without whitespace or control characters"
    )
  }

  # Validate client_assertion_audience when provided
  caa <- self@client_assertion_audience %||% NA_character_
  if (!is.character(caa) || length(caa) != 1L) {
    return(
      "OAuthClient: client_assertion_audience must be a scalar character string (or NULL/NA to omit)"
    )
  }
  if (!is.na(caa) && !nzchar(caa)) {
    return(
      "OAuthClient: client_assertion_audience must be non-empty when provided (use NULL or NA to omit)"
    )
  }
  NULL
}


# 2 Sender constraints ---------------------------------------------------------

#' Check DPoP settings
#'
#' Check the proof key, advertised algorithms and required token binding.
#'
#' @param self The [OAuthClient] being validated.
#' @return The first validation problem or `NULL`.
#' @keywords internal
#' @noRd
client_dpop_problem <- function(self) {
  # Validate DPoP configuration when provided.
  if (!is.null(self@dpop_private_key)) {
    if (is.character(self@dpop_private_key)) {
      pem <- paste(self@dpop_private_key, collapse = "\n")
      if (
        !grepl(
          "BEGIN (?:RSA |EC |ENCRYPTED )?PRIVATE KEY",
          pem,
          ignore.case = TRUE,
          perl = TRUE
        )
      ) {
        return(
          "OAuthClient: dpop_private_key must be a PEM string (BEGIN ... PRIVATE KEY) or an openssl::key"
        )
      }
    }
  }

  dpop_kid <- self@dpop_private_key_kid %||% NA_character_
  if (!is.character(dpop_kid) || length(dpop_kid) != 1L) {
    return(
      "OAuthClient: dpop_private_key_kid must be a scalar character string (or NULL/NA to omit)"
    )
  }
  if (!is.na(dpop_kid) && !nzchar(dpop_kid)) {
    return(
      "OAuthClient: dpop_private_key_kid must be non-empty when provided (use NULL or NA to omit)"
    )
  }

  dpop_alg_raw <- self@dpop_signing_alg %||% NA_character_
  resolved_dpop_alg <- NA_character_
  if (!is.character(dpop_alg_raw) || length(dpop_alg_raw) != 1L) {
    return(
      "OAuthClient: dpop_signing_alg must be a scalar character string (or NULL/NA to omit)"
    )
  }
  if (!is.na(dpop_alg_raw) && nzchar(dpop_alg_raw)) {
    if (is.null(self@dpop_private_key)) {
      return(
        "OAuthClient: dpop_signing_alg requires dpop_private_key to also be configured"
      )
    }
    dpop_alg <- canonicalize_jws_alg(dpop_alg_raw)
    resolved_dpop_alg <- dpop_alg
    allowed_dpop_algs <- c(
      "RS256",
      "RS384",
      "ES256",
      "ES384",
      "ES512",
      "Ed25519",
      "EdDSA"
    )
    if (!(dpop_alg %in% allowed_dpop_algs)) {
      return(paste0(
        "OAuthClient: dpop_signing_alg '",
        dpop_alg,
        "' is incompatible with DPoP (expected one of: ",
        paste(allowed_dpop_algs, collapse = ", "),
        ")"
      ))
    }
    key0 <- try(
      normalize_private_key_input(
        self@dpop_private_key,
        arg_name = "dpop_private_key"
      ),
      silent = TRUE
    )
    if (inherits(key0, "try-error")) {
      return(
        "OAuthClient: dpop_private_key could not be parsed for dpop_signing_alg validation"
      )
    }
    if (!private_key_can_sign_jws_alg(key0, dpop_alg, typ = "dpop+jwt")) {
      return(paste0(
        "OAuthClient: dpop_signing_alg '",
        dpop_alg,
        "' is incompatible with the provided dpop_private_key"
      ))
    }
  }

  if (
    !is.null(self@dpop_private_key) &&
      (!nzchar(dpop_alg_raw) || is.na(dpop_alg_raw))
  ) {
    key0 <- try(
      normalize_private_key_input(
        self@dpop_private_key,
        arg_name = "dpop_private_key"
      ),
      silent = TRUE
    )
    if (inherits(key0, "try-error")) {
      return(
        "OAuthClient: dpop_private_key could not be parsed for dpop_signing_alg validation"
      )
    }

    inferred_alg <- try(
      choose_default_alg_for_private_key(key0),
      silent = TRUE
    )
    if (inherits(inferred_alg, "try-error")) {
      return(paste(
        "OAuthClient: could not determine a compatible default",
        "dpop_signing_alg from dpop_private_key",
        "(outbound DPoP proofs currently support RSA, ECDSA, and Ed25519 private keys only)"
      ))
    }
    resolved_dpop_alg <- toupper(as.character(inferred_alg))
  }

  provider_dpop_algs <- toupper(as.character(
    self@provider@dpop_signing_alg_values_supported %||% character(0)
  ))
  if (length(provider_dpop_algs) > 0 && !is.null(self@dpop_private_key)) {
    if (!(toupper(resolved_dpop_alg) %in% provider_dpop_algs)) {
      return(paste0(
        "OAuthClient: dpop_signing_alg '",
        resolved_dpop_alg,
        "' is not supported by provider dpop_signing_alg_values_supported"
      ))
    }
  }

  if (
    !(is.logical(self@dpop_require_access_token) &&
      length(self@dpop_require_access_token) == 1L &&
      !is.na(self@dpop_require_access_token))
  ) {
    return(
      "OAuthClient: dpop_require_access_token must be a single non-NA logical"
    )
  }
  if (
    isTRUE(self@dpop_require_access_token) && is.null(self@dpop_private_key)
  ) {
    return(
      "OAuthClient: dpop_require_access_token = TRUE requires dpop_private_key"
    )
  }
  if (
    !(is.logical(self@dpop_require_observed_cnf) &&
      length(self@dpop_require_observed_cnf) == 1L &&
      !is.na(self@dpop_require_observed_cnf))
  ) {
    return(
      paste(
        "OAuthClient: dpop_require_observed_cnf",
        "must be a single non-NA logical"
      )
    )
  }
  if (
    isTRUE(self@dpop_require_observed_cnf) && is.null(self@dpop_private_key)
  ) {
    return(
      paste(
        "OAuthClient: dpop_require_observed_cnf = TRUE",
        "requires dpop_private_key"
      )
    )
  }
  NULL
}

#' Check mutual TLS settings
#'
#' Check certificate binding and the client certificate and key files
#' together.
#'
#' @param self The [OAuthClient] being validated.
#' @param tok_style Normalized token endpoint authentication style.
#' @return The first validation problem or `NULL`.
#' @keywords internal
#' @noRd
client_mtls_problem <- function(self, tok_style) {
  if (
    !(is.logical(self@mtls_certificate_bound_access_tokens) &&
      length(self@mtls_certificate_bound_access_tokens) == 1L &&
      !is.na(self@mtls_certificate_bound_access_tokens))
  ) {
    return(paste(
      "OAuthClient: mtls_certificate_bound_access_tokens",
      "must be a single non-NA logical"
    ))
  }

  if (
    !(is.logical(self@mtls_require_observed_cnf) &&
      length(self@mtls_require_observed_cnf) == 1L &&
      !is.na(self@mtls_require_observed_cnf))
  ) {
    return(paste(
      "OAuthClient: mtls_require_observed_cnf",
      "must be a single non-NA logical"
    ))
  }

  mtls_client_cert_file <- self@mtls_client_cert_file %||% NA_character_
  mtls_client_key_file <- self@mtls_client_key_file %||% NA_character_
  mtls_client_key_password <- self@mtls_client_key_password %||% NA_character_

  has_mtls_client_cert <- is_valid_string(mtls_client_cert_file)
  has_mtls_client_key <- is_valid_string(mtls_client_key_file)
  requires_tls_client_cert <- tok_style %in%
    c(
      "tls_client_auth",
      "self_signed_tls_client_auth"
    )
  requests_certificate_bound_tokens <- isTRUE(
    self@mtls_certificate_bound_access_tokens
  )

  if (
    isTRUE(requests_certificate_bound_tokens) &&
      !(has_mtls_client_cert && has_mtls_client_key)
  ) {
    return(paste(
      "OAuthClient: mtls_certificate_bound_access_tokens = TRUE",
      "requires mtls_client_cert_file and mtls_client_key_file"
    ))
  }
  if (
    isTRUE(requests_certificate_bound_tokens) &&
      !isTRUE(self@provider@mtls_client_certificate_bound_access_tokens)
  ) {
    return(paste(
      "OAuthClient: mtls_certificate_bound_access_tokens = TRUE",
      "requires provider@mtls_client_certificate_bound_access_tokens = TRUE"
    ))
  }

  if (
    isTRUE(requires_tls_client_cert) &&
      !(has_mtls_client_cert && has_mtls_client_key)
  ) {
    return(paste0(
      "OAuthClient: mtls_client_cert_file and mtls_client_key_file are required when token_auth_style = '",
      tok_style,
      "'"
    ))
  }
  if (xor(has_mtls_client_cert, has_mtls_client_key)) {
    return(
      paste(
        "OAuthClient: mtls_client_cert_file and mtls_client_key_file",
        "must be supplied together"
      )
    )
  }

  tls_files_problem <- oauth_client_tls_files_problem(self)
  if (!is.null(tls_files_problem)) {
    return(tls_files_problem)
  }

  if (
    !is.character(mtls_client_key_password) ||
      length(mtls_client_key_password) != 1L
  ) {
    return(
      "OAuthClient: mtls_client_key_password must be a scalar character string (or NULL/NA to omit)"
    )
  }
  if (!is.na(mtls_client_key_password) && !nzchar(mtls_client_key_password)) {
    return(
      "OAuthClient: mtls_client_key_password must be non-empty when provided (use NULL or NA to omit)"
    )
  }
  NULL
}
