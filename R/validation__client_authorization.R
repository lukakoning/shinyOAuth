# 1 Signed and encrypted authorization responses -------------------------------

#' Check the JARM response policy
#'
#' Resolve the signing and encryption settings before checking provider
#' support.
#'
#' @param self The [OAuthClient] being validated.
#' @param jarm_response_mode Whether the resolved response mode requires a
#'   signed response.
#' @return The first validation problem or `NULL`.
#' @keywords internal
#' @noRd
client_jarm_problem <- function(self, jarm_response_mode) {
  if (isTRUE(jarm_response_mode)) {
    jml <- suppressWarnings(as.numeric(self@jarm_max_lifetime))
    if (length(jml) != 1L || !is.finite(jml) || jml <= 0) {
      return(
        "OAuthClient: jarm_max_lifetime must be a finite positive number of seconds"
      )
    }
  }

  problem <- client_optional_strings_problem(self, "jarm_signed_response_alg")
  if (!is.null(problem)) {
    return(problem)
  }

  configured_alg <- self@jarm_signed_response_alg %||% NA_character_
  signed_response_alg <- if (!is.na(configured_alg) && nzchar(configured_alg)) {
    canonicalize_jws_alg(configured_alg)
  } else if (isTRUE(jarm_response_mode)) {
    "RS256"
  } else {
    ""
  }
  if (
    !isTRUE(jarm_response_mode) &&
      !is.na(configured_alg) &&
      nzchar(configured_alg)
  ) {
    return(
      paste(
        "OAuthClient: jarm_signed_response_alg requires",
        "response_mode = 'jwt', 'query.jwt', or 'form_post.jwt'"
      )
    )
  }
  if (identical(toupper(signed_response_alg), "NONE")) {
    return(
      "OAuthClient: jarm_signed_response_alg = 'none' is not supported"
    )
  }
  if (
    isTRUE(jarm_response_mode) &&
      !(signed_response_alg %in%
        c(
          "HS256",
          "HS384",
          "HS512",
          "RS256",
          "RS384",
          "RS512",
          "ES256",
          "ES384",
          "ES512",
          "Ed25519",
          "EdDSA"
        ))
  ) {
    return(paste0(
      "OAuthClient: jarm_signed_response_alg '",
      signed_response_alg,
      "' is not supported for inbound JARM validation"
    ))
  }

  problem <- client_optional_strings_problem(
    self,
    c(
      "jarm_encrypted_response_alg",
      "jarm_encrypted_response_enc",
      "jarm_decryption_private_key_kid"
    )
  )
  if (!is.null(problem)) {
    return(problem)
  }

  encrypted_response_alg <- canonicalize_jwe_alg(
    self@jarm_encrypted_response_alg %||% NA_character_
  )
  encrypted_response_enc <- canonicalize_jwe_enc(
    self@jarm_encrypted_response_enc %||% NA_character_
  )
  if (nzchar(encrypted_response_alg) && !nzchar(encrypted_response_enc)) {
    encrypted_response_enc <- "A128CBC-HS256"
  }
  encrypted_jarm_enabled <-
    nzchar(encrypted_response_alg) ||
    nzchar(encrypted_response_enc) ||
    !is.null(self@jarm_decryption_private_key)

  if (
    !isTRUE(jarm_response_mode) &&
      (!is.na(configured_alg) &&
        nzchar(configured_alg) ||
        encrypted_jarm_enabled)
  ) {
    return(
      paste(
        "OAuthClient: JARM authorization response settings require",
        "response_mode = 'jwt', 'query.jwt', or 'form_post.jwt'"
      )
    )
  }
  if (
    isTRUE(jarm_response_mode) &&
      !is_valid_string(self@provider@issuer %||% NA_character_)
  ) {
    return(
      "OAuthClient: JARM response modes require the provider to have an issuer configured"
    )
  }
  if (nzchar(encrypted_response_alg) != nzchar(encrypted_response_enc)) {
    return(
      paste(
        "OAuthClient: jarm_encrypted_response_alg and",
        "jarm_encrypted_response_enc must both be provided"
      )
    )
  }
  if (isTRUE(encrypted_jarm_enabled) && !nzchar(encrypted_response_alg)) {
    return(
      paste(
        "OAuthClient: encrypted JARM requires",
        "jarm_encrypted_response_alg"
      )
    )
  }
  if (isTRUE(encrypted_jarm_enabled)) {
    if (!(encrypted_response_alg %in% c("RSA-OAEP"))) {
      return(paste0(
        "OAuthClient: jarm_encrypted_response_alg '",
        encrypted_response_alg,
        "' is not supported for inbound encrypted JARM"
      ))
    }
    if (
      !(encrypted_response_enc %in%
        c(
          "A128CBC-HS256",
          "A192CBC-HS384",
          "A256CBC-HS512"
        ))
    ) {
      return(paste0(
        "OAuthClient: jarm_encrypted_response_enc '",
        encrypted_response_enc,
        "' is not supported for inbound encrypted JARM"
      ))
    }
    if (is.null(self@jarm_decryption_private_key)) {
      return(
        paste(
          "OAuthClient: encrypted JARM requires",
          "jarm_decryption_private_key"
        )
      )
    }

    response_decryption_key <- try(
      normalize_private_key_input(
        self@jarm_decryption_private_key,
        arg_name = "jarm_decryption_private_key"
      ),
      silent = TRUE
    )
    if (inherits(response_decryption_key, "try-error")) {
      return(
        paste(
          "OAuthClient: jarm_decryption_private_key must be a parseable",
          "PEM private key or openssl::key"
        )
      )
    }
    if (!inherits(response_decryption_key, "rsa")) {
      return(
        paste(
          "OAuthClient: encrypted JARM currently requires an RSA private key for",
          "jarm_decryption_private_key"
        )
      )
    }
    response_decryption_key_bits <- jwe_rsa_key_size_bits(
      response_decryption_key
    )
    if (
      is.na(response_decryption_key_bits) ||
        response_decryption_key_bits < 2048L
    ) {
      return(
        paste(
          "OAuthClient: jarm_decryption_private_key RSA modulus must be",
          "at least 2048 bits"
        )
      )
    }
  }

  client_jarm_algorithms_problem(
    self,
    jarm_response_mode,
    signed_response_alg,
    encrypted_jarm_enabled,
    encrypted_response_alg,
    encrypted_response_enc
  )
}

#' Check JARM algorithms against provider metadata
#'
#' Compare effective algorithms with discovery results and check shared
#' secret strength.
#'
#' @param self The [OAuthClient] being validated.
#' @param jarm_response_mode Whether the resolved response mode requires a
#'   signed response.
#' @param signed_response_alg Effective signature algorithm.
#' @param encrypted_jarm_enabled Whether encrypted responses are configured.
#' @param encrypted_response_alg Key management algorithm.
#' @param encrypted_response_enc Content encryption algorithm.
#' @return The first validation problem or `NULL`.
#' @keywords internal
#' @noRd
client_jarm_algorithms_problem <- function(
  self,
  jarm_response_mode,
  signed_response_alg,
  encrypted_jarm_enabled,
  encrypted_response_alg,
  encrypted_response_enc
) {
  for (field in c(
    if (isTRUE(jarm_response_mode)) "jarm_signing_alg_values_supported",
    if (isTRUE(encrypted_jarm_enabled)) {
      c(
        "jarm_encryption_alg_values_supported",
        "jarm_encryption_enc_values_supported"
      )
    }
  )) {
    problem <- provider_discovery_problem(self@provider, field)
    if (!is.null(problem)) {
      return(problem)
    }
  }

  provider_authorization_signing_algs <- as.character(
    self@provider@jarm_signing_alg_values_supported %||% character(0)
  )
  if (
    isTRUE(jarm_response_mode) &&
      length(provider_authorization_signing_algs) > 0 &&
      !(signed_response_alg %in% provider_authorization_signing_algs)
  ) {
    return(paste0(
      "OAuthClient: jarm_signed_response_alg '",
      signed_response_alg,
      "' is not supported by provider jarm_signing_alg_values_supported"
    ))
  }

  provider_authorization_encryption_algs <- as.character(
    self@provider@jarm_encryption_alg_values_supported %||%
      character(0)
  )
  if (
    isTRUE(encrypted_jarm_enabled) &&
      length(provider_authorization_encryption_algs) > 0 &&
      !(encrypted_response_alg %in%
        provider_authorization_encryption_algs)
  ) {
    return(paste0(
      "OAuthClient: jarm_encrypted_response_alg '",
      encrypted_response_alg,
      "' is not supported by provider jarm_encryption_alg_values_supported"
    ))
  }

  provider_authorization_encryption_encs <- as.character(
    self@provider@jarm_encryption_enc_values_supported %||%
      character(0)
  )
  if (
    isTRUE(encrypted_jarm_enabled) &&
      length(provider_authorization_encryption_encs) > 0 &&
      !(encrypted_response_enc %in%
        provider_authorization_encryption_encs)
  ) {
    return(paste0(
      "OAuthClient: jarm_encrypted_response_enc '",
      encrypted_response_enc,
      "' is not supported by provider jarm_encryption_enc_values_supported"
    ))
  }

  if (
    isTRUE(jarm_response_mode) &&
      signed_response_alg %in% c("HS256", "HS384", "HS512")
  ) {
    if (!is_valid_string(self@client_secret)) {
      return("OAuthClient: HS* JARM validation requires client_secret")
    }
    min_secret_bytes <- min_hmac_key_bytes(signed_response_alg)
    if (length(hmac_secret_bytes(self@client_secret)) < min_secret_bytes) {
      return(paste0(
        "OAuthClient: jarm_signed_response_alg '",
        signed_response_alg,
        "' requires client_secret >= ",
        min_secret_bytes,
        " bytes"
      ))
    }
  }
  NULL
}


# 2 Request Objects ------------------------------------------------------------

#' Check Request Object transport and options
#'
#' Check the transport, audience and lifetime before checking signing and
#' encryption.
#'
#' @param self The [OAuthClient] being validated.
#' @param request_mode The configured Request Object transport.
#' @return The first validation problem or `NULL`.
#' @keywords internal
#' @noRd
client_request_object_problem <- function(self, request_mode) {
  request_object_modes <- c("request", "request_uri")
  if (!(request_mode %in% c("parameters", request_object_modes))) {
    return(
      paste(
        "OAuthClient: request_object_mode must be one of 'parameters',",
        "'request', or 'request_uri'"
      )
    )
  }
  if (
    identical(request_mode, "request") &&
      identical(self@provider@request_parameter_supported, FALSE) &&
      !is_valid_string(self@provider@par_url %||% NA_character_)
  ) {
    return(
      paste(
        "OAuthClient: provider discovery metadata says request parameter transport is not supported;",
        paste(
          "request_object_mode = 'request' cannot be used unless",
          "PAR is configured"
        )
      )
    )
  }
  if (
    identical(request_mode, "request_uri") &&
      identical(self@provider@request_uri_parameter_supported, FALSE)
  ) {
    return(
      paste(
        "OAuthClient: provider discovery metadata says request_uri parameter",
        "transport is not supported; request_object_mode =",
        "'request_uri' cannot be used"
      )
    )
  }
  if (
    !(request_mode %in% request_object_modes) &&
      isTRUE(self@provider@signed_request_object_required)
  ) {
    return(
      paste(
        "OAuthClient: provider requires signed request objects;",
        "set request_object_mode = 'request' or 'request_uri'"
      )
    )
  }

  provider_is_oidc <- provider_uses_oidc(self@provider)
  par_configured <- is_valid_string(self@provider@par_url %||% NA_character_)
  front_channel_mode <-
    self@provider@authorization_request_front_channel_mode %||% "compat"
  if (
    isTRUE(provider_is_oidc) &&
      identical(front_channel_mode, "minimal") &&
      (identical(request_mode, "request_uri") ||
        (identical(request_mode, "request") && !isTRUE(par_configured)))
  ) {
    return(
      paste(
        "OAuthClient: OpenID Connect request and caller-managed request_uri transports do not support",
        "authorization_request_front_channel_mode = 'minimal';",
        "use 'compat' or send the request through PAR"
      )
    )
  }

  problem <- client_optional_strings_problem(
    self,
    c("request_object_signing_alg", "request_object_audience")
  )
  if (!is.null(problem)) {
    return(problem)
  }

  audience <- self@request_object_audience %||% NA_character_
  if (
    request_mode %in%
      request_object_modes &&
      is.na(audience) &&
      !is_valid_string(self@provider@issuer %||% NA_character_)
  ) {
    return(
      paste(
        "OAuthClient: request_object_mode = 'request' or 'request_uri' requires either",
        "provider issuer or request_object_audience so Request Objects stay audience-bound"
      )
    )
  }

  problem <- client_optional_strings_problem(
    self,
    c(
      "request_object_encryption_alg",
      "request_object_encryption_enc",
      "request_object_encryption_kid"
    )
  )
  if (!is.null(problem)) {
    return(problem)
  }

  arttl <- self@request_object_ttl %||% NA_real_
  if (!(is.numeric(arttl) && length(arttl) == 1L && is.finite(arttl))) {
    return(
      paste(
        "OAuthClient: request_object_ttl must be a single finite number",
        "of seconds"
      )
    )
  }
  if (arttl <= 0) {
    return(
      "OAuthClient: request_object_ttl must be greater than 0 seconds"
    )
  }

  arns <- self@request_object_nbf_skew %||% NA_real_
  if (
    !(is.numeric(arns) &&
      length(arns) == 1L &&
      (is.na(arns) || is.finite(arns)))
  ) {
    return(
      paste(
        "OAuthClient: request_object_nbf_skew must be NULL/NA or a",
        "single finite number of seconds"
      )
    )
  }
  if (!is.na(arns) && arns < 0) {
    return(
      paste(
        "OAuthClient: request_object_nbf_skew must be greater than or",
        "equal to 0 seconds"
      )
    )
  }

  signed <- request_mode %in% request_object_modes
  if (signed) {
    problem <- client_request_signing_problem(self)
    if (!is.null(problem)) {
      return(problem)
    }
  }
  client_request_encryption_problem(self, signed)
}

#' Check Request Object signing
#'
#' Check the configured or inferred algorithm against the key and provider
#' capabilities.
#'
#' @param self The [OAuthClient] being validated.
#' @return The first validation problem or `NULL`.
#' @keywords internal
#' @noRd
client_request_signing_problem <- function(self) {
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
  alg <- canonicalize_jws_alg(
    self@request_object_signing_alg %||% NA_character_
  )
  has_private_key <- !is.null(self@client_assertion_private_key)
  has_secret <- is_valid_string(self@client_secret)

  if (nzchar(alg) && identical(toupper(alg), "NONE")) {
    return(
      "OAuthClient: request_object_signing_alg = 'none' is not supported"
    )
  }

  if (!nzchar(alg)) {
    if (isTRUE(has_private_key)) {
      key0 <- try(
        normalize_private_key_input(self@client_assertion_private_key),
        silent = TRUE
      )
      if (inherits(key0, "try-error")) {
        return(
          "OAuthClient: client_assertion_private_key could not be parsed for request_object_signing_alg validation"
        )
      }

      inferred_alg <- try(
        choose_default_alg_for_private_key(key0),
        silent = TRUE
      )
      if (inherits(inferred_alg, "try-error")) {
        return(paste(
          "OAuthClient: could not determine a compatible default",
          "request_object_signing_alg from client_assertion_private_key",
          "(outbound signed authorization requests currently support RSA, ECDSA, and Ed25519 private keys only)"
        ))
      }
    }
    if (!isTRUE(has_private_key) && !isTRUE(has_secret)) {
      return(
        paste(
          "OAuthClient: request_object_mode = 'request' or",
          "'request_uri' requires client_assertion_private_key or client_secret"
        )
      )
    }
    if (
      !isTRUE(has_private_key) &&
        length(hmac_secret_bytes(self@client_secret)) <
          min_hmac_key_bytes("HS256")
    ) {
      return(
        paste(
          "OAuthClient: request_object_mode = 'request' or",
          "'request_uri' requires client_secret >= 32 bytes when no",
          "client_assertion_private_key is configured"
        )
      )
    }
  } else if (alg %in% allowed_hmac) {
    if (!isTRUE(has_secret)) {
      return(
        "OAuthClient: HS* request_object_signing_alg requires client_secret"
      )
    }
    min_secret_bytes <- min_hmac_key_bytes(alg)
    if (length(hmac_secret_bytes(self@client_secret)) < min_secret_bytes) {
      return(paste0(
        "OAuthClient: request_object_signing_alg '",
        alg,
        "' requires client_secret >= ",
        min_secret_bytes,
        " bytes"
      ))
    }
  } else if (alg %in% allowed_asym) {
    if (!isTRUE(has_private_key)) {
      return(
        "OAuthClient: asymmetric request_object_signing_alg requires client_assertion_private_key"
      )
    }

    key0 <- try(
      normalize_private_key_input(self@client_assertion_private_key),
      silent = TRUE
    )
    if (inherits(key0, "try-error")) {
      return(
        "OAuthClient: client_assertion_private_key could not be parsed for request_object_signing_alg validation"
      )
    }
    if (!private_key_can_sign_jws_alg(key0, alg, typ = "oauth-authz-req+jwt")) {
      return(paste0(
        "OAuthClient: request_object_signing_alg '",
        alg,
        "' is incompatible with the provided private key"
      ))
    }
  } else {
    return(paste0(
      "OAuthClient: request_object_signing_alg '",
      alg,
      "' is incompatible with signed authorization requests"
    ))
  }

  provider_request_algs <- toupper(as.character(
    self@provider@request_object_signing_alg_values_supported %||%
      character(0)
  ))
  if (length(provider_request_algs) > 0) {
    resolved_alg <- if (!is.na(alg) && nzchar(alg)) {
      alg
    } else if (isTRUE(has_private_key)) {
      inferred_alg <- try(
        {
          key0 <- normalize_private_key_input(
            self@client_assertion_private_key
          )
          choose_default_alg_for_private_key(key0)
        },
        silent = TRUE
      )
      if (inherits(inferred_alg, "try-error")) {
        return(
          paste(
            "OAuthClient: could not determine a compatible default",
            "request_object_signing_alg from client_assertion_private_key"
          )
        )
      }
      as.character(inferred_alg)
    } else {
      "HS256"
    }

    if (!(toupper(resolved_alg) %in% provider_request_algs)) {
      return(paste0(
        "OAuthClient: request_object_signing_alg '",
        resolved_alg,
        "' is not supported by provider request_object_signing_alg_values_supported"
      ))
    }
  }
  NULL
}

#' Check Request Object encryption
#'
#' Check the algorithm pair and recipient key source.
#'
#' @param self The [OAuthClient] being validated.
#' @param signed Whether the transport uses a signed Request Object.
#' @return The first validation problem or `NULL`.
#' @keywords internal
#' @noRd
client_request_encryption_problem <- function(self, signed) {
  encryption_alg <- canonicalize_jwe_alg(
    self@request_object_encryption_alg %||% NA_character_
  )
  encryption_enc <- canonicalize_jwe_enc(
    self@request_object_encryption_enc %||% NA_character_
  )
  encryption_enabled <- nzchar(encryption_alg) || nzchar(encryption_enc)

  if (isTRUE(encryption_enabled) && !signed) {
    return(
      paste(
        "OAuthClient: Request Object encryption requires",
        "request_object_mode = 'request' or 'request_uri'"
      )
    )
  }
  if (nzchar(encryption_alg) != nzchar(encryption_enc)) {
    return(
      paste(
        "OAuthClient: request_object_encryption_alg and",
        "request_object_encryption_enc must both be provided"
      )
    )
  }
  if (isTRUE(encryption_enabled)) {
    supported_encryption_algs <- c("RSA-OAEP")
    supported_encryption_encs <- c(
      "A128CBC-HS256",
      "A192CBC-HS384",
      "A256CBC-HS512"
    )

    if (!(encryption_alg %in% supported_encryption_algs)) {
      return(paste0(
        "OAuthClient: request_object_encryption_alg '",
        encryption_alg,
        "' is not supported for outbound Request Object encryption"
      ))
    }
    if (!(encryption_enc %in% supported_encryption_encs)) {
      return(paste0(
        "OAuthClient: request_object_encryption_enc '",
        encryption_enc,
        "' is not supported for outbound Request Object encryption"
      ))
    }

    provider_encryption_algs <- toupper(as.character(
      self@provider@request_object_encryption_alg_values_supported %||%
        character(0)
    ))
    if (
      length(provider_encryption_algs) > 0 &&
        !(toupper(encryption_alg) %in% provider_encryption_algs)
    ) {
      return(paste0(
        "OAuthClient: request_object_encryption_alg '",
        encryption_alg,
        "' is not supported by provider request_object_encryption_alg_values_supported"
      ))
    }

    provider_encryption_encs <- toupper(as.character(
      self@provider@request_object_encryption_enc_values_supported %||%
        character(0)
    ))
    if (
      length(provider_encryption_encs) > 0 &&
        !(toupper(encryption_enc) %in% provider_encryption_encs)
    ) {
      return(paste0(
        "OAuthClient: request_object_encryption_enc '",
        encryption_enc,
        "' is not supported by provider request_object_encryption_enc_values_supported"
      ))
    }

    provider_request_object_encryption_key <-
      self@provider@request_object_encryption_jwk %||% NULL
    if (
      is.null(provider_request_object_encryption_key) &&
        !is_valid_string(self@provider@issuer %||% NA_character_)
    ) {
      return(
        paste(
          "OAuthClient: Request Object encryption requires provider issuer or",
          "provider request_object_encryption_jwk"
        )
      )
    }
  }
  NULL
}


# 3 Optional authorization settings --------------------------------------------

#' Check optional authorization strings
#'
#' Allow omitted values and reject empty strings in the order the caller
#' specifies.
#'
#' @param self The [OAuthClient] being validated.
#' @param fields Property names in validation order.
#' @return The first validation problem or `NULL`.
#' @keywords internal
#' @noRd
client_optional_strings_problem <- function(self, fields) {
  for (field in fields) {
    value <- S7::prop(self, field) %||% NA_character_
    if (!is.character(value) || length(value) != 1L) {
      return(paste(
        "OAuthClient:",
        field,
        "must be a scalar character string (or NULL/NA to omit)"
      ))
    }
    if (!is.na(value) && !nzchar(value)) {
      return(paste(
        "OAuthClient:",
        field,
        "must be non-empty when provided (use NULL or NA to omit)"
      ))
    }
  }
  NULL
}
