# This file contains helpers for the sealed login state and the state store
# The state value is the temporary login data that is created before redirect
# and checked again on callback
# Used for decrypting saved state, matching it to the original login, and
# consuming the single-use state entry

# 1 State payload helpers ------------------------------------------------------

## 1.1 Decrypt and validate payload --------------------------------------------

#' Decrypt and validate OAuth state payload
#'
#' Internal utility that decrypts the encrypted `state` payload using the
#' client's `state_key`, then validates freshness and client binding. Used by
#' callback handling before the code exchange continues.
#'
#' @param client [OAuthClient] instance
#' @param encrypted_payload Encrypted state payload string received via the
#'   `state` query parameter.
#'
#' @return A named list payload (state, client_id, redirect_uri, scopes,
#'   provider, client_policy, issued_at) on success; otherwise throws an error
#'   via `err_invalid_state()`.
#' @param shiny_session Optional pre-captured Shiny session context (from
#'   `capture_shiny_session_context()`) to include in audit events. Used when
#'   calling from async workers that lack access to the reactive domain.
#' @param audit_success Whether successful payload validation should emit the
#'   standard callback validation audit event. Defaults to `FALSE` because
#'   callback handlers normally still need to validate the browser-bound token
#'   and consume the single-use state entry before success is final. Failures
#'   are still audited.
#' @keywords internal
#' @noRd
state_payload_decrypt_validate <- function(
  client,
  encrypted_payload,
  shiny_session = NULL,
  audit_success = FALSE
) {
  S7::check_is_S7(client, class = OAuthClient)

  # Centralized failure auditing for decrypt + validation to align sync/async flows
  tryCatch(
    {
      # Validate input early but within tryCatch so failures are audited
      if (!is_valid_string(encrypted_payload)) {
        err_invalid_state("Invalid or missing state payload")
      }
      pld <- if (identical(client@state_transport, "reference")) {
        state_reference_resolve(client, encrypted_payload, shiny_session)
      } else {
        state_decrypt_gcm(encrypted_payload, key = client@state_key)
      }
      # Verify freshness and client/provider binding
      payload_verify_issued_at(client, pld)
      payload_verify_client_binding(client, pld)
      payload_verify_authorization_context(client, pld)
      payload_requested_max_age(pld)
      state_reference_validate_payload(client, pld)

      if (isTRUE(audit_success)) {
        audit_callback_validation_success(client, pld, shiny_session)
      }
      pld
    },
    error = function(e) {
      # Failure audit; include encrypted payload digest (state may be unknown)
      audit_callback_validation_failure(
        client,
        e,
        "payload_validation",
        state = encrypted_payload,
        shiny_session = shiny_session
      )
      rethrow_with_context(
        e,
        class = c("shinyOAuth_state_error", "shinyOAuth_error"),
        message = c(
          "State payload decryption or validation failed",
          "i" = paste0("", conditionMessage(e))
        )
      )
    }
  )
}

#' Revalidate a cached decrypted OAuth state payload
#'
#' Internal utility used when callback handling resumes from a cached,
#' already-decrypted state payload such as the form_post bridge or async
#' prefetch. It rechecks the original issued-at freshness and client/policy
#' binding so cached payloads cannot outlive the sealed state lifetime or be
#' resumed under a different client policy.
#'
#' @param client [OAuthClient] instance.
#' @param payload Previously decrypted state payload list.
#' @param shiny_session Optional pre-captured Shiny session context.
#' @param audit_success Whether successful payload validation should emit the
#'   standard callback validation audit event.
#' @return The validated payload list on success; otherwise throws an error via
#'   `err_invalid_state()`.
#' @keywords internal
#' @noRd
state_payload_revalidate <- function(
  client,
  payload,
  shiny_session = NULL,
  audit_success = FALSE
) {
  S7::check_is_S7(client, class = OAuthClient)

  tryCatch(
    {
      if (!is.list(payload)) {
        err_invalid_state("Invalid payload: cached state payload is malformed")
      }

      payload_verify_issued_at(client, payload)
      payload_verify_client_binding(client, payload)
      payload_verify_authorization_context(client, payload)
      payload_requested_max_age(payload)
      state_reference_validate_payload(client, payload)

      if (isTRUE(audit_success)) {
        audit_callback_validation_success(client, payload, shiny_session)
      }

      payload
    },
    error = function(e) {
      payload_state <- tryCatch(
        payload[["state"]],
        error = function(...) NULL
      )
      audit_callback_validation_failure(
        client,
        e,
        "payload_validation",
        state = if (is_valid_string(payload_state)) payload_state else NULL,
        shiny_session = shiny_session
      )
      rethrow_with_context(
        e,
        class = c("shinyOAuth_state_error", "shinyOAuth_error"),
        message = c(
          "State payload validation failed",
          "i" = conditionMessage(e)
        )
      )
    }
  )
}

#' Record a failed callback check
#'
#' Keep the error class and phase. Record only digests for callback values.
#' Reporting failures must leave the original condition available to the caller.
#'
#' @param client Client that received the response.
#' @param error Condition raised by the validation step.
#' @param phase Name of the failed check.
#' @param state State value available to this check, if any.
#' @param shiny_session Captured session for a worker, if available.
#' @param browser_token Binding presented to the browser check, including NULL
#'   when absent.
#' @param handle Bridge handle presented for form_post lookup.
#' @return Invisibly returns NULL.
#' @keywords internal
#' @noRd
audit_callback_validation_failure <- function(
  client,
  error,
  phase,
  state = NULL,
  shiny_session = NULL,
  browser_token = NULL,
  handle = NULL
) {
  try(
    {
      context <- list(
        provider = client@provider@name %||% NA_character_,
        issuer = client@provider@issuer %||% NA_character_,
        client_id_digest = string_digest(client@client_id),
        state_digest = string_digest(state)
      )
      if (!missing(browser_token)) {
        context[["browser_token_digest"]] <- string_digest(browser_token)
      }
      if (!is.null(handle)) {
        context[["handle_digest"]] <- string_digest(handle)
      }
      context[["error_class"]] <- paste(class(error), collapse = ", ")
      context[["phase"]] <- phase
      audit_event(
        "callback_validation_failed",
        context = context,
        shiny_session = shiny_session
      )
    },
    silent = TRUE
  )
  invisible(NULL)
}

#' Audit successful callback state validation
#'
#' Used after a callback has completed its state, browser-token, and single-use
#' validation steps.
#'
#' @param client [OAuthClient] instance.
#' @param payload Decrypted state payload.
#' @param shiny_session Optional Shiny session context.
#' @return Invisibly returns `NULL`.
#' @keywords internal
#' @noRd
audit_callback_validation_success <- function(
  client,
  payload,
  shiny_session = NULL
) {
  with_trace_id(
    payload[["trace_id"]] %||% NULL,
    try(
      audit_event(
        "callback_validation_success",
        context = list(
          provider = client@provider@name %||% NA_character_,
          issuer = client@provider@issuer %||% NA_character_,
          client_id_digest = string_digest(client@client_id),
          state_digest = string_digest(payload[["state"]])
        ),
        shiny_session = shiny_session
      ),
      silent = TRUE
    )
  )

  invisible(NULL)
}

## 1.2 Policy fingerprints -----------------------------------------------------

#' Build a stable state-policy fingerprint
#'
#' Computes an unkeyed SHA-256 digest over normalized state-policy components so
#' callback validation can confirm it is resuming under the same effective
#' security policy that initiated login.
#'
#' @param components Named list of normalized policy components.
#' @return A length-1 character string in `sha256:v2:<digest>` format.
#' @keywords internal
#' @noRd
state_policy_digest <- function(components) {
  component_names <- names(components)
  canonical <- vapply(
    component_names,
    function(component_name) {
      value <- state_policy_component_string(components[[component_name]])
      paste0(
        component_name,
        ":",
        nchar(value, type = "bytes"),
        ":",
        value
      )
    },
    ""
  )

  paste0(
    "sha256:v2:",
    string_digest(
      enc2utf8(paste0(
        "shinyOAuth/state-policy/v2\n",
        paste(canonical, collapse = "\n")
      )),
      key = NULL
    )
  )
}

#' Normalize one state-policy component into a stable string
#'
#' Used by `state_policy_digest()` before hashing policy components.
#'
#' @param value Arbitrary policy component value.
#' @return Canonical UTF-8 string.
#' @keywords internal
#' @noRd
state_policy_component_string <- function(value) {
  for (i in seq_along(state_policy_constants)) {
    if (identical(value, state_policy_constants[[i]], single.NA = FALSE)) {
      return(state_policy_constant_encodings[[i]])
    }
  }
  state_policy_encode_component(value)
}

state_policy_encode_component <- function(value) {
  normalized <- state_policy_normalize_value(value)
  enc2utf8(jsonlite::toJSON(
    normalized,
    auto_unbox = TRUE,
    na = "null",
    null = "null",
    pretty = FALSE
  ))
}

#' Normalize a state-policy value for canonical serialization
#'
#' Used by `state_policy_component_string()` to convert policy fields into a
#' JSON-serializable shape with stable ordering and explicit scalar encoding.
#'
#' @param value Arbitrary policy component value.
#' @return JSON-serializable value.
#' @keywords internal
#' @noRd
state_policy_normalize_value <- function(value) {
  if (is.null(value)) {
    return(list(type = "null"))
  }

  if (is.function(value)) {
    # Closure environments can contain secrets and process-local mutable state.
    # Captured configuration is bound by the provider's explicit selector ID.
    return(list(
      type = "function",
      source = paste(deparse(value), collapse = "\n")
    ))
  }

  if (!is.list(value) && !is.atomic(value)) {
    err_config(paste0("Unsupported policy value type: ", typeof(value)))
  }

  value_names <- names(value)
  attrs <- attributes(value)
  attrs[["names"]] <- NULL
  attributes(value) <- NULL
  # Named objects are order-independent only when their names are unique and
  # complete. Preserve duplicate/empty names and array dimensions explicitly.
  if (
    !is.null(value_names) &&
      is.null(attrs[["dim"]]) &&
      !anyNA(value_names) &&
      all(nzchar(value_names)) &&
      !anyDuplicated(value_names)
  ) {
    ord <- order(enc2utf8(value_names), method = "radix")
    value <- value[ord]
    value_names <- value_names[ord]
  }

  data <- if (is.list(value)) {
    lapply(value, state_policy_normalize_value)
  } else if (is.character(value)) {
    enc2utf8(value)
  } else {
    # Exact, fixed-endian IEEE/integer bytes avoid display precision, decimal
    # locale and JSON rounding. Type tags distinguish logicals, integers, raw
    # bytes and doubles; NA, NaN and literal strings remain distinct.
    bytes <- if (is.raw(value)) {
      value
    } else {
      writeBin(value, raw(), endian = "big")
    }
    paste0(sprintf("%02x", as.integer(bytes)), collapse = "")
  }
  list(
    type = typeof(value),
    names = if (is.null(value_names)) NULL else enc2utf8(value_names),
    attributes = if (length(attrs)) {
      state_policy_normalize_value(attrs)
    } else {
      NULL
    },
    value = data
  )
}

# Fixed v2 encodings shared by common policy defaults.
state_policy_constants <- list(
  FALSE,
  NA_character_,
  TRUE,
  character(),
  NULL,
  list(),
  NA,
  NA_real_
)
state_policy_constant_encodings <- lapply(
  state_policy_constants,
  state_policy_encode_component
)

#' Normalize a character-like set for policy fingerprints
#'
#' Used by client/provider policy fingerprint helpers when option order does not
#' affect behavior.
#'
#' @param value Character-like vector.
#' @param transform Optional normalization function applied elementwise.
#' @return Sorted unique character vector with empty and `NA` entries removed.
#' @keywords internal
#' @noRd
state_policy_string_set <- function(value, transform = identity) {
  values <- as.character(value %||% character(0))
  values <- values[!is.na(values) & nzchar(values)]
  values <- transform(values)
  sort(unique(enc2utf8(as.character(values))))
}

#' Digest an arbitrary policy value without embedding it in state
#'
#' Used for token parameters, headers, and credentials whose exact value must
#' be bound to a callback without copying that value into the sealed payload.
#'
#' @param value Policy value to digest canonically.
#' @return A length-1 SHA-256 fingerprint.
#' @keywords internal
#' @noRd
state_policy_value_digest <- function(value) {
  state_policy_digest(list(value = value))
}

#' Compute a client assertion signing-key thumbprint for state binding
#'
#' @param client OAuth client carrying assertion/JAR signing configuration.
#' @return RFC 7638 JWK thumbprint, or `NA_character_` without a private key.
#' @keywords internal
#' @noRd
state_policy_client_assertion_key_thumbprint <- function(client) {
  if (is.null(client@client_assertion_private_key)) {
    return(NA_character_)
  }

  key <- normalize_private_key_input(
    client@client_assertion_private_key,
    arg_name = "client_assertion_private_key"
  )
  compute_jwk_thumbprint(private_key_public_jwk(
    key,
    arg_name = "client_assertion_private_key"
  ))
}

#' Identify an explicit provider Request Object encryption key
#'
#' @param value Provider `request_object_encryption_jwk` value.
#' @return Canonical public-key identity suitable for a provider fingerprint.
#' @keywords internal
#' @noRd
state_policy_request_encryption_key_identity <- function(value) {
  if (is.null(value)) {
    return(NULL)
  }

  metadata <- if (is.list(value)) {
    value
  } else if (
    is.character(value) &&
      length(value) >= 1L &&
      grepl("^\\s*\\{", paste(value, collapse = "\n"))
  ) {
    tryCatch(
      jsonlite::parse_json(
        paste(value, collapse = "\n"),
        simplifyVector = FALSE
      ),
      error = function(...) list()
    )
  } else {
    list()
  }
  public_key <- normalize_jwe_recipient_public_key(value)
  public_jwk <- jsonlite::parse_json(
    jose::write_jwk(public_key),
    simplifyVector = TRUE
  )

  list(
    thumbprint = compute_jwk_thumbprint(canonicalize_local_public_jwk(
      public_jwk
    )),
    kid = metadata[["kid"]] %||% NA_character_,
    alg = metadata[["alg"]] %||% NA_character_,
    use = metadata[["use"]] %||% NA_character_,
    key_ops = state_policy_string_set(metadata[["key_ops"]])
  )
}

#' Compute a DPoP key thumbprint for state binding
#'
#' Used by `state_client_policy_fingerprint()` when a client enables DPoP.
#'
#' @param client OAuth client carrying DPoP configuration.
#' @return RFC 7638 JWK thumbprint string, or `NA_character_` when DPoP is not
#'   configured.
#' @keywords internal
#' @noRd
state_policy_dpop_key_thumbprint <- function(client) {
  if (!client_has_dpop(client)) {
    return(NA_character_)
  }

  compute_jwk_thumbprint(dpop_public_jwk(resolve_dpop_private_key(client)))
}

#' Compute an mTLS certificate thumbprint for state binding
#'
#' Used by `state_client_policy_fingerprint()` when a client presents a TLS
#' certificate during token or protected-resource requests.
#'
#' @param client OAuth client carrying mTLS configuration.
#' @return Base64url SHA-256 certificate thumbprint, or `NA_character_` when no
#'   mTLS certificate is configured.
#' @keywords internal
#' @noRd
state_policy_mtls_cert_thumbprint <- function(client) {
  if (!client_has_mtls_certificate(client)) {
    return(NA_character_)
  }

  tls_client_cert_thumbprint_s256(
    client@mtls_client_cert_file,
    key_file = client@mtls_client_key_file,
    key_password = if (is_valid_string(client@mtls_client_key_password)) {
      client@mtls_client_key_password
    } else {
      NULL
    }
  )
}

#' Compute a JARM decryption-key thumbprint for state binding
#'
#' Used by `state_client_policy_fingerprint()` when encrypted JARM is enabled.
#'
#' @param client OAuth client carrying inbound JARM decryption configuration.
#' @return RFC 7638 JWK thumbprint string, or `NA_character_` when no JARM
#'   decryption key is configured.
#' @keywords internal
#' @noRd
state_policy_jarm_decryption_key_thumbprint <- function(client) {
  if (is.null(client@jarm_decryption_private_key)) {
    return(NA_character_)
  }

  key <- normalize_private_key_input(
    client@jarm_decryption_private_key,
    arg_name = "jarm_decryption_private_key"
  )
  key_pubkey <- as.list(key)[["pubkey"]]
  jwk <- jsonlite::parse_json(
    jose::write_jwk(key_pubkey),
    simplifyVector = TRUE
  )

  compute_jwk_thumbprint(canonicalize_local_public_jwk(jwk))
}

#' Build a client-side callback policy fingerprint
#'
#' Computes a stable digest over client settings that affect callback handling,
#' token/userinfo validation, or sender-constrained token enforcement so the
#' callback cannot resume under a looser client policy on another worker.
#'
#' @param client [OAuthClient] instance to fingerprint.
#' @return A length-1 character string in `sha256:v2:<digest>` format.
#' @keywords internal
#' @noRd
state_client_policy_fingerprint <- function(client) {
  S7::check_is_S7(client, class = OAuthClient)

  response_mode_info <- resolve_oauth_client_response_mode(client)
  if (!is.null(response_mode_info[["error"]])) {
    err_config(response_mode_info[["error"]])
  }

  response_mode <- response_mode_info[["mode"]] %||% "query"
  jarm_response_mode <- response_mode %in% c("query.jwt", "form_post.jwt")
  jarm_encryption_config <- if (isTRUE(jarm_response_mode)) {
    resolve_authorization_response_encryption_config(client)
  } else {
    NULL
  }

  components <- list(
    response_mode = response_mode,
    tls_min_version = configured_tls_minimum() %||% NA_character_,
    oidc_max_age = provider_auth_max_age(client@provider) %||% NA_real_,
    enforce_callback_issuer = isTRUE(client@enforce_callback_issuer),
    compare_callback_issuer = isTRUE(client@compare_callback_issuer),
    authorization_server_mode = client@authorization_server_mode,
    authorization_server_redirect_uris = vapply(
      lapply(client@authorization_server_redirect_uris, oauth_callback_route),
      function(route) {
        if (is.null(route)) {
          return(NA_character_)
        }
        paste(
          route[["scheme"]],
          route[["hostname"]],
          route[["port"]],
          route[["path"]],
          sep = "\n"
        )
      },
      ""
    ),
    resource = state_policy_string_set(client@resource),
    claims = client@claims,
    state_payload_max_age = client_state_payload_max_age(client),
    jarm_max_lifetime = if (isTRUE(jarm_response_mode)) {
      client_jarm_max_lifetime(client)
    } else {
      NA_real_
    },
    scope_validation = client@scope_validation,
    claims_validation = client@claims_validation,
    userinfo_jwt_required_time_claims = state_policy_string_set(
      client@userinfo_jwt_required_time_claims,
      transform = tolower
    ),
    required_acr_values = state_policy_string_set(client@required_acr_values),
    trusted_id_token_audiences = state_policy_string_set(
      client@trusted_id_token_audiences
    ),
    introspect = isTRUE(client@introspect),
    introspect_elements = state_policy_string_set(client@introspect_elements),
    client_secret_digest = if (is_valid_string(client@client_secret)) {
      state_policy_value_digest(client@client_secret)
    } else {
      NA_character_
    },
    client_assertion_private_key_kid = client@client_assertion_private_key_kid,
    client_assertion_private_key_thumbprint = state_policy_client_assertion_key_thumbprint(
      client
    ),
    client_assertion_alg = client@client_assertion_alg,
    client_assertion_audience = client@client_assertion_audience,
    client_assertion_typ = client@client_assertion_typ,
    endpoint_auth_digest = endpoint_auth_policy_digest(client@endpoint_auth),
    dpop_require_access_token = isTRUE(client@dpop_require_access_token),
    dpop_require_observed_cnf = isTRUE(client@dpop_require_observed_cnf),
    mtls_certificate_bound_access_tokens = isTRUE(
      client@mtls_certificate_bound_access_tokens
    ),
    mtls_require_observed_cnf = isTRUE(client@mtls_require_observed_cnf),
    request_object_mode = client@request_object_mode,
    request_object_signing_alg = client@request_object_signing_alg,
    request_object_audience = client@request_object_audience,
    request_object_encryption_alg = client@request_object_encryption_alg,
    request_object_encryption_enc = client@request_object_encryption_enc,
    request_object_encryption_kid = client@request_object_encryption_kid,
    request_object_ttl = client@request_object_ttl,
    request_object_nbf_skew = client@request_object_nbf_skew,
    dpop_signing_alg = if (client_has_dpop(client)) {
      resolve_dpop_alg(client)
    } else {
      NA_character_
    },
    jarm_signed_response_alg = if (isTRUE(jarm_response_mode)) {
      resolve_authorization_response_signing_alg(client)
    } else {
      NA_character_
    },
    jarm_encrypted_response_alg = jarm_encryption_config[[
      "alg",
      exact = TRUE
    ]] %||%
      NA_character_,
    jarm_encrypted_response_enc = jarm_encryption_config[[
      "enc",
      exact = TRUE
    ]] %||%
      NA_character_,
    jarm_decryption_private_key_kid = if (!is.null(jarm_encryption_config)) {
      client@jarm_decryption_private_key_kid %||%
        NA_character_
    } else {
      NA_character_
    },
    authorization_response_decryption_key_thumbprint = if (
      !is.null(jarm_encryption_config)
    ) {
      state_policy_jarm_decryption_key_thumbprint(client)
    } else {
      NA_character_
    },
    dpop_private_key_kid = client@dpop_private_key_kid,
    dpop_key_thumbprint = state_policy_dpop_key_thumbprint(client),
    mtls_cert_thumbprint = state_policy_mtls_cert_thumbprint(client)
  )

  # Preserve the fingerprint of existing GET transactions.
  if (identical(client@state_transport, "reference")) {
    components[["state_transport"]] <- "reference"
    components[["state_reference_key"]] <- paste(
      openssl::sha256(
        charToRaw("shinyOAuth:state-reference-key:v1"),
        key = normalize_key32(client@state_key)
      ),
      collapse = ""
    )
  }
  if (!identical(client@authorization_method, "GET")) {
    components[["authorization_method"]] <- client@authorization_method
  }
  if (client_uses_smart_scopes(client)) {
    components[["scope_policy"]] <- client@scope_policy
  }
  if (client_uses_smart(client)) {
    components[["smart"]] <- client@smart
  }
  if (token_targets_configured(client)) {
    components[["token_targets"]] <- client@token_targets
    components[["token_target_default"]] <- client@token_target_default
  }
  if (length(client@resource_bases)) {
    bases <- normalize_resource_bases(client@resource_bases)
    components[["resource_bases"]] <- as.list(bases[sort(names(bases))])
  }
  if (length(client@required_scopes)) {
    components[["required_scopes"]] <- normalize_scope_tokens(
      client@required_scopes
    )
  }
  state_policy_digest(components)
}

#' Read the OIDC max_age bound to an encrypted state payload
#'
#' @param payload Decrypted state payload.
#' @return A normalized non-negative numeric scalar, or `NULL` when the
#'   authorization request did not include `max_age`.
#' @keywords internal
#' @noRd
payload_requested_max_age <- function(payload) {
  if (!is.list(payload) || !"max_age" %in% names(payload)) {
    return(NULL)
  }

  max_age <- payload[["max_age"]]
  if (
    length(max_age) != 1L ||
      !is.numeric(max_age) ||
      is.na(max_age) ||
      !is.finite(max_age) ||
      max_age < 0
  ) {
    err_invalid_state("Invalid payload: max_age must be a non-negative number")
  }

  as.numeric(max_age)
}

## 1.3 Payload binding and freshness -------------------------------------------

#' Verify encrypted state payload freshness
#'
#' Used by `state_payload_decrypt_validate()`.
#'
#' @param client OAuth client carrying the payload age policy.
#' @param payload Decrypted state payload list.
#' @return Invisibly returns `TRUE` on success. Otherwise this function raises a
#'   state error.
#' @keywords internal
#' @noRd
payload_verify_issued_at <- function(client, payload) {
  # Freshness backstop for the encrypted state payload (independent of store TTL)
  max_age <- client_state_payload_max_age(client)

  # Validate issued_at (integer seconds OK)
  ia <- payload[["issued_at"]]
  if (length(ia) != 1L || !is.numeric(ia) || !is.finite(ia)) {
    err_invalid_state("Invalid payload: missing or invalid issued_at")
  }

  # Use the same leeway as ID token checks for clock drift tolerance
  leeway <- client@provider@leeway %||% getOption("shinyOAuth.leeway", 30)
  lwe <- as.numeric(leeway %||% 0)
  if (!is.finite(lwe) || is.na(lwe) || length(lwe) != 1) {
    lwe <- 0
  }

  # Compute age in seconds using double math (robust even after 2038)
  now <- as.numeric(Sys.time())
  ia_val <- as.numeric(ia)

  # Reject if issued_at is in the future beyond leeway (clock drift tolerance)
  if (ia_val > (now + lwe)) {
    err_invalid_state("Invalid payload: issued_at is in the future")
  }

  # Compute age for max_age check
  age <- now - ia_val
  if (age > max_age) {
    err_invalid_state("Invalid payload: issued_at is too old")
  }

  invisible(TRUE)
}

#' Verify encrypted state payload client binding
#'
#' Used by `state_payload_decrypt_validate()`.
#'
#' @param client OAuth client expected to match the payload.
#' @param payload Decrypted state payload list.
#' @return Invisibly returns `TRUE` on success. Otherwise this function raises a
#'   state error.
#' @keywords internal
#' @noRd
payload_verify_client_binding <- function(client, payload) {
  # Helpers --------------------------------------------------------------------

  S7::check_is_S7(client, class = OAuthClient)

  # Client ID ------------------------------------------------------------------

  expected_client_id <- client@client_id
  payload_client_id <- payload[["client_id"]]

  if (!is_valid_string(payload_client_id)) {
    err_invalid_state("Invalid payload: missing or invalid client_id")
  }
  if (!identical(payload_client_id, expected_client_id)) {
    err_invalid_state(sprintf(
      "Invalid payload: client_id mismatch (got %s)",
      payload_client_id
    ))
  }

  # Redirect_uri ---------------------------------------------------------------

  expected_redirect <- client@redirect_uri
  payload_redirect <- payload[["redirect_uri"]]

  if (!is_valid_string(payload_redirect)) {
    err_invalid_state("Invalid payload: missing or invalid redirect_uri")
  }

  if (!identical(payload_redirect, expected_redirect)) {
    err_invalid_state(sprintf(
      "Invalid payload: redirect_uri mismatch (got %s)",
      payload_redirect
    ))
  }

  # Scopes (order-insensitive set comparison) ----------------------------------

  expected_scopes <- as_scope_tokens(effective_client_scopes(client))
  payload_scopes <- as_scope_tokens(payload[["scopes"]] %||% NULL)
  if (!is.null(payload[["accepted_extra_scopes"]])) {
    tryCatch(
      {
        if (
          is.null(payload[["configured_scopes"]]) && length(expected_scopes)
        ) {
          err_invalid_state(
            "Extra scope evidence requires a reauthorization scope limit"
          )
        }
        extra <- connection_data_decode(payload[["accepted_extra_scopes"]])
        if (
          !identical(
            extra,
            authorization_extra_scope_limit(client, extra, payload_scopes)
          )
        ) {
          err_invalid_state("Invalid extra scope evidence")
        }
      },
      error = function(...) err_invalid_state("Invalid extra scope evidence")
    )
  }
  if (!is.null(payload[["target_limits"]])) {
    limits <- tryCatch(
      validate_token_target_limits(
        client,
        connection_data_decode(payload[["target_limits"]])
      ),
      error = function(...) err_invalid_state("Invalid target scope limits")
    )
    if (
      !setequal(
        payload_scopes,
        token_target_authorization_scopes(client, limits)
      )
    ) {
      err_invalid_state("Target limits do not match the authorization scopes")
    }
  }
  if (!is.null(payload[["configured_scopes"]])) {
    if (
      !setequal(
        expected_scopes,
        as_scope_tokens(payload[["configured_scopes"]])
      )
    ) {
      err_invalid_state("Invalid payload: configured scopes do not match")
    }
    tryCatch(
      authorization_scope_limit(client, payload_scopes),
      error = function(...) {
        err_invalid_state("Invalid payload: authorization scope limit")
      }
    )
    expected_scopes <- payload_scopes
  }

  # Normalize by unique + sort so we can produce clear differences
  exp_norm <- sort(unique(expected_scopes))
  got_norm <- sort(unique(payload_scopes))

  if (!setequal(exp_norm, got_norm)) {
    missing <- setdiff(exp_norm, got_norm)
    extra <- setdiff(got_norm, exp_norm)
    bullets <- c("x" = "Invalid payload: scopes do not match")
    if (length(missing)) {
      bullets <- c(
        bullets,
        "!" = paste0(
          "Missing: ",
          paste(missing, collapse = ", ")
        )
      )
    }
    if (length(extra)) {
      bullets <- c(
        bullets,
        "!" = paste0(
          "Unexpected: ",
          paste(extra, collapse = ", ")
        )
      )
    }
    err_invalid_state(bullets)
  }

  # Provider fingerprint -------------------------------------------------------

  expected_fp <- provider_fingerprint(client@provider)
  payload_fp <- payload[["provider"]]

  if (!is_valid_string(payload_fp)) {
    err_invalid_state(
      "Invalid payload: missing or invalid provider fingerprint"
    )
  }
  if (!identical(payload_fp, expected_fp)) {
    err_invalid_state(sprintf(
      "Invalid payload: provider fingerprint mismatch (got %s)",
      payload_fp
    ))
  }

  # Client-side callback policy fingerprint -----------------------------------

  expected_client_policy <- state_client_policy_fingerprint(client)
  payload_client_policy <- payload[["client_policy"]]

  if (!is_valid_string(payload_client_policy)) {
    err_invalid_state(
      "Invalid payload: missing or invalid client policy fingerprint"
    )
  }
  if (!identical(payload_client_policy, expected_client_policy)) {
    err_invalid_state(sprintf(
      "Invalid payload: client policy mismatch (got %s)",
      payload_client_policy
    ))
  }

  invisible(TRUE)
}

# 2 State store helpers --------------------------------------------------------

## 2.1 Read state entry --------------------------------------------------------

#' Read a state-store entry without consuming it
#'
#' Used when the caller must validate browser-bound data before burning the
#' single-use state entry. Single-use enforcement must still happen later via
#' `state_store_get_remove()`.
#'
#' @param client [OAuthClient] instance
#' @param state Plain (decrypted) state string used as the logical key
#' @param shiny_session Optional pre-captured Shiny session context.
#' @return Validated state-store value list.
#' @keywords internal
#' @noRd
state_store_get <- function(client, state, shiny_session = NULL) {
  S7::check_is_S7(client, class = OAuthClient)
  if (!is_valid_string(state)) {
    try(
      audit_event(
        "state_store_lookup_failed",
        context = list(
          provider = client@provider@name %||% NA_character_,
          issuer = client@provider@issuer %||% NA_character_,
          client_id_digest = string_digest(client@client_id),
          state_digest = string_digest(state %||% NA_character_),
          error_class = "shinyOAuth_state_error",
          phase = "state_store_lookup"
        ),
        shiny_session = shiny_session
      ),
      silent = TRUE
    )
    err_invalid_state("Invalid or missing state")
  }

  key <- state_cache_key(state)
  store <- client@state_store
  ssv <- NULL
  get_error_class <- NULL
  get_error_message <- NULL

  tryCatch(
    {
      ssv <- state_store_backend_call(
        store[["get"]](key, missing = NULL),
        "state_store_lookup"
      )
      ssv <- validate_state_store_value(
        state_store_unseal(ssv, client, state),
        client,
        validate_policy_fields = FALSE
      )
    },
    error = function(e) {
      get_error_class <<- paste(class(e), collapse = ", ")
      get_error_message <<- conditionMessage(e)
      try(
        audit_event(
          "state_store_lookup_failed",
          context = list(
            provider = client@provider@name %||% NA_character_,
            issuer = client@provider@issuer %||% NA_character_,
            client_id_digest = string_digest(client@client_id),
            state_digest = string_digest(state),
            error_class = get_error_class,
            phase = "state_store_lookup"
          ),
          shiny_session = shiny_session
        ),
        silent = TRUE
      )
    }
  )

  if (!is.null(get_error_message) || is.null(ssv)) {
    err_invalid_state(
      get_error_message %||% "State store entry is missing or malformed",
      context = list(
        provider = client@provider@name %||% NA_character_,
        issuer = client@provider@issuer %||% NA_character_,
        client_id_digest = string_digest(client@client_id),
        state_digest = string_digest(state),
        get_error_class = get_error_class %||% NA_character_,
        phase = "state_store_lookup"
      )
    )
  }

  ssv
}

## 2.2 Fetch and remove state entry --------------------------------------------

#' Fetch and remove the single-use state entry
#'
#' Uses the client's `state_store` to read and remove the state-bound values
#' after the encrypted callback payload has been decrypted and validated.
#'
#' When the store exposes an atomic `[["take"]](key, missing)` method (see
#' [custom_cache()]), that path is used first so single-use semantics still
#' hold under concurrent access.
#' When `[["take"]]()` is unavailable, the function falls back to `[["get"]]()` +
#' `[["remove"]]()` with a post-removal absence check.
#' That fallback is safe for per-process caches such as [cachem::cache_mem()].
#' For shared stores it errors by default, because non-atomic get+remove cannot
#' guarantee single-use semantics under concurrent access; operators may opt in
#' to that weaker fallback with
#' `options(shinyOAuth.allow_non_atomic_state_store = TRUE)`, but doing so is
#' discouraged.
#'
#' @param client [OAuthClient] instance
#' @param state Plain (decrypted) state string used as the logical key
#' @param shiny_session Optional pre-captured Shiny session context (from
#'   `capture_shiny_session_context()`) to include in audit events. Used when
#'   calling from async workers that lack access to the reactive domain.
#'
#' @return Validated state-store value list. On failure this function raises
#'   `err_invalid_state()` instead of returning a partial result.
#' @keywords internal
#' @noRd
state_store_get_remove <- function(client, state, shiny_session = NULL) {
  S7::check_is_S7(client, class = OAuthClient)
  # Validate state early and emit audited error instead of raw assertion
  if (!is_valid_string(state)) {
    try(
      audit_event(
        "state_store_lookup_failed",
        context = list(
          provider = client@provider@name %||% NA_character_,
          issuer = client@provider@issuer %||% NA_character_,
          client_id_digest = string_digest(client@client_id),
          state_digest = string_digest(state %||% NA_character_),
          error_class = "shinyOAuth_state_error",
          phase = "state_store_lookup"
        ),
        shiny_session = shiny_session
      ),
      silent = TRUE
    )
    err_invalid_state("Invalid or missing state")
  }

  key <- state_cache_key(state)
  store <- client@state_store

  # Prefer atomic [["take"]]() when available; fall back to [["get"]]() + [["remove"]]().
  has_take <- !is.null(store[["take"]]) && is.function(store[["take"]])

  if (has_take) {
    ssv <- state_store_consume_atomic(store, key, client, state, shiny_session)
  } else {
    # Fail closed: the non-atomic get()+remove() fallback is only safe for
    # per-process caches.  cachem::cache_mem() is the only built-in backend
    # that is inherently per-process; cachem::cache_disk() and any other
    # shared or custom stores MUST provide an atomic [["take"]]() method to
    # guarantee single-use state consumption under concurrent access.
    #
    # Users can opt in to the non-atomic fallback for shared stores by setting
    # options(shinyOAuth.allow_non_atomic_state_store = TRUE). This is
    # discouraged because it re-opens the TOCTOU replay window, but may be
    # acceptable when the deployment has sticky sessions or other external
    # safeguards.
    if (!inherits(store, "cache_mem")) {
      if (identical(client@state_transport, "reference")) {
        err_config(
          "Reference state transport requires atomic take() for shared stores"
        )
      }
      if (isTRUE(getOption("shinyOAuth.allow_non_atomic_state_store"))) {
        warn_pkg(
          "Using non-atomic get()+remove() state store fallback",
          c(
            "!" = paste0(
              "Single-use state enforcement uses a non-atomic get+remove fallback. ",
              "This cannot guarantee single-use under concurrent access and may ",
              "allow replay attacks in multi-worker deployments with shared stores."
            ),
            "i" = paste0(
              "Opted in via `options(shinyOAuth.allow_non_atomic_state_store = TRUE)`. ",
              "Provide an atomic `$take()` via `custom_cache(take = ...)` for ",
              "replay-safe state stores."
            )
          ),
          class = "shinyOAuth_non_atomic_state_store_warning",
          .frequency = "once",
          .frequency_id = "shinyOAuth_non_atomic_state_store"
        )
      } else {
        err_config(
          c(
            "Shared state store requires atomic `$take(key, missing)` method",
            "i" = paste0(
              "Non-atomic get()+remove() cannot guarantee single-use state ",
              "consumption under concurrent access, which may allow replay attacks ",
              "in multi-worker deployments with shared stores."
            ),
            "i" = paste0(
              "Provide an atomic `$take()` via `custom_cache(take = ...)` ",
              "(e.g., Redis GETDEL, SQL DELETE ... RETURNING) or use ",
              "`cachem::cache_mem()` for single-process deployments."
            ),
            "i" = paste0(
              "If you accept the replay risk (e.g., sticky sessions), set ",
              "`options(shinyOAuth.allow_non_atomic_state_store = TRUE)` to ",
              "allow the non-atomic fallback."
            )
          )
        )
      }
    }
    ssv <- state_store_consume_fallback(
      store,
      key,
      client,
      state,
      shiny_session
    )
  }

  # Both GET and POST use the bridge, including provider-selected modes.
  oauth_form_post_store_remove_siblings(client, state)

  ssv
}


## 2.3 Atomic consume path -----------------------------------------------------

#' Consume a state-store entry atomically
#'
#' @param store State-store backend exposing `[["take"]]()`.
#' @param key Computed store key.
#' @param client OAuth client used for audit context.
#' @param state Raw state string.
#' @param shiny_session Optional Shiny session context.
#' @return Validated state-store value list.
#' @keywords internal
#' @noRd
state_store_consume_atomic <- function(
  store,
  key,
  client,
  state,
  shiny_session
) {
  ssv <- NULL
  consume_error_class <- NULL
  consume_error_message <- NULL

  tryCatch(
    {
      ssv <- state_store_backend_call(
        store[["take"]](key, missing = NULL),
        "state_store_atomic_take"
      )
      # Validate the returned value in the same tryCatch so failures are
      # audited consistently
      ssv <- validate_state_store_value(
        state_store_unseal(ssv, client, state),
        client
      )
    },
    error = function(e) {
      consume_error_class <<- paste(class(e), collapse = ", ")
      consume_error_message <<- conditionMessage(e)
      try(
        audit_event(
          "state_store_lookup_failed",
          context = list(
            provider = client@provider@name %||% NA_character_,
            issuer = client@provider@issuer %||% NA_character_,
            client_id_digest = string_digest(client@client_id),
            state_digest = string_digest(state),
            error_class = consume_error_class,
            phase = "state_store_atomic_take"
          ),
          shiny_session = shiny_session
        ),
        silent = TRUE
      )
    }
  )

  if (!is.null(consume_error_message) || is.null(ssv)) {
    ctx <- list(
      provider = client@provider@name %||% NA_character_,
      issuer = client@provider@issuer %||% NA_character_,
      client_id_digest = string_digest(client@client_id),
      state_digest = string_digest(state),
      consume_error_class = consume_error_class %||% NA_character_,
      phase = "state_store_atomic_take"
    )
    err_invalid_state(
      consume_error_message %||% "State store entry is missing or malformed",
      context = ctx
    )
  }

  ssv
}


## 2.4 Non-atomic fallback path ------------------------------------------------

#' Consume a state-store entry with a fallback path
#'
#' @param store State-store backend exposing `[["get"]]()` and `[["remove"]]()`.
#' @param key Computed store key.
#' @param client OAuth client used for audit context.
#' @param state Raw state string.
#' @param shiny_session Optional Shiny session context.
#' @return Validated state-store value list.
#' @keywords internal
#' @noRd
state_store_consume_fallback <- function(
  store,
  key,
  client,
  state,
  shiny_session
) {
  ssv <- NULL
  get_succeeded <- FALSE
  remove_succeeded <- FALSE
  get_error_class <- NULL
  get_error_message <- NULL
  remove_error_class <- NULL

  # -- Step 1: Get the value --------------------------------------------------
  tryCatch(
    {
      ssv <- state_store_backend_call(
        store[["get"]](key, missing = NULL),
        "state_store_lookup"
      )
      ssv <- validate_state_store_value(
        state_store_unseal(ssv, client, state),
        client
      )
      get_succeeded <- TRUE
    },
    error = function(e) {
      get_error_class <<- paste(class(e), collapse = ", ")
      get_error_message <<- conditionMessage(e)
      try(
        audit_event(
          "state_store_lookup_failed",
          context = list(
            provider = client@provider@name %||% NA_character_,
            issuer = client@provider@issuer %||% NA_character_,
            client_id_digest = string_digest(client@client_id),
            state_digest = string_digest(state),
            error_class = get_error_class,
            phase = "state_store_lookup"
          ),
          shiny_session = shiny_session
        ),
        silent = TRUE
      )
    }
  )

  # -- Step 2: Remove + post-check -------------------------------------------
  # Do NOT trust the return value of [["remove"]]() (e.g., cachem::cache_mem()
  # returns TRUE even for already-absent keys).  Instead, always verify
  # absence via a post-removal [["get"]]().
  tryCatch(
    {
      state_store_backend_call(store[["remove"]](key), "state_store_removal")
      # Post-check: the key MUST be absent now.  If the store is shared and
      # another consumer already removed the entry, the key is absent and
      # remove was a no-op — that is the expected single-use path. However,
      # if the key is *still present* after our remove, something went wrong.
      post <- state_store_backend_call(
        store[["get"]](key, missing = NA),
        "state_store_removal"
      )
      remove_succeeded <- isTRUE(is.na(post))
    },
    error = function(e) {
      remove_error_class <<- paste(class(e), collapse = ", ")
      try(
        audit_event(
          "state_store_removal_failed",
          context = list(
            provider = client@provider@name %||% NA_character_,
            issuer = client@provider@issuer %||% NA_character_,
            client_id_digest = string_digest(client@client_id),
            state_digest = string_digest(state),
            error_class = remove_error_class,
            phase = "state_store_removal"
          ),
          shiny_session = shiny_session
        ),
        silent = TRUE
      )
    }
  )

  if (!(get_succeeded && remove_succeeded)) {
    ctx <- list(
      provider = client@provider@name %||% NA_character_,
      issuer = client@provider@issuer %||% NA_character_,
      client_id_digest = string_digest(client@client_id),
      state_digest = string_digest(state),
      get_succeeded = get_succeeded,
      remove_succeeded = remove_succeeded,
      get_error_class = get_error_class %||% NA_character_,
      remove_error_class = remove_error_class %||% NA_character_,
      phase = "state_store_access"
    )
    final_msg <- if (!is.null(get_error_message)) {
      get_error_message
    } else {
      "State access failed"
    }
    err_invalid_state(final_msg, context = ctx)
  }

  ssv
}


## 2.5 Shared state-store validation -------------------------------------------

#' Validate a retrieved state-store value
#'
#' @param ssv Retrieved state-store value.
#' @param client OAuth client whose policy determines whether PKCE and nonce
#'   values are required.
#' @param validate_policy_fields Whether to require and validate the PKCE and
#'   nonce fields that are controlled by the client policy. Set this to `FALSE`
#'   only for pre-consumption browser-token checks.
#' @return Invisibly returns `ssv` on success. Otherwise this function raises a
#'   state error.
#' @keywords internal
#' @noRd
validate_state_store_value <- function(
  ssv,
  client,
  validate_policy_fields = TRUE
) {
  if (is.null(ssv) || !is.list(ssv)) {
    abort_pkg(
      "State store entry is missing or malformed",
      class = c("shinyOAuth_state_error", "shinyOAuth_error")
    )
  }

  # Custom stores may serialize away unused NULLs. Only require the fields
  # that the current client policy can actually consume later.
  required_keys <- "browser_token"
  if (isTRUE(validate_policy_fields) && isTRUE(client@provider@use_pkce)) {
    required_keys <- c(required_keys, "pkce_code_verifier")
  }
  if (isTRUE(validate_policy_fields) && isTRUE(client@provider@use_nonce)) {
    required_keys <- c(required_keys, "nonce")
  }

  missing_keys <- setdiff(required_keys, names(ssv))
  if (length(missing_keys) > 0) {
    abort_pkg(
      "State store entry is malformed: missing required fields",
      c(
        "i" = paste0("Missing: ", paste(missing_keys, collapse = ", "))
      ),
      class = c("shinyOAuth_state_error", "shinyOAuth_error")
    )
  }
  if (!is_valid_string(ssv[["browser_token"]])) {
    abort_pkg(
      "State store entry is malformed: browser_token must be a non-empty string",
      class = c("shinyOAuth_state_error", "shinyOAuth_error")
    )
  }

  if (
    isTRUE(validate_policy_fields) &&
      isTRUE(client@provider@use_pkce) &&
      !is_valid_string(ssv[["pkce_code_verifier"]])
  ) {
    abort_pkg(
      paste0(
        "State store entry is malformed: pkce_code_verifier must be ",
        "a non-empty string when PKCE is enabled"
      ),
      class = c("shinyOAuth_state_error", "shinyOAuth_error")
    )
  }

  if (
    isTRUE(validate_policy_fields) &&
      isTRUE(client@provider@use_nonce) &&
      !is_valid_string(ssv[["nonce"]])
  ) {
    abort_pkg(
      paste0(
        "State store entry is malformed: nonce must be a non-empty string ",
        "when nonce validation is enabled"
      ),
      class = c("shinyOAuth_state_error", "shinyOAuth_error")
    )
  }

  invisible(ssv)
}

# External state-store records use a separate, context-bound encryption key. The
# HMAC derivation binds ciphertext to this client/provider and state lookup key,
# preventing a backend from moving valid records between login transactions.
state_store_sealing_key <- function(client, state) {
  openssl::sha256(
    serialize(
      list(
        "shinyOAuth:external-state-record:v1",
        state_cache_key(state),
        client@client_id,
        client@provider@issuer,
        client@provider@token_url
      ),
      NULL,
      version = 2
    ),
    key = normalize_key32(client@state_key)
  )
}

state_store_seal <- function(record, client, state) {
  if (inherits(client@state_store, "cache_mem")) {
    return(record)
  }
  list(
    sealed_state_record = state_encrypt_gcm(
      record,
      key = state_store_sealing_key(client, state)
    )
  )
}

state_store_unseal <- function(record, client, state) {
  if (inherits(client@state_store, "cache_mem")) {
    return(record)
  }
  if (!is.list(record) || !is_valid_string(record[["sealed_state_record"]])) {
    err_invalid_state("External state store entry is missing or is not sealed")
  }
  # The context JSON is itself a string in the encrypted JSON record, so allow
  # its escaping plus browser/PKCE/nonce fields, then both base64 envelopes.
  max_ct <- 2L * authorization_context_max_bytes + 8192L
  if (identical(client@state_transport, "reference")) {
    max_ct <- max_ct +
      get_option_env_positive_number(
        "shinyOAuth.state_max_token_chars",
        "shinyOAuth_STATE_MAX_TOKEN_CHARS",
        8192
      )
  }
  max_ct_b64 <- 4L * ceiling(max_ct / 3L)
  max_wrapper <- max_ct_b64 + 256L
  state_decrypt_gcm(
    record[["sealed_state_record"]],
    key = state_store_sealing_key(client, state),
    size_limits = list(
      token = 4L * ceiling(max_wrapper / 3L),
      wrapper = max_wrapper,
      ct_b64 = max_ct_b64,
      ct = max_ct
    )
  )
}

# Bind all fields used by callback processing, with stable names and NULLs so
# harmless backend field reordering or omission of unused NULLs is tolerated.
state_store_record_digest <- function(record, client) {
  fields <- c("browser_token", "pkce_code_verifier", "nonce")
  if (!is.null(record[["state_payload"]])) {
    fields <- c(fields, "state_payload")
  }
  if (!is.null(record[["transaction_context"]])) {
    fields <- c(fields, "transaction_context")
  }
  canonical <- stats::setNames(
    lapply(fields, function(nm) record[[nm]]),
    fields
  )
  openssl::sha256(
    serialize(canonical, NULL, version = 2),
    key = openssl::sha256(
      charToRaw("shinyOAuth:state-record-comparison:v1"),
      key = normalize_key32(client@state_key)
    )
  )
}

# Capture the preliminary record before consuming. Reject a changed record
# before its PKCE verifier, nonce, or browser binding can be used.
state_store_consume_checked <- function(
  client,
  state,
  expected_record,
  shiny_session = NULL,
  .transaction_context = NULL,
  .transaction_context_digest = NULL,
  .state_payload = NULL
) {
  if (!is.null(.state_payload)) {
    state_reference_verify_record(client, .state_payload, expected_record)
  }
  state_record_verify_authorization_context(
    expected_record,
    .transaction_context_digest
  )
  # The future manager supplies the exact context only after validating its
  # intended owner and generation. Legacy callbacks cannot consume managed state.
  if (
    !identical(expected_record[["transaction_context"]], .transaction_context)
  ) {
    err_invalid_state(
      "Managed authorization requires its verified transaction context"
    )
  }
  expected_digest <- state_store_record_digest(expected_record, client)
  consumed <- state_store_get_remove(
    client,
    state,
    shiny_session = shiny_session
  )
  if (
    !constant_time_compare(
      expected_digest,
      state_store_record_digest(consumed, client)
    )
  ) {
    err_invalid_state("State store record changed during consumption")
  }
  consumed
}

state_reference_digest <- function(client, encrypted) {
  paste(
    openssl::sha256(
      charToRaw(encrypted),
      key = openssl::sha256(
        charToRaw("shinyOAuth:state-reference-payload:v1"),
        key = normalize_key32(client@state_key)
      )
    ),
    collapse = ""
  )
}

state_reference_resolve <- function(client, reference, shiny_session = NULL) {
  tryCatch(
    {
      validate_state(reference)
      record <- state_store_get(client, reference, shiny_session)
      encrypted <- record[["state_payload"]]
      if (!is_valid_string(encrypted)) {
        err_invalid_state("State reference has no encrypted payload")
      }
      payload <- state_decrypt_gcm(encrypted, client@state_key)
      if (
        !identical(payload[["state"]], reference) ||
          !is.null(payload[["reference_payload_digest"]])
      ) {
        err_invalid_state(
          "State reference does not match its encrypted payload"
        )
      }
      payload[["reference_payload_digest"]] <- state_reference_digest(
        client,
        encrypted
      )
      payload
    },
    error = function(error) {
      try(
        audit_event(
          "state_parse_failure",
          context = list(
            reason = "state_reference_rejected",
            state_digest = string_digest(reference),
            error_class = class(error)[[1L]]
          ),
          shiny_session = shiny_session
        ),
        silent = TRUE
      )
      rethrow_with_context(
        error,
        class = c("shinyOAuth_state_error", "shinyOAuth_error")
      )
    }
  )
}

state_reference_validate_payload <- function(client, payload) {
  if (identical(client@state_transport, "reference")) {
    validate_state(payload[["state"]])
    digest <- payload[["reference_payload_digest"]]
    if (!is_valid_string(digest) || !grepl("^[a-f0-9]{64}$", digest)) {
      err_invalid_state("Cached state reference has no payload binding")
    }
  }
  invisible(NULL)
}

state_reference_verify_record <- function(client, payload, record) {
  if (!identical(client@state_transport, "reference")) {
    return(invisible(NULL))
  }
  state_reference_validate_payload(client, payload)
  encrypted <- record[["state_payload"]]
  if (
    !is_valid_string(encrypted) ||
      !constant_time_compare(
        payload[["reference_payload_digest"]],
        state_reference_digest(client, encrypted)
      )
  ) {
    err_invalid_state(
      "State reference payload changed during callback processing"
    )
  }
  invisible(NULL)
}

# Backend exceptions can contain credentials or stored records. Never attach
# the original condition as a parent or forward its message to audit/OTel.
state_store_backend_call <- function(expr, phase) {
  tryCatch(force(expr), error = function(e) {
    err_invalid_state(
      "State store backend operation failed",
      context = list(phase = phase, backend_error_class = class(e)[[1L]])
    )
  })
}
