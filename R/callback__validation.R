# 1 Validate and consume the transaction ---------------------------------------

#' Finish callback processing from validated inputs
#'
#' Completes callback handling once callback values are available, optionally
#' reusing pre-decrypted state and already-consumed state-store values from the
#' main thread. Used by [handle_callback()] directly and by async module flows
#' after the main process has already consumed state.
#'
#' @param oauth_client [OAuthClient] configuration.
#' @param code Authorization code returned by the provider.
#' @param payload Encrypted state payload returned by the provider.
#' @param browser_token Browser-bound session token that must match stored
#'   state.
#' @param decrypted_payload Optional pre-decrypted state payload.
#' @param state_store_values Optional pre-fetched state-store record.
#' @param trace_id_seeded Whether the surrounding callback span already started
#'   with the recovered shinyOAuth trace id.
#' @param shiny_session Optional Shiny session context.
#' @param .transaction_context Internal context already checked by the manager
#'   against the intended owner and session generation.
#' @return An [OAuthToken] object on success. Otherwise this function raises a
#'   typed error.
#' @keywords internal
#' @noRd
handle_callback_internal <- function(
  oauth_client,
  code,
  payload,
  browser_token,
  decrypted_payload = NULL,
  state_store_values = NULL,
  trace_id_seeded = FALSE,
  shiny_session = NULL,
  .transaction_context = NULL,
  .on_state_validated = NULL
) {
  # Type checks ----------------------------------------------------------------

  S7::check_is_S7(oauth_client, class = OAuthClient)

  # Read introspection settings from client (already validated by OAuthClient)
  introspect <- isTRUE(oauth_client@introspect)

  # Validate required callback params without leaking raw assertion messages
  if (!is_valid_string(code)) {
    err_invalid_state("Callback missing authorization code")
  }
  if (!is_valid_string(payload)) {
    err_invalid_state("Callback missing state payload")
  }
  # (Browser token gets validated below)

  # Defensive: avoid hashing/storing arbitrarily large query-derived inputs.
  # This duplicates the check in oauth_module_server's .process_query() by
  # design, so that direct callers of handle_callback() are also protected.
  validate_untrusted_query_param(
    "code",
    code,
    max_bytes = oauth_callback_limits()[["code"]]
  )
  validate_untrusted_query_param(
    "state",
    payload,
    max_bytes = oauth_callback_limits()[["state"]]
  )
  # Browser token is not query-derived in the module, but handle_callback() is
  # exported and may be called directly with attacker-controlled inputs.
  # Cap it before any hashing/auditing to avoid a DoS footgun.
  validate_untrusted_query_param(
    "browser_token",
    browser_token,
    max_bytes = oauth_callback_limits()[["browser_token"]]
  )

  # Decrypt & verify payload ---------------------------------------------------

  # Allow callers to provide a pre-decrypted/validated payload to support
  # async flows that prefetch state on the main thread.
  if (!is.null(decrypted_payload)) {
    payload <- state_payload_revalidate(
      oauth_client,
      decrypted_payload,
      shiny_session = shiny_session,
      audit_success = FALSE
    )
  } else {
    payload <- with_otel_span(
      "shinyOAuth.callback.validate",
      {
        # Payload-validation failures are audited inside
        # state_payload_decrypt_validate(); success is emitted only after the
        # browser token and single-use state checks succeed.
        payload <- state_payload_decrypt_validate(
          oauth_client,
          payload,
          shiny_session = shiny_session,
          audit_success = FALSE
        )
        if (!isTRUE(trace_id_seeded)) {
          otel_set_span_attributes(
            attributes = list(
              shinyoauth.trace_id = payload[["trace_id"]] %||%
                NULL
            )
          )
        }
        payload
      },
      attributes = otel_client_attributes(
        client = oauth_client,
        shiny_session = shiny_session,
        phase = "callback.state_payload"
      )
    )
  }

  with_trace_id(
    payload[["trace_id"]] %||% NULL,
    {
      if (is.null(decrypted_payload) && !isTRUE(trace_id_seeded)) {
        otel_set_span_attributes(
          attributes = list(
            shinyoauth.trace_id = payload[["trace_id"]] %||%
              NULL
          )
        )
      }

      # Audit: callback received
      try(
        {
          audit_event(
            "callback_received",
            context = list(
              provider = oauth_client@provider@name %||% NA_character_,
              issuer = oauth_client@provider@issuer %||% NA_character_,
              client_id_digest = string_digest(oauth_client@client_id),
              code_digest = string_digest(code),
              state_digest = string_digest(
                payload[["state"]] %||% payload
              ),
              browser_token_digest = string_digest(browser_token)
            ),
            shiny_session = shiny_session
          )
        },
        silent = TRUE
      )

      # Retrieve state_info from state store ---------------------------------------
      # State is the key; value is a list with browser_token, pkce_code_verifier, nonce
      state_store_preconsumed <- !is.null(state_store_values)
      if (is.null(state_store_values)) {
        state_store_values <- with_otel_span(
          "shinyOAuth.callback.validate",
          {
            state_store_get(
              oauth_client,
              payload[["state"]],
              shiny_session = shiny_session
            )
          },
          attributes = otel_client_attributes(
            client = oauth_client,
            shiny_session = shiny_session,
            phase = "callback.state_store_lookup"
          )
        )
      }

      state_reference_verify_record(oauth_client, payload, state_store_values)
      state_record_verify_authorization_context(
        state_store_values,
        payload[["transaction_context_digest"]]
      )
      if (
        !identical(
          state_store_values[["transaction_context"]],
          .transaction_context
        )
      ) {
        err_invalid_state(
          "Managed authorization requires its verified transaction context"
        )
      }

      # Verify browser token -------------------------------------------------------

      # Verify browser_token matches
      tryCatch(
        with_otel_span(
          "shinyOAuth.callback.validate",
          {
            # First validate the format of the provided browser_token. If validation
            # fails, reclassify to a state error so downstream handling/auditing
            # consistently treats it as a state mismatch rather than PKCE.
            tryCatch(
              validate_browser_token(browser_token),
              error = function(e) {
                err_invalid_state(
                  "Invalid browser token",
                  context = list(
                    original_error_class = paste(class(e), collapse = ", ")
                  )
                )
              }
            )

            # Then verify the browser_token matches what was stored for this state.
            # Use a timing-safe comparison to avoid leaking information via
            # early-exit string comparisons.
            if (
              !constant_time_compare(
                state_store_values[["browser_token"]],
                browser_token
              )
            ) {
              err_invalid_state("Browser token mismatch")
            }
          },
          attributes = otel_client_attributes(
            client = oauth_client,
            shiny_session = shiny_session,
            phase = "callback.browser_token_validation"
          )
        ),
        error = function(e) {
          try(
            audit_event(
              "callback_validation_failed",
              context = list(
                provider = oauth_client@provider@name %||% NA_character_,
                issuer = oauth_client@provider@issuer %||% NA_character_,
                client_id_digest = string_digest(oauth_client@client_id),
                state_digest = string_digest(
                  payload[["state"]] %||% NA_character_
                ),
                browser_token_digest = string_digest(browser_token),
                error_class = paste(class(e), collapse = ", "),
                phase = "browser_token_validation"
              ),
              shiny_session = shiny_session
            ),
            silent = TRUE
          )
          rethrow_with_context(e)
        }
      )

      if (!isTRUE(state_store_preconsumed)) {
        state_store_values <- with_otel_span(
          "shinyOAuth.callback.validate",
          {
            # Centralized auditing for state store consumption occurs in
            # state_store_get_remove().
            state_store_consume_checked(
              oauth_client,
              payload[["state"]],
              expected_record = state_store_values,
              shiny_session = shiny_session,
              .transaction_context = .transaction_context,
              .transaction_context_digest = payload[[
                "transaction_context_digest"
              ]],
              .state_payload = payload
            )
          },
          attributes = otel_client_attributes(
            client = oauth_client,
            shiny_session = shiny_session,
            phase = "callback.state_store_consume"
          )
        )
      }
      audit_callback_validation_success(oauth_client, payload, shiny_session)
      if (!is.null(.on_state_validated)) {
        .on_state_validated(payload)
      }

      # Swap code for token --------------------------------------------------------

      # Now we can call the token endpoint to swap the code for token(s)

      # Verify PKCE code verifier is present if needed
      code_verifier <- state_store_values[["pkce_code_verifier"]]
      tryCatch(
        with_otel_span(
          "shinyOAuth.callback.validate",
          {
            # validate_code_verifier() throws on invalid input; no return value check
            # needed since the function either succeeds or aborts.
            if (isTRUE(oauth_client@provider@use_pkce)) {
              validate_code_verifier(code_verifier)
            }
          },
          attributes = otel_client_attributes(
            client = oauth_client,
            shiny_session = shiny_session,
            phase = "callback.pkce_verifier_validation"
          )
        ),
        error = function(e) {
          try(
            audit_event(
              "callback_validation_failed",
              context = list(
                provider = oauth_client@provider@name %||% NA_character_,
                issuer = oauth_client@provider@issuer %||% NA_character_,
                client_id_digest = string_digest(oauth_client@client_id),
                state_digest = string_digest(
                  payload[["state"]] %||% NA_character_
                ),
                error_class = paste(class(e), collapse = ", "),
                phase = "pkce_verifier_validation"
              ),
              shiny_session = shiny_session
            ),
            silent = TRUE
          )
          rethrow_with_context(e)
        }
      )

      target_request <- token_target_request(
        oauth_client,
        limits = if (is.null(payload[["target_limits"]])) {
          NULL
        } else {
          connection_data_decode(payload[["target_limits"]])
        }
      )
      # Perform token exchange
      token_request_started_at <- as.numeric(Sys.time())
      token_set <- tryCatch(
        {
          exchange_args <- list(
            client = oauth_client,
            code = code,
            code_verifier = code_verifier,
            shiny_session = shiny_session
          )
          if (!is.null(target_request)) {
            exchange_args[["target_request"]] <- target_request
          }
          ts <- do.call(
            call_with_optional_shiny_session,
            c(list(swap_code_for_token_set), exchange_args)
          )
          ts <- token_target_response(oauth_client, ts, target_request)
          try(
            audit_event(
              "token_exchange",
              context = list(
                provider = oauth_client@provider@name %||% NA_character_,
                issuer = oauth_client@provider@issuer %||% NA_character_,
                client_id_digest = string_digest(oauth_client@client_id),
                code_digest = string_digest(code),
                used_pkce = isTRUE(oauth_client@provider@use_pkce),
                received_id_token = isTRUE(is_valid_string(
                  ts[["id_token"]] %||% NA_character_
                )),
                received_refresh_token = isTRUE(is_valid_string(
                  ts[["refresh_token"]] %||% NA_character_
                )),
                expires_in_synthesized = !(is.numeric(ts[[
                  "expires_in",
                  exact = TRUE
                ]]) &&
                  is.finite(ts[["expires_in"]]))
              ),
              shiny_session = shiny_session
            ),
            silent = TRUE
          )
          ts
        },
        error = function(e) {
          try(
            audit_event(
              "token_exchange_error",
              context = list(
                provider = oauth_client@provider@name %||% NA_character_,
                issuer = oauth_client@provider@issuer %||% NA_character_,
                client_id_digest = string_digest(oauth_client@client_id),
                code_digest = string_digest(code),
                error_class = paste(class(e), collapse = ", ")
              ),
              shiny_session = shiny_session
            ),
            silent = TRUE
          )
          rethrow_with_context(e)
        }
      )

      # Note that token_set is a named list with various fields; may include:
      # - access_token
      # - token_type
      # - expires_in
      # - refresh_token
      # - scope
      # - id_token
      # - ... plus any extra fields returned by the provider

      # Capture provider parameters before verify_token_set() adds internal
      # metadata. Only the accepted token is returned to the caller below.
      extra_fields <- token_response_extra_fields(token_set)

      # Validate token_type immediately after token exchange, before any userinfo
      # call. This prevents sending an inappropriate Bearer token to the provider
      # when a non-Bearer token_type (e.g., DPoP) is returned.
      token_set <- apply_missing_token_type_policy(oauth_client, token_set)
      verify_token_type_allowlist(oauth_client, token_set)

      # Verify token ---------------------------------------------------------------
      #
      # Validate ID token signature/claims (including nonce) BEFORE fetching
      # userinfo. This ensures cryptographic validation occurs before making
      # external calls or exposing PII via userinfo endpoint.

      # Verify nonce is present if needed
      nonce <- state_store_values[["nonce"]]
      tryCatch(
        with_otel_span(
          "shinyOAuth.callback.validate",
          {
            # validate_oidc_nonce() throws on invalid input; no return value check
            # needed since the function either succeeds or aborts.
            if (oauth_client@provider@use_nonce) {
              validate_oidc_nonce(nonce)
            }
          },
          attributes = otel_client_attributes(
            client = oauth_client,
            shiny_session = shiny_session,
            phase = "callback.nonce_validation"
          )
        ),
        error = function(e) {
          try(
            audit_event(
              "callback_validation_failed",
              context = list(
                provider = oauth_client@provider@name %||% NA_character_,
                issuer = oauth_client@provider@issuer %||% NA_character_,
                client_id_digest = string_digest(oauth_client@client_id),
                state_digest = string_digest(
                  payload[["state"]] %||% NA_character_
                ),
                error_class = paste(class(e), collapse = ", "),
                phase = "nonce_validation"
              ),
              shiny_session = shiny_session
            ),
            silent = TRUE
          )
          rethrow_with_context(e)
        }
      )

      # Verify token set: validates ID token signature + claims (including nonce),
      # scope reconciliation, and token_type. Userinfo is NOT yet present; the
      # subject match check will run after userinfo is fetched below.
      defer_certificate_binding <- isTRUE(introspect) &&
        client_requires_observed_mtls_cnf(oauth_client) &&
        !is_valid_string(
          token_cnf_x5t_s256(
            access_token = token_set[["access_token"]],
            cnf = token_set[["cnf"]] %||% NULL
          )
        )
      token_set <- verify_token_set(
        oauth_client,
        token_set = token_set,
        nonce = nonce,
        is_refresh = FALSE,
        requested_max_age = payload_requested_max_age(payload),
        requested_scopes = token_target_verification_scopes(
          oauth_client,
          target_request,
          token_set
        ) %||%
          payload[["scopes"]] %||%
          NULL,
        shiny_session = shiny_session,
        defer_certificate_binding = defer_certificate_binding,
        introspection_pending = isTRUE(introspect)
      )
      effective_token_type <- resolve_effective_access_token_type(
        oauth_client,
        token_set = token_set
      )

      token <- OAuthToken(
        access_token = token_set[["access_token"]] %||%
          err_token("Token response missing access_token"),
        token_type = effective_token_type,
        refresh_token = token_set[["refresh_token"]] %||%
          NA_character_,
        expires_at = if (
          is.numeric(token_set[["expires_in"]]) &&
            is.finite(token_set[["expires_in"]])
        ) {
          token_request_started_at +
            as.numeric(
              token_set[["expires_in"]]
            )
        } else {
          resolve_missing_expires_in(
            phase = "exchange_code",
            now = token_request_started_at
          )
        },
        id_token = token_set[["id_token"]] %||% NA_character_,
        original_id_token = token_set[["id_token"]] %||% NA_character_,
        cnf = resolve_token_cnf(
          cnf = token_set[["cnf"]],
          access_token = token_set[["access_token"]]
        ),
        granted_scopes = token_set[["granted_scopes"]] %||%
          character(0),
        granted_scopes_verified = isTRUE(
          token_set[["granted_scopes_verified"]]
        ),
        id_token_validated = isTRUE(token_set[[".id_token_validated"]]),
        extra_fields = extra_fields,
        initial_extra_fields = extra_fields
      )

      intro_res <- NULL
      if (isTRUE(introspect)) {
        intro_res <- call_with_optional_shiny_session(
          introspect_token,
          oauth_client = oauth_client,
          oauth_token = token,
          which = "access",
          async = FALSE,
          shiny_session = shiny_session
        )
        token <- enforce_token_introspection_policy(
          oauth_client = oauth_client,
          token = token,
          introspection_result = intro_res,
          requested_scopes = token_target_verification_scopes(
            oauth_client,
            target_request,
            token_set
          ) %||%
            payload[["scopes"]] %||%
            effective_client_scopes(oauth_client),
          phase = "exchange_code",
          token_response_cnf = token_set[["cnf"]],
          expires_in_missing = is.null(token_set[["expires_in"]]),
          defer_subject_match = TRUE,
          target_request = target_request
        )
        validate_token_cnf_consistency(
          access_token = token@access_token,
          cnf = token_set[["cnf"]],
          introspection_result = intro_res,
          error_context = "token",
          phase = "exchange_code"
        )
        token@cnf <- resolve_token_cnf(
          cnf = token_set[["cnf"]],
          access_token = token@access_token,
          introspection_result = intro_res
        )
        token@token_type <- resolve_effective_access_token_type(
          oauth_client,
          token_set = token_set,
          introspection_result = intro_res,
          phase = "exchange_code"
        )
        validate_token_dpop_binding(
          oauth_client = oauth_client,
          token = token,
          error_context = "token",
          phase = "exchange_code"
        )
        validate_observed_dpop_cnf_required(
          oauth_client = oauth_client,
          token = token,
          introspection_result = intro_res,
          error_context = "token",
          phase = "exchange_code"
        )

        # Introspection can expose a binding even when local observation is
        # optional. Any observed certificate thumbprint must still match.
        validate_token_certificate_binding(
          token = token,
          oauth_client = oauth_client,
          error_context = "token",
          phase = "exchange_code"
        )
      }

      # Fetch userinfo -------------------------------------------------------------

      # Fetch userinfo after token validation. When introspection is enabled,
      # backfill cnf first so certificate-bound opaque tokens can satisfy the
      # initial sender-constraint check and the first automatic userinfo call.

      if (isTRUE(oauth_client@provider@userinfo_required)) {
        userinfo <- call_with_optional_shiny_session(
          fetch_userinfo,
          oauth_client = oauth_client,
          token = token,
          shiny_session = shiny_session
        )
        token_set[["userinfo"]] <- userinfo

        # OIDC Core requires UserInfo subject binding whenever a validated ID
        # token baseline is available. Explicit userinfo_id_token_match = TRUE
        # also fails closed if that baseline is missing.
        enforce_userinfo_id_token_subject_match(
          oauth_client,
          userinfo = userinfo,
          token_set = token_set
        )

        token@userinfo <- userinfo
      }

      # Return ---------------------------------------------------------------------

      # Optional token introspection validation -----------------------------------

      if (isTRUE(introspect)) {
        enforce_token_introspection_subject(
          oauth_client,
          token,
          intro_res
        )
      }

      # Audit: login success with redacted identifiers
      token <- smart_update_token_context(oauth_client, token)
      validate_token_target_grant(
        oauth_client,
        token@granted_scopes,
        target_request
      )
      if (
        is.null(target_request) &&
          (!is.null(payload[["configured_scopes"]]) ||
            !is.null(payload[["accepted_extra_scopes"]]))
      ) {
        validate_refresh_scope_grant(
          oauth_client,
          token@granted_scopes,
          list(
            scopes = payload[["scopes"]],
            required_scopes = oauth_client@required_scopes,
            accepted_extra_scopes = if (
              !is.null(payload[["accepted_extra_scopes"]])
            ) {
              connection_data_decode(payload[["accepted_extra_scopes"]])
            }
          )
        )
      }
      validate_token_acceptance_deadline(token)
      try(
        {
          # Best-effort subject extraction: prefer userinfo via selector, else ID token sub
          # Track source for audit transparency (userinfo is trusted; ID token may not be)
          sub_val <- NA_character_
          sub_source <- NA_character_
          if (!is.null(token@userinfo) && length(token@userinfo)) {
            sub_val <- resolve_userinfo_subject(oauth_client, token@userinfo)
            if (is_valid_string(sub_val)) sub_source <- "userinfo"
          }
          if (!is_valid_string(sub_val)) {
            # Attempt parse id_token payload for sub (without revalidation)
            it <- token@id_token
            if (is_valid_string(it)) {
              pl <- try(parse_jwt_payload(it), silent = TRUE)
              if (!inherits(pl, "try-error")) {
                sub_val <- pl[["sub"]] %||% NA_character_
                if (is_valid_string(sub_val)) {
                  # Mark whether this specific ID token was actually validated
                  id_token_was_validated <- isTRUE(token@id_token_validated)
                  sub_source <- if (id_token_was_validated) {
                    "id_token"
                  } else {
                    "id_token_unverified"
                  }
                }
              }
            }
          }
          audit_event(
            "login_success",
            context = list(
              provider = oauth_client@provider@name %||% NA_character_,
              issuer = oauth_client@provider@issuer %||% NA_character_,
              client_id_digest = string_digest(oauth_client@client_id),
              sub_digest = string_digest(sub_val),
              sub_source = sub_source,
              refresh_token_present = isTRUE(is_valid_string(
                token@refresh_token
              )),
              expires_at = token@expires_at
            ),
            shiny_session = shiny_session
          )
        },
        silent = TRUE
      )

      return(token)
    }
  )
}


# 2 Recover trace context ------------------------------------------------------

#' Recover callback parent tracing context
#'
#' Attempts to recover tracing metadata from the sealed login state so callback
#' spans can attach to the original login request. Used by [handle_callback()]
#' and [oauth_module_server()] when callback work resumes later in the flow.
#'
#' @param oauth_client [OAuthClient] used to validate and decrypt state.
#' @param encrypted_payload Encrypted callback state string.
#' @return A list with `trace_id` and `parent` entries.
#' @keywords internal
#' @noRd
otel_callback_parent_hint <- function(oauth_client, encrypted_payload) {
  S7::check_is_S7(oauth_client, class = OAuthClient)

  if (!otel_tracing_enabled()) {
    return(list(trace_id = NULL, parent = NULL))
  }

  if (!is_valid_string(encrypted_payload)) {
    return(list(trace_id = NULL, parent = NULL))
  }

  payload_ok <- tryCatch(
    {
      validate_untrusted_query_param(
        "state",
        encrypted_payload,
        max_bytes = oauth_callback_limits()[["state"]]
      )
      TRUE
    },
    error = function(...) FALSE
  )
  if (!isTRUE(payload_ok)) {
    return(list(trace_id = NULL, parent = NULL))
  }

  payload <- tryCatch(
    {
      pld <- if (identical(oauth_client@state_transport, "reference")) {
        state_payload_decrypt_validate(oauth_client, encrypted_payload)
      } else {
        state_decrypt_gcm(encrypted_payload, key = oauth_client@state_key)
      }
      payload_verify_issued_at(oauth_client, pld)
      if (
        !is_valid_string(pld[["client_id"]] %||% NULL) ||
          !identical(
            pld[["client_id"]],
            oauth_client@client_id
          )
      ) {
        NULL
      } else if (
        !is_valid_string(pld[["redirect_uri"]] %||% NULL) ||
          !identical(
            pld[["redirect_uri"]],
            oauth_client@redirect_uri
          )
      ) {
        NULL
      } else {
        pld
      }
    },
    error = function(...) NULL
  )
  if (is.null(payload)) {
    return(list(trace_id = NULL, parent = NULL))
  }

  list(
    trace_id = payload[["trace_id"]] %||% NULL,
    parent = otel_span_context_from_headers(
      payload[["otel_login_span_headers"]] %||% NULL
    )
  )
}
