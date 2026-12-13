# 1 Validate and consume callback state ----------------------------------------

#' Read the callback record
#'
#' Read without consuming so that a mismatched browser cannot discard a pending
#' login.
#'
#' @param oauth_client Client that initiated the login.
#' @param payload Validated state payload.
#' @param shiny_session Captured Shiny session context or NULL.
#' @param module_id Module identifier during worker preparation, otherwise NULL.
#' @return The state record.
#' @keywords internal
#' @noRd
lookup_callback_record <- function(
  oauth_client,
  payload,
  shiny_session,
  module_id
) {
  with_otel_span(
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
      module_id = module_id,
      async = if (!is.null(module_id)) TRUE,
      shiny_session = shiny_session,
      phase = "callback.state_store_lookup"
    )
  )
}

#' Verify a callback browser binding
#'
#' Check the format and stored binding before consuming state. Record only
#' digests when reporting failures.
#'
#' @param oauth_client Client that initiated the login.
#' @param payload Validated state payload.
#' @param shiny_session Captured Shiny session context or NULL.
#' @param module_id Module identifier during worker preparation, otherwise NULL.
#' @param state_store_values Record associated with the state.
#' @param browser_token Binding presented by the browser.
#' @param on_error Handler for a rejected binding.
#' @return No return value.
#' @keywords internal
#' @noRd
verify_callback_browser <- function(
  oauth_client,
  payload,
  shiny_session,
  module_id,
  state_store_values,
  browser_token,
  on_error
) {
  tryCatch(
    with_otel_span(
      "shinyOAuth.callback.validate",
      match_browser_token(browser_token, state_store_values[["browser_token"]]),
      attributes = otel_client_attributes(
        client = oauth_client,
        module_id = module_id,
        async = if (!is.null(module_id)) TRUE,
        shiny_session = shiny_session,
        phase = "callback.browser_token_validation"
      )
    ),
    error = function(e) {
      try(
        audit_callback_browser_failure(
          oauth_client,
          payload,
          browser_token,
          e,
          shiny_session
        ),
        silent = TRUE
      )
      on_error(e)
    }
  )
}

#' Match the browser token to the pending login
#'
#' Validate the token format before comparing the binding for a code or error
#' response.
#'
#' @param browser_token Binding presented by the browser.
#' @param expected Browser binding saved with the pending authorization.
#' @return No return value. A mismatch raises an invalid state error.
#' @keywords internal
#' @noRd
match_browser_token <- function(browser_token, expected) {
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

  if (!constant_time_compare(expected, browser_token)) {
    err_invalid_state("Browser token mismatch")
  }
}

#' Record a rejected callback binding
#'
#' Use the same event fields for code and error responses. Only digests of the
#' state and browser token enter the event.
#'
#' @param oauth_client Client that initiated the login.
#' @param payload Validated state payload.
#' @param browser_token Binding presented by the browser.
#' @param error Condition raised while checking the binding.
#' @param shiny_session Captured worker session, if available.
#' @return The result of recording the audit event.
#' @keywords internal
#' @noRd
audit_callback_browser_failure <- function(
  oauth_client,
  payload,
  browser_token,
  error,
  shiny_session = NULL
) {
  audit_event(
    "callback_validation_failed",
    context = list(
      provider = oauth_client@provider@name %||% NA_character_,
      issuer = oauth_client@provider@issuer %||% NA_character_,
      client_id_digest = string_digest(oauth_client@client_id),
      state_digest = string_digest(
        payload[["state"]] %||% NA_character_
      ),
      browser_token_digest = string_digest(
        browser_token %||% NA_character_
      ),
      error_class = paste(class(error), collapse = ", "),
      phase = "browser_token_validation"
    ),
    shiny_session = shiny_session
  )
}

#' Consume a verified callback record
#'
#' Consume the original record once, after checking browser ownership. Workers
#' receive the consumed record.
#'
#' @param oauth_client Client that initiated the login.
#' @param payload Validated state payload.
#' @param shiny_session Captured Shiny session context or NULL.
#' @param module_id Module identifier during worker preparation, otherwise NULL.
#' @param state_store_values Record associated with the state.
#' @param transaction_context Verified transaction context or NULL.
#' @return The consumed state record.
#' @keywords internal
#' @noRd
consume_callback_record <- function(
  oauth_client,
  payload,
  shiny_session,
  module_id,
  state_store_values,
  transaction_context
) {
  with_otel_span(
    "shinyOAuth.callback.validate",
    {
      # Centralized auditing for state store consumption occurs in
      # state_store_get_remove().
      state_store_consume_checked(
        oauth_client,
        payload[["state"]],
        expected_record = state_store_values,
        shiny_session = shiny_session,
        .transaction_context = transaction_context,
        .transaction_context_digest = payload[[
          "transaction_context_digest"
        ]],
        .state_payload = payload
      )
    },
    attributes = otel_client_attributes(
      client = oauth_client,
      module_id = module_id,
      async = if (!is.null(module_id)) TRUE,
      shiny_session = shiny_session,
      phase = "callback.state_store_consume"
    )
  )
}


# 2 Validate the transaction before exchange -----------------------------------

#' Verify the record for a code exchange
#'
#' Check the binding and transaction again for a prefetched record. Only a
#' direct callback needs to consume the record here.
#'
#' @param oauth_client Client that initiated the login.
#' @param payload Validated state payload.
#' @param shiny_session Captured Shiny session context or NULL.
#' @param state_store_values An already consumed record, or NULL for direct
#'   callbacks.
#' @param browser_token Binding presented by the browser.
#' @param transaction_context Verified transaction context or NULL.
#' @return The validated, consumed record.
#' @keywords internal
#' @noRd
validate_callback_transaction <- function(
  oauth_client,
  payload,
  shiny_session,
  state_store_values,
  browser_token,
  transaction_context
) {
  state_store_preconsumed <- !is.null(state_store_values)
  if (is.null(state_store_values)) {
    state_store_values <- lookup_callback_record(
      oauth_client,
      payload,
      shiny_session,
      NULL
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
      transaction_context
    )
  ) {
    err_invalid_state(
      "Managed authorization requires its verified transaction context"
    )
  }

  verify_callback_browser(
    oauth_client,
    payload,
    shiny_session,
    NULL,
    state_store_values,
    browser_token,
    rethrow_with_context
  )
  if (!isTRUE(state_store_preconsumed)) {
    state_store_values <- consume_callback_record(
      oauth_client,
      payload,
      shiny_session,
      NULL,
      state_store_values,
      transaction_context
    )
  }
  state_store_values
}

#' Report PKCE and nonce validation failures consistently
#'
#' Trace the check at its original point in the exchange and propagate the
#' failure with the current trace.
#'
#' @param oauth_client Client that initiated the login.
#' @param payload Validated state payload.
#' @param shiny_session Optional session context.
#' @param phase Validation step for the trace and audit log.
#' @param expr Validation expression evaluated inside the span.
#' @return The result of the check.
#' @keywords internal
#' @noRd
with_callback_validation <- function(
  oauth_client,
  payload,
  shiny_session,
  phase,
  expr
) {
  tryCatch(
    with_otel_span(
      "shinyOAuth.callback.validate",
      expr,
      attributes = otel_client_attributes(
        client = oauth_client,
        shiny_session = shiny_session,
        phase = paste0("callback.", phase)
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
            phase = phase
          ),
          shiny_session = shiny_session
        ),
        silent = TRUE
      )
      rethrow_with_context(e)
    }
  )
}


# 3 Handle state for provider errors -------------------------------------------

#' Read or consume the state for a provider error
#'
#' Read the pending record before checking the binding. Revalidate it at
#' consumption and propagate failures to the session before displaying a
#' provider error.
#'
#' @param client Client that initiated the authorization.
#' @param state State supplied with the error.
#' @param decrypted_payload Previously decrypted state or NULL.
#' @param consume Read the record if FALSE. Consume it only after verifying
#'   browser and owner if TRUE.
#' @param managed_context Verified manager context, if applicable.
#' @param expected_record Record checked during the initial read.
#' @return A validated payload and the corresponding store record.
#' @keywords internal
#' @noRd
resolve_error_callback_state <- function(
  client,
  state,
  decrypted_payload,
  consume,
  managed_context = NULL,
  expected_record = NULL
) {
  payload <- NULL
  state_store_values <- NULL
  tryCatch(
    {
      # Decrypt and validate the state payload
      payload <- if (is.null(decrypted_payload)) {
        state_payload_decrypt_validate(
          client,
          state,
          audit_success = FALSE
        )
      } else {
        state_payload_revalidate(
          client,
          decrypted_payload,
          audit_success = FALSE
        )
      }
      with_trace_id(
        payload[["trace_id"]] %||% NULL,
        {
          if (isTRUE(consume)) {
            # Consume the state store entry (single-use enforcement)
            state_store_values <- if (
              is.null(managed_context) &&
                !identical(client@state_transport, "reference")
            ) {
              state_store_get_remove(client, payload[["state"]])
            } else {
              state_store_consume_checked(
                client,
                payload[["state"]],
                expected_record = expected_record %||%
                  state_store_get(
                    client,
                    payload[["state"]]
                  ),
                .transaction_context = managed_context[["json"]],
                .transaction_context_digest = payload[[
                  "transaction_context_digest"
                ]],
                .state_payload = payload
              )
            }

            audit_error_state_consumed(client, payload)
          } else {
            state_store_values <- state_store_get(
              client,
              payload[["state"]]
            )
            state_reference_verify_record(
              client,
              payload,
              state_store_values
            )
          }
        }
      )

      list(
        payload = payload,
        state_store_values = state_store_values
      )
    },
    error = function(e) {
      event_trace_id <- if (!is.null(payload)) {
        payload[["trace_id"]] %||% NULL
      } else {
        tryCatch(
          e[["trace_id"]],
          error = function(...) NULL
        )
      }
      state_digest <- if (
        !is.null(payload) &&
          is_valid_string(payload[["state"]])
      ) {
        string_digest(payload[["state"]])
      } else {
        string_digest(state %||% NA_character_)
      }

      # Record failed reads as well as failed consumption.
      try(
        with_trace_id(
          event_trace_id,
          audit_event(
            "error_state_consumption_failed",
            context = list(
              provider = client@provider@name %||% NA_character_,
              issuer = client@provider@issuer %||% NA_character_,
              client_id_digest = string_digest(client@client_id),
              state_digest = state_digest,
              error_class = paste(class(e), collapse = ", "),
              error_message = conditionMessage(e)
            )
          )
        ),
        silent = TRUE
      )

      rlang::abort(message = conditionMessage(e), parent = e)
    }
  )
}

#' Record consumption of an error callback
#'
#' Correlate a provider denial with the original login using the digest of the
#' logical state.
#'
#' @param client Client that initiated the authorization.
#' @param payload Validated state payload.
#' @return The audit result or a suppressed audit failure.
#' @keywords internal
#' @noRd
audit_error_state_consumed <- function(client, payload) {
  try(
    audit_event(
      "error_state_consumed",
      context = list(
        provider = client@provider@name %||% NA_character_,
        issuer = client@provider@issuer %||% NA_character_,
        client_id_digest = string_digest(client@client_id),
        state_digest = string_digest(payload[["state"]])
      )
    ),
    silent = TRUE
  )
}
