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
      {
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
        module_id = module_id,
        async = if (!is.null(module_id)) TRUE,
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
            browser_token_digest = string_digest(
              browser_token %||% NA_character_
            ),
            error_class = paste(class(e), collapse = ", "),
            phase = "browser_token_validation"
          ),
          shiny_session = shiny_session
        ),
        silent = TRUE
      )
      on_error(e)
    }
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
