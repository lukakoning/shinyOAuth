# 1 Prepare and dispatch a callback --------------------------------------------

#' Exchange a code using a prepared state record
#'
#' Consume state on the main process. Send only captured data to the worker. A
#' local fallback reuses the same record if the client cannot be sent to a
#' worker.
#'
#' @param client Client that owns the state store.
#' @param id Module ID.
#' @param callback Code, state and any previously checked response data.
#' @param browser_token Browser binding from the active session.
#' @param transaction_context Verified managed context or NULL.
#' @param shiny_session Session metadata for audit events.
#' @param parent Parent callback span and trace headers.
#' @param trace_seeded Whether the parent already knows the login trace ID.
#' @param set_error Record a preparation error.
#' @param on_state_validated Notify the session after consuming state.
#' @return A promise for the worker result or a token for a local exchange.
#' @keywords internal
#' @noRd
dispatch_module_callback <- function(
  client,
  id,
  callback,
  browser_token,
  transaction_context,
  shiny_session,
  parent,
  trace_seeded,
  set_error,
  on_state_validated
) {
  options <- capture_async_options()
  payload <- callback[["decrypted_payload"]] %||%
    read_worker_callback_payload(
      client,
      id,
      callback[["state"]],
      shiny_session,
      trace_seeded,
      set_error
    )
  trace_id <- payload[["trace_id"]] %||% resolve_trace_id()
  with_trace_id(trace_id, {
    if (!trace_seeded) {
      otel_set_span_attributes(
        span = parent[["span"]],
        attributes = list(shinyoauth.trace_id = trace_id)
      )
    }
    # Read the live binding in the session, before any work leaves this process.
    force(browser_token)
    record <- callback[["state_store_values"]] %||%
      prepare_module_callback_record(
        client,
        payload,
        shiny_session,
        id,
        browser_token,
        transaction_context,
        set_error
      )
    on_state_validated(payload)

    worker <- prepare_client_for_worker(client)
    if (is.null(worker)) {
      warn_async_worker_fallback()
      return(complete_authorization(
        oauth_client = client,
        code = callback[["code"]],
        payload = callback[["state"]],
        browser_token = browser_token,
        decrypted_payload = payload,
        state_store_values = record,
        shiny_session = shiny_session,
        .transaction_context = transaction_context
      ))
    }
    # Resolve package functions in the worker to avoid serializing closures.
    # Convert the mirai handle to the same promise type returned by future.
    async_dispatch(
      expr = quote({
        .ns <- asNamespace("shinyOAuth")
        if (!is.null(dpop_state)) {
          attr(
            client_for_worker,
            "shinyOAuth.dpop_nonce"
          ) <- dpop_state
        }
        # Restore shinyOAuth.* options in the async worker
        .ns[["with_trace_id"]](captured_trace_id, {
          .ns[["with_async_options"]](
            captured_async_options,
            {
              # Set async context so errors include session info with is_async = TRUE
              .ns[["with_async_session_context"]](
                captured_shiny_session,
                {
                  .ns[["complete_authorization"]](
                    oauth_client = client_for_worker,
                    code = code,
                    payload = state,
                    browser_token = captured_browser_token,
                    decrypted_payload = pre_payload,
                    state_store_values = pre_state,
                    shiny_session = captured_shiny_session,
                    .transaction_context = captured_managed_context
                  )
                }
              )
            }
          )
        })
      }),
      args = list(
        captured_trace_id = trace_id,
        captured_async_options = options,
        captured_shiny_session = shiny_session,
        client_for_worker = worker,
        dpop_state = dpop_worker_nonce(client),
        code = callback[["code"]],
        state = callback[["state"]],
        captured_browser_token = browser_token,
        captured_managed_context = transaction_context,
        pre_payload = payload,
        pre_state = record
      ),
      otel_context = list(
        headers = parent[["headers"]],
        worker_span_name = "shinyOAuth.callback.worker",
        shiny_session = shiny_session,
        attributes = otel_client_attributes(
          client = client,
          module_id = id,
          shiny_session = shiny_session,
          async = TRUE,
          phase = "callback.worker"
        )
      )
    ) |>
      promises::as.promise()
  })
}


# 2 Trace and validate the transaction -----------------------------------------

#' Trace a callback across processes
#'
#' The session finishes the parent span after accepting or rejecting the result.
#'
#' @param client Client that initiated the login.
#' @param id Module ID.
#' @param shiny_session Captured session metadata.
#' @param hint Trace context recovered from the login state.
#' @return Parent span and trace headers.
#' @keywords internal
#' @noRd
start_worker_callback_span <- function(client, id, shiny_session, hint) {
  parent_shiny_session <- normalize_shiny_session_context(
    shiny_session
  )
  otel_start_async_parent(
    "shinyOAuth.callback",
    attributes = otel_client_attributes(
      client = client,
      module_id = id,
      shiny_session = parent_shiny_session,
      async = TRUE,
      phase = "callback",
      extra = list(
        oauth.introspect = isTRUE(client@introspect),
        oauth.introspect_elements_count = otel_count_items(
          client@introspect_elements %||% character(0)
        ),
        oauth.userinfo.required = isTRUE(
          client@provider@userinfo_required
        ),
        oauth.userinfo.id_token_match_required = isTRUE(
          client@provider@userinfo_id_token_match
        ),
        oauth.id_token.validation_enabled = isTRUE(
          client@provider@id_token_validation
        )
      )
    ),
    parent = hint[["parent"]] %||% NA
  )
}

#' Validate callback state before worker dispatch
#'
#' Recover trace context from the sealed state and attribute failures to the
#' payload validation step.
#'
#' @param client Client for this login.
#' @param id Module ID.
#' @param state State supplied by the browser.
#' @param shiny_session Captured session metadata.
#' @param trace_seeded Whether the parent already knows the login trace ID.
#' @param set_error Record a validation error in the session.
#' @return The validated login payload.
#' @keywords internal
#' @noRd
read_worker_callback_payload <- function(
  client,
  id,
  state,
  shiny_session,
  trace_seeded,
  set_error
) {
  tryCatch(
    with_otel_span(
      "shinyOAuth.callback.validate",
      {
        payload <- state_payload_decrypt_validate(
          client,
          state,
          shiny_session = shiny_session,
          audit_success = FALSE
        )
        if (!trace_seeded) {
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
        client = client,
        module_id = id,
        shiny_session = shiny_session,
        async = TRUE,
        phase = "callback.state_payload"
      )
    ),
    error = function(e) {
      set_error(
        oauth_module_callback_failure_error_code(e),
        e,
        phase = "async_payload_validation"
      )
      rethrow_with_context(
        e,
        phase = "async_payload_validation"
      )
    }
  )
}

#' Prepare state on the main process
#'
#' Resolve the binding and consume state before dispatching a worker. Preserve
#' the module error phase for both store operations.
#'
#' @param client Client that initiated the login.
#' @param payload Decrypted state payload.
#' @param shiny_session Captured Shiny session context.
#' @param id Module identifier.
#' @param browser_token Binding presented by the browser.
#' @param transaction_context Verified managed context or NULL.
#' @param set_error Record the module error before propagating it.
#' @return The consumed record for the worker or local fallback.
#' @keywords internal
#' @noRd
prepare_module_callback_record <- function(
  client,
  payload,
  shiny_session,
  id,
  browser_token,
  transaction_context,
  set_error
) {
  fail <- function(e, phase = "async_state_store_lookup") {
    set_error(oauth_module_callback_failure_error_code(e), e, phase = phase)
    rethrow_with_context(e, phase = phase)
  }
  record <- tryCatch(
    lookup_callback_record(client, payload, shiny_session, id),
    error = fail
  )
  verify_callback_browser(
    client,
    payload,
    shiny_session,
    id,
    record,
    browser_token,
    function(e) fail(e, "browser_token_validation")
  )
  tryCatch(
    consume_callback_record(
      client,
      payload,
      shiny_session,
      id,
      record,
      transaction_context
    ),
    error = fail
  )
}
