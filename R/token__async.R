# 1 Dispatch a token operation -------------------------------------------------

#' Dispatch a token helper through the async wrapper
#'
#' Centralizes async propagation for token-related helpers so trace ids, Shiny
#' session context, options, and OTEL metadata are forwarded consistently. Used
#' by [revoke_token()], [introspect_token()], and [refresh_token()].
#'
#' @param function_name Name of the token helper to execute in the worker.
#' @param call_args Named list of arguments forwarded to `function_name`.
#' @param client [OAuthClient] instance associated with the call.
#' @param shiny_session Optional Shiny session context.
#' @param trace_id Trace id to propagate into async execution.
#' @param span_name Parent span name used in the caller.
#' @param phase Phase label used for the parent span attributes.
#' @param worker_span_name Span name used inside the worker.
#' @param worker_phase Phase label used inside the worker.
#' @param parent_extra Extra OTEL attributes for the parent span.
#' @param worker_extra Extra OTEL attributes for the worker span.
#' @return A promise resolving to the underlying token helper result.
#' @keywords internal
#' @noRd
dispatch_token_async <- function(
  function_name,
  call_args,
  client,
  shiny_session,
  trace_id,
  span_name,
  phase,
  worker_span_name,
  worker_phase,
  parent_extra = list(),
  worker_extra = list()
) {
  captured_shiny_session <- shiny_session
  captured_trace_id <- trace_id
  parent_shiny_session <- normalize_shiny_session_context(shiny_session)

  worker_client <- prepare_client_for_worker(client)
  if (is.null(worker_client)) {
    warn_async_worker_fallback()
    return(tryCatch(
      promises::promise_resolve(do.call(
        get(function_name, envir = asNamespace("shinyOAuth"), inherits = FALSE),
        c(call_args, list(async = FALSE, shiny_session = shiny_session))
      )),
      error = function(error) promises::promise_reject(error)
    ))
  }
  for (name in intersect(c("client", "oauth_client"), names(call_args))) {
    call_args[[name]] <- worker_client
  }

  # Capture shinyOAuth.* options for propagation to the async worker.
  # This ensures audit hooks, HTTP settings, and other options are
  # available in the worker process.
  captured_async_options <- capture_async_options()
  otel_parent <- otel_start_async_parent(
    span_name,
    attributes = otel_client_attributes(
      client = client,
      shiny_session = parent_shiny_session,
      async = TRUE,
      phase = phase,
      extra = parent_extra
    )
  )

  # Use namespace-qualified lookup inside the worker to avoid serializing
  # function closures and to keep the worker running the installed package.
  promise <- tryCatch(
    async_dispatch(
      expr = quote({
        .ns <- asNamespace("shinyOAuth")
        .fn <- get(function_name, envir = .ns, inherits = FALSE)
        if (!is.null(dpop_state)) {
          attr(
            call_args[["oauth_client"]],
            "shinyOAuth.dpop_nonce"
          ) <- dpop_state
        }
        .ns[["with_trace_id"]](captured_trace_id, {
          .ns[["with_async_options"]](captured_async_options, {
            .ns[["with_async_session_context"]](captured_shiny_session, {
              do.call(
                .fn,
                c(
                  call_args,
                  list(
                    async = FALSE,
                    shiny_session = captured_shiny_session
                  )
                )
              )
            })
          })
        })
      }),
      args = list(
        function_name = function_name,
        call_args = call_args,
        dpop_state = if (function_name == "refresh_token_impl") {
          dpop_worker_nonce(client, call_args[["token"]])
        },
        captured_trace_id = captured_trace_id,
        captured_async_options = captured_async_options,
        captured_shiny_session = captured_shiny_session
      ),
      otel_context = list(
        token_operation_result = function_name %in%
          c("revoke_token", "introspect_token"),
        headers = otel_parent[["headers"]],
        worker_span_name = worker_span_name,
        shiny_session = captured_shiny_session,
        attributes = otel_client_attributes(
          client = client,
          shiny_session = shiny_session,
          async = TRUE,
          phase = worker_phase,
          extra = worker_extra
        )
      )
    ),
    error = function(e) {
      otel_end_async_parent(otel_parent, status = "error", error = e)
      stop(e)
    }
  )

  promise |>
    promises::then(function(value) {
      value <- tryCatch(
        replay_async_conditions(value),
        error = function(error) {
          # A replayed warning can become an error in the parent (warn = 2).
          # Preserve the private cleanup handoff even when replay itself fails.
          rejected <- if (
            is.list(value) && isTRUE(value[[".shinyOAuth_async_wrapped"]])
          ) {
            value[["value"]]
          } else {
            value
          }
          if (
            isTRUE(call_args[[".capture_rejected"]]) &&
              function_name %in% c("refresh_token", "refresh_token_impl") &&
              S7::S7_inherits(rejected, OAuthToken)
          ) {
            rejected <- structure(
              list(
                error = refresh_outcome_error(
                  error,
                  if (
                    identical(
                      rejected@refresh_token,
                      call_args[["token"]]@refresh_token
                    )
                  ) {
                    "not_consumed"
                  } else {
                    "consumed"
                  }
                ),
                token = rejected
              ),
              class = "shinyOAuth_rejected_refresh"
            )
          }
          if (!inherits(rejected, "shinyOAuth_rejected_refresh")) {
            stop(error)
          }
          rejected[["error"]] <- refresh_outcome_error(
            error,
            rejected[["error"]][["refresh_credential_outcome"]]
          )
          rejected
        }
      )
      if (inherits(value, "shinyOAuth_rejected_refresh")) {
        otel_end_async_parent(
          otel_parent,
          status = "error",
          error = value[["error"]]
        )
        return(value)
      }
      if (
        function_name %in%
          c("refresh_token", "refresh_token_impl") &&
          !isTRUE(call_args[[".capture_rejected"]])
      ) {
        validate_refresh_delivery(value, call_args[["token"]])
      }
      otel_end_async_parent(
        otel_parent,
        status = "ok",
        result = if (function_name %in% c("revoke_token", "introspect_token")) {
          value
        } else {
          NULL
        }
      )
      value
    }) |>
    promises::catch(function(err) {
      otel_end_async_parent(otel_parent, status = "error", error = err)
      stop(err)
    })
}
