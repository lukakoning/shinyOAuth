# This file contains the helpers that discover async backends, dispatch work to
# them, and replay worker-side conditions on the main process
# Used for running login, token, or userinfo work away from the main Shiny
# process without losing errors, warnings, or trace context

# 1 Async dispatch helpers -----------------------------------------------------

## 1.1 Backend discovery and dispatch ------------------------------------------

#' Check whether mirai daemons are active
#'
#' Uses the public `mirai::daemons_set()` API (mirai >= 2.5.1).
#'
#' @return `TRUE` when mirai daemons are active; otherwise `FALSE`.
#' @keywords internal
#' @noRd
mirai_daemons_active <- function() {
  tryCatch(isTRUE(mirai::daemons_set()), error = function(...) FALSE)
}

#' Get the number of mirai daemon connections
#'
#' Uses `mirai::info()[["connections"]]`, which is the stable interface recommended
#' by mirai.
#'
#' @return Integer count of connections, or `0L` on error.
#' @keywords internal
#' @noRd
mirai_connection_count <- function() {
  tryCatch(
    as.integer(mirai::info()[["connections"]] %||% 0L),
    error = function(...) 0L
  )
}

#' Resolve and validate the mirai task timeout
#'
#' @param timeout Optional timeout in milliseconds. When `NULL`, the
#'   `shinyOAuth.async_timeout` option is used.
#' @return `NULL` or a non-negative integer accepted by mirai.
#' @keywords internal
#' @noRd
resolve_async_timeout <- function(timeout = NULL) {
  timeout <- timeout %||% getOption("shinyOAuth.async_timeout")
  if (is.null(timeout)) {
    return(NULL)
  }
  if (
    !is.numeric(timeout) ||
      length(timeout) != 1L ||
      is.na(timeout) ||
      !is.finite(timeout) ||
      timeout < 0 ||
      timeout != floor(timeout) ||
      timeout > .Machine[["integer.max"]]
  ) {
    err_config(c(
      "Invalid async timeout",
      "i" = paste0(
        "Use NULL or one whole number from 0 to ",
        .Machine[["integer.max"]],
        " milliseconds."
      )
    ))
  }
  as.integer(timeout)
}

#' Dispatch async work through the configured backend
#'
#' Main async entry point used by [oauth_module_server()] and the async token
#' and UserInfo helpers. Prefers mirai when daemons are configured and otherwise
#' falls back to `future_promise()`. Warnings and messages emitted by the worker
#' are captured in a wrapper object so callers can replay them in the main
#' process with `replay_async_conditions()`.
#'
#' @param expr Quoted expression to evaluate.
#' @param args Named list of values bound into `expr`.
#' @param .timeout Optional mirai timeout in milliseconds.
#' @param otel_context Optional list of OTEL propagation metadata for the
#'   worker.
#' @return Promise that resolves to a wrapped result object.
#' @keywords internal
#' @noRd
async_dispatch <- function(expr, args, .timeout = NULL, otel_context = NULL) {
  captured_otel_envvars <- capture_async_otel_envvars()
  captured_otel_option_gates <- capture_async_otel_option_gates()
  captured_trace_id <- get_current_trace_id()
  if (!is.null(otel_context)) {
    otel_context[["attributes"]] <- otel_with_trace_attribute(
      attributes = otel_context[["attributes"]],
      trace_id = captured_trace_id
    )
  }

  # Wrap the expression to capture warnings and messages emitted in the worker
  # process. Conditions are collected into lists and bundled alongside the
  # result so callers can replay them on the main thread via
  # replay_async_conditions().
  wrapped_expr <- bquote({
    .ns <- asNamespace("shinyOAuth")
    .otel_worker_span <- NULL
    .async_error <- NULL
    .async_value <- NULL
    .otel_envvars <- .(captured_otel_envvars)
    .otel_option_gates <- .(captured_otel_option_gates)
    .otel_context <- .(otel_context)
    if (!is.null(.otel_option_gates) && length(.otel_option_gates) > 0) {
      .otel_option_state <- .ns[["apply_async_otel_option_gates"]](
        .otel_option_gates
      )
      on.exit(
        .ns[["restore_async_otel_option_gates"]](.otel_option_state[[
          "old_options",
          exact = TRUE
        ]]),
        add = TRUE
      )
    }
    if (!is.null(.otel_envvars) && length(.otel_envvars) > 0) {
      .otel_env_state <- .ns[["apply_async_otel_envvars"]](.otel_envvars)
      if (!isTRUE(.otel_env_state[["cache_reset"]])) {
        options(
          shinyOAuth.otel_tracing_enabled = FALSE,
          shinyOAuth.otel_logging_enabled = FALSE
        )
      }
      if (isTRUE(.otel_env_state[["changed"]])) {
        on.exit(
          .ns[["restore_async_otel_envvars"]](.otel_env_state[[
            "old_envvars",
            exact = TRUE
          ]]),
          add = TRUE
        )
      }
    }
    if (!is.null(.otel_context)) {
      .otel_worker_span <- .ns[["otel_restore_parent_in_worker"]](
        otel_headers = if (!is.null(.otel_context[["headers"]])) {
          .otel_context[["headers"]]
        } else {
          NULL
        },
        name = if (!is.null(.otel_context[["worker_span_name"]])) {
          .otel_context[["worker_span_name"]]
        } else {
          "shinyOAuth.async.worker"
        },
        attributes = if (!is.null(.otel_context[["attributes"]])) {
          .otel_context[["attributes"]]
        } else {
          list()
        },
        shiny_session = if (!is.null(.otel_context[["shiny_session"]])) {
          .otel_context[["shiny_session"]]
        } else {
          NULL
        }
      )
    }
    # Finalize with the propagated gates and exporter environment still active,
    # before restoring this worker's settings from any preceding task.
    on.exit(
      .ns[["otel_end_async_parent"]](
        list(span = .otel_worker_span),
        status = if (is.null(.async_error)) "ok" else "error",
        error = .async_error,
        result = if (isTRUE(.otel_context[["token_operation_result"]])) {
          .async_value
        } else {
          NULL
        }
      ),
      add = TRUE,
      after = FALSE
    )
    .async_warnings <- list()
    .async_messages <- list()
    .async_value <- tryCatch(
      withCallingHandlers(
        .ns[["otel_with_active_span"]](.otel_worker_span, {
          .(expr)
        }),
        warning = function(w) {
          .async_warnings[[length(.async_warnings) + 1L]] <<- w
          tryInvokeRestart("muffleWarning")
        },
        message = function(m) {
          .async_messages[[length(.async_messages) + 1L]] <<- m
          tryInvokeRestart("muffleMessage")
        }
      ),
      error = function(e) {
        .async_error <<- e
        # mirai may reduce thrown conditions to text. Return refresh lifecycle
        # errors as data so the main process can retire the old credential.
        if (!is.null(e[["refresh_credential_outcome"]])) {
          return(list(.shinyOAuth_async_error = e))
        }
        stop(e)
      }
    )
    if (inherits(.async_value, "shinyOAuth_rejected_refresh")) {
      .async_error <- .async_value[["error"]]
    }
    list(
      .shinyOAuth_async_wrapped = TRUE,
      dpop_state = .(if (!is.null(args[["dpop_state"]])) quote(dpop_state)),
      value = .async_value,
      warnings = .async_warnings,
      messages = .async_messages
    )
  })

  # Try mirai first (preferred backend)
  mirai_available <- rlang::is_installed("mirai") && mirai_daemons_active()

  if (mirai_available) {
    # Use mirai - inject the expression and args into the call.
    # .timeout enables per-task cancellation when using dispatcher.
    .timeout <- resolve_async_timeout(.timeout)
    return(rlang::inject(
      mirai::mirai(!!wrapped_expr, .args = args, .timeout = .timeout)
    ))
  }

  # Fall back to future_promise if available
  future_available <- rlang::is_installed("promises", version = "1.3.3") &&
    rlang::is_installed("future") &&
    tryCatch(
      {
        # Check if a future plan is set; sequential still reports one worker.
        future::nbrOfWorkers() > 0
      },
      error = function(...) FALSE
    )

  if (future_available) {
    # Build environment with captured args for future
    env <- list2env(args, parent = globalenv())
    # wrapped_expr is already a quoted expression, so disable substitution
    return(promises::future_promise(
      expr = wrapped_expr,
      envir = env,
      substitute = FALSE,
      seed = TRUE
    ))
  }

  # Neither backend is properly configured
  abort_pkg(
    "No async backend available",
    c(
      "i" = "Configure mirai daemons: `mirai::daemons(2)`",
      "i" = "The future backend requires promises >= 1.3.3",
      "i" = "Or configure a future plan: `future::plan(future::multisession)`"
    ),
    class = "shinyOAuth_no_async_backend"
  )
}

## 1.2 Replay and worker preparation -------------------------------------------

#' Recover the worker value after condition replay fails
#'
#' A warning promoted to an error can hide a successful login or refresh.
#' Recover the credentials for cleanup without signalling conditions a second
#' time.
#'
#' @param result Resolved value from an `async_dispatch()` promise.
#' @return The original worker value, including any rejected refresh details.
#' @keywords internal
#' @noRd
async_result_for_cleanup <- function(result) {
  if (is.list(result) && isTRUE(result[[".shinyOAuth_async_wrapped"]])) {
    result[["value"]]
  } else {
    result
  }
}

#' Replay captured async conditions and unwrap the result
#'
#' Re-emits warnings and messages captured by `async_dispatch()` and then
#' returns the wrapped value. If `result` is not wrapped, it is returned
#' unchanged.
#'
#' @param result Resolved value from an `async_dispatch()` promise.
#' @return Unwrapped result value.
#' @keywords internal
#' @noRd
replay_async_conditions <- function(result) {
  if (
    is.list(result) &&
      isTRUE(result[[".shinyOAuth_async_wrapped"]])
  ) {
    merge_dpop_worker_nonce(result[["dpop_state"]])
    if (!isFALSE(getOption("shinyOAuth.replay_async_conditions", TRUE))) {
      for (m in result[["messages"]]) {
        message(m)
      }
      for (w in result[["warnings"]]) {
        if (inherits(w, "shinyOAuth_event_sink_warning")) {
          with_event_sink_warning_policy(warning(w))
        } else {
          warning(w)
        }
      }
    }
    value <- result[["value"]]
    if (
      is.list(value) && inherits(value[[".shinyOAuth_async_error"]], "error")
    ) {
      stop(value[[".shinyOAuth_async_error"]])
    }
    return(value)
  }
  result
}

#' Detect the available async backend
#'
#' @return `"mirai"`, `"future"`, or `NULL` when no supported async backend is
#'   available.
#' @keywords internal
#' @noRd
async_backend_available <- function() {
  # Check mirai first (preferred)
  if (rlang::is_installed("mirai") && mirai_daemons_active()) {
    return("mirai")
  }

  # Check future
  if (
    rlang::is_installed("promises", version = "1.3.3") &&
      rlang::is_installed("future")
  ) {
    future_ok <- tryCatch(
      {
        future::nbrOfWorkers() > 0
      },
      error = function(...) FALSE
    )
    if (future_ok) {
      return("future")
    }
  }

  NULL
}

#' Prepare a serialization-safe OAuthClient for async workers
#'
#' Replaces worker-unneeded state-store internals with a lightweight
#' serializable cache, checks the JWKS cache's worker-safety contract, and tests
#' serialization. Successful serialization alone does not make live connections
#' usable in another process. Used before shipping clients to workers.
#'
#' @param client [OAuthClient] object.
#' @return Serialization-safe OAuthClient copy, or `NULL` when cleanup is still
#'   insufficient.
#' @keywords internal
#' @noRd
prepare_client_for_worker <- function(client) {
  tryCatch(
    {
      # S7 value semantics: assignment copies the object
      worker_client <- client
      # Replace state_store with a lightweight serializable dummy.
      # Pending state stays in the main process; callback workers receive
      # pre-consumed values and never access this store.
      worker_client@state_store <- cachem::cache_mem(max_age = 1)
      cache <- worker_client@provider@jwks_cache
      declared_safe <- cache[["worker_safe"]]
      cache_safe <- if (is.null(declared_safe)) {
        inherits(cache, "cache_mem") || inherits(cache, "cache_disk")
      } else {
        isTRUE(declared_safe)
      }
      if (!cache_safe) {
        return(NULL)
      }
      # Verify the cleaned-up client can actually be serialized
      serialize(worker_client, connection = NULL)
      worker_client
    },
    error = function(e) {
      NULL
    }
  )
}

#' Run authorization preparation or signed response verification
#'
#' Login and signed response checks share the same worker setup. Keep
#' process-bound clients local and run the same expression with the same
#' captured context on either path.
#'
#' @param client OAuth client that owns the pending login.
#' @param expr Quoted authorization work using the worker client and package
#'   namespace.
#' @param args Named inputs specific to this step.
#' @param otel_context Optional worker tracing settings.
#' @return A promise for the result of the authorization step.
#' @keywords internal
#' @noRd
dispatch_authorization_work <- function(
  client,
  expr,
  args,
  otel_context = NULL
) {
  worker <- prepare_client_for_worker(client)
  if (is.null(worker)) {
    warn_async_worker_fallback()
  }
  session <- capture_shiny_session_context()
  args <- c(
    args,
    list(
      worker = worker %||% client,
      captured_options = capture_async_options(),
      captured_session = session
    )
  )
  task <- bquote({
    .ns <- asNamespace("shinyOAuth")
    .ns[["with_async_options"]](captured_options, {
      .ns[["with_async_session_context"]](captured_session, .(expr))
    })
  })
  if (is.null(worker)) {
    return(promises::promise_resolve(eval(
      task,
      list2env(args, parent = baseenv())
    )))
  }
  if (!is.null(otel_context)) {
    otel_context[["shiny_session"]] <- session
  }
  async_dispatch(task, args, otel_context = otel_context)
}

#' Run token work in the originating request context
#'
#' Carry the request trace, package options and Shiny session into a callback
#' exchange or token operation. Restore the worker's previous context on exit.
#'
#' @param trace_id Trace ID captured by the caller.
#' @param options Package options captured for the worker.
#' @param session Shiny session metadata from the caller.
#' @param code Token operation to evaluate.
#' @return The result of the token operation.
#' @keywords internal
#' @noRd
with_token_worker_context <- function(trace_id, options, session, code) {
  with_trace_id(
    trace_id,
    with_async_options(options, with_async_session_context(session, code))
  )
}

warn_async_worker_fallback <- function() {
  warn_pkg(
    "Async operation fell back to synchronous execution",
    c(
      "!" = "Client components are not worker-safe or could not be serialized.",
      "i" = "Custom JWKS caches must explicitly declare worker_safe = TRUE and reconnect resources inside each operation"
    ),
    class = "shinyOAuth_async_serialization_fallback",
    .frequency = "once",
    .frequency_id = "shinyOAuth-async-serialization-fallback"
  )
}

#' Classify a mirai error value
#'
#' Used by async diagnostics so mirai transport failures, timeouts, and worker
#' code errors can be logged distinctly.
#'
#' @param x Error value or condition returned by mirai.
#' @return One of `"mirai_error"`, `"mirai_timeout"`,
#'   `"mirai_connection_reset"`, `"mirai_interrupt"`,
#'   `"mirai_error_value"`, or `NULL` when `x` is not recognized as a mirai
#'   error.
#' @keywords internal
#' @noRd
classify_mirai_error <- function(x) {
  if (!rlang::is_installed("mirai")) {
    return(NULL)
  }
  if (tryCatch(mirai::is_mirai_error(x), error = function(...) FALSE)) {
    return("mirai_error")
  }
  if (tryCatch(mirai::is_mirai_interrupt(x), error = function(...) FALSE)) {
    return("mirai_interrupt")
  }
  if (tryCatch(mirai::is_error_value(x), error = function(...) FALSE)) {
    # Distinguish timeout (5) and connection reset (19) from other values
    ev <- tryCatch(as.integer(x), error = function(...) NA_integer_)
    if (identical(ev, 5L)) {
      return("mirai_timeout")
    }
    if (identical(ev, 19L)) {
      return("mirai_connection_reset")
    }
    return("mirai_error_value")
  }
  NULL
}
