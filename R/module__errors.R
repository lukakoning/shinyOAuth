# 1 Module error helpers -------------------------------------------------------

## 1.1 Condition inspection and formatting -------------------------------------

#' Internal: extract a trace id from a condition-like object
#'
#' Used by `oauth_module_compose_error()` so module error messages can surface a
#' trace id without relying on partial matching.
#'
#' @param e Condition or error-like object.
#' @return Trace id string or `NULL`.
#' @keywords internal
#' @noRd
oauth_module_extract_trace_id <- function(e) {
  tid <- tryCatch(e[["trace_id"]], error = function(...) NULL)
  if (!is.null(tid) && length(tid) && nzchar(as.character(tid)[1])) {
    return(as.character(tid)[1])
  }
  for (nm in c("traceId", "trace", "stack")) {
    value <- tryCatch(e[[nm]], error = function(...) NULL)
    if (!is.null(value) && length(value) && nzchar(as.character(value)[1])) {
      return(as.character(value)[1])
    }
  }
  NULL
}

#' Internal: compose a readable module error string
#'
#' Used by [oauth_module_server()] before internal conditions are stored in the
#' module's exposed reactive error state.
#'
#' @param e Caught condition.
#' @param phase Optional phase label for logging context.
#' @return Single display string, optionally suffixed with the trace id.
#' @keywords internal
#' @noRd
oauth_module_compose_error <- function(e, phase = NULL) {
  if (!is.null(phase)) {
    try(log_condition(e, context = list(phase = phase)))
  }
  msg <- tryCatch(
    if (allow_expose_error_body()) {
      sanitize_diagnostic_text(conditionMessage(e))
    } else {
      # Callback helpers add rlang wrappers to preserve the original condition.
      # Resolve the safe category through those wrappers, as the callback error
      # code mapper does, without exposing either condition's diagnostic text.
      condition <- e
      description <- short_desc_for_class(class(condition))
      while (description %in% c("Miscellaneous error", "Error")) {
        condition <- tryCatch(
          condition[["parent"]],
          error = function(...) NULL
        )
        if (is.null(condition)) {
          break
        }
        description <- short_desc_for_class(class(condition))
      }
      description
    },
    error = function(...) {
      "Unknown error"
    }
  )
  tid <- oauth_module_extract_trace_id(e)
  if (!is.null(tid)) sprintf("%s (trace %s)", msg, tid) else msg
}

#' Internal: test whether a condition chain inherits from a class
#'
#' Used by `oauth_module_callback_failure_error_code()` so callback failures can
#' distinguish invalid-state errors from token-exchange failures.
#'
#' @param e Condition to inspect.
#' @param class_name Condition class to look for.
#' @return `TRUE` when the condition chain inherits from `class_name`, otherwise
#'   `FALSE`.
#' @keywords internal
#' @noRd
oauth_module_condition_inherits <- function(e, class_name) {
  cur <- e

  while (!is.null(cur)) {
    if (inherits(cur, class_name)) {
      return(TRUE)
    }

    cur <- tryCatch(
      cur[["parent"]],
      error = function(...) NULL
    )
  }

  FALSE
}

#' Internal: map a callback failure to a module error code
#'
#' Used by [oauth_module_server()] after callback handling fails in sync or
#' async paths.
#'
#' @param e Callback-handling condition.
#' @return Module error code string.
#' @keywords internal
#' @noRd
oauth_module_callback_failure_error_code <- function(e) {
  if (oauth_module_condition_inherits(e, "shinyOAuth_state_error")) {
    return("invalid_state")
  }

  "token_exchange_error"
}
