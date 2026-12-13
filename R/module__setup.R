# 1 Check module prerequisites -------------------------------------------------

#' Check automatic refresh settings
#'
#' Validate the polling interval and lead time together, before starting a Shiny
#' session.
#'
#' @param refresh_proactively Whether to refresh automatically.
#' @param refresh_lead_seconds Time before token expiry to start refresh.
#' @param refresh_check_interval Refresh polling interval in milliseconds.
#' @return No return value.
#' @keywords internal
#' @noRd
validate_module_refresh_settings <- function(
  refresh_proactively,
  refresh_lead_seconds,
  refresh_check_interval
) {
  if (!is_scalar_logical(refresh_proactively)) {
    err_input("`refresh_proactively` must be a single non-NA logical.")
  }
  if (
    !(is.numeric(refresh_lead_seconds) &&
      length(refresh_lead_seconds) == 1 &&
      is.finite(refresh_lead_seconds) &&
      refresh_lead_seconds >= 0)
  ) {
    err_input(
      "`refresh_lead_seconds` must be a single non-negative number."
    )
  }
  if (refresh_proactively && refresh_lead_seconds == 0) {
    err_input(
      "Use positive refresh_lead_seconds or disable refresh_proactively."
    )
  }
  if (
    !(is.numeric(refresh_check_interval) &&
      length(refresh_check_interval) == 1 &&
      is.finite(refresh_check_interval) &&
      refresh_check_interval >= 100)
  ) {
    err_input(
      "`refresh_check_interval` must be a single number >= 100."
    )
  }
  invisible(NULL)
}

#' Resolve the origin for published request objects
#'
#' Require an explicit origin or a deployment host policy in request URI mode.
#'
#' @param client Client for the session.
#' @param request_uri_base_url Optional public origin for request objects.
#' @return The normalized origin or NULL.
#' @keywords internal
#' @noRd
module_request_uri_origin <- function(client, request_uri_base_url) {
  request_uri_base_url <- normalize_request_uri_base_url(
    request_uri_base_url,
    arg = "request_uri_base_url"
  )

  allowed_hosts <- getOption("shinyOAuth.allowed_hosts", default = NULL)
  has_request_uri_host_policy <-
    is.character(allowed_hosts) &&
    length(allowed_hosts) > 0L &&
    any(vapply(allowed_hosts, is_valid_string, logical(1)))

  if (
    identical(
      client@request_object_mode %||% "parameters",
      "request_uri"
    ) &&
      is.null(request_uri_base_url) &&
      !isTRUE(has_request_uri_host_policy)
  ) {
    err_config(c(
      paste(
        "oauth_module_server() with request_object_mode =",
        "'request_uri' requires either request_uri_base_url or",
        "options(shinyOAuth.allowed_hosts = ...) so the published",
        "Request Object origin is pinned explicitly."
      ),
      "i" = paste(
        "Set request_uri_base_url to the public HTTPS origin that the",
        "authorization server should fetch."
      ),
      "i" = paste(
        "Or configure shinyOAuth.allowed_hosts so the browser-derived origin",
        "must match your deployment policy."
      )
    ))
  }
  request_uri_base_url
}

#' Check the Shiny worker configuration
#'
#' Explain missing backends and give deployment advice before starting a
#' session.
#'
#' @param async Whether to dispatch work to a worker.
#' @return No return value.
#' @keywords internal
#' @noRd
check_module_async_backend <- function(async) {
  if (!isTRUE(async)) {
    if (!.is_test()) {
      warn_pkg(
        "Consider using `async = TRUE` for responsive UIs",
        c(
          "!" = "`oauth_module_server(async = FALSE)` may block the Shiny event loop during network calls, potentially freezing the UI",
          "i" = "Consider setting `async = TRUE` and configuring mirai daemons (e.g., `mirai::daemons(2)`)"
        ),
        .frequency = "once",
        .frequency_id = "oauth_module_server_no_async"
      )
    }
  } else {
    # Ensure at least one async backend is available
    # Prefer mirai, but also support future for backwards compatibility
    backend <- async_backend_available()

    if (is.null(backend)) {
      # No backend available - check what's missing to provide helpful message
      if (rlang::is_installed("mirai")) {
        warn_pkg(
          "No async backend configured",
          c(
            "!" = "`oauth_module_server(async = TRUE)` but no mirai daemons are connected",
            "i" = "Set up daemons: `mirai::daemons(2)` at the top of your app",
            "i" = "Or configure a future plan: `future::plan(future::multisession)`"
          )
        )
      } else if (
        rlang::is_installed("future") && rlang::is_installed("promises")
      ) {
        warn_pkg(
          "No async backend configured",
          c(
            "!" = "`oauth_module_server(async = TRUE)` but no future plan is set",
            "i" = "Set up a future plan: `future::plan(future::multisession)`",
            "i" = "Or use mirai (preferred): `mirai::daemons(2)`"
          )
        )
      } else {
        rlang::check_installed(
          "mirai",
          reason = "to use `async = TRUE` in `oauth_module_server()`. Alternatively, install `promises` and `future`."
        )
      }
    } else if (backend == "mirai") {
      # mirai is available - check if we have enough daemons
      n_connections <- mirai_connection_count()
      if (n_connections == 1 && !.is_test()) {
        warn_pkg(
          "Consider using multiple mirai daemons for concurrency",
          c(
            "!" = "`oauth_module_server(async = TRUE)` but with a single mirai daemon",
            "i" = "Tasks are offloaded but concurrent jobs may queue. Consider using more daemons"
          )
        )
      }
    } else if (backend == "future" && !.is_test()) {
      # future is available - inform user that mirai is preferred
      inform_pkg(
        "Using future async backend",
        c(
          "i" = "Consider migrating to mirai for lower overhead and non-blocking dispatch",
          "i" = "See https://github.com/shikokuchuo/mirai for migration guide"
        ),
        .frequency = "once",
        .frequency_id = "oauth_module_server_future_backend"
      )
    }

    if (!.is_test()) {
      warn_about_async_otel_workers()
    }
  }
  invisible(NULL)
}
