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


# 2 Login policy and browser settings ------------------------------------------

#' Resolve ownership of the session policy
#'
#' Keep automatic login, refresh and revocation under one owner. A managed
#' module leaves these decisions to its connection manager.
#'
#' @param session_policy Standalone options, or NULL for a managed module.
#' @param manager_hooks Connection manager hooks or NULL.
#' @return Settings for the module lifecycle and expiry timers.
#' @keywords internal
#' @noRd
resolve_module_session_policy <- function(session_policy, manager_hooks) {
  oauth_module_validate_managed_hooks(manager_hooks)
  if (is.null(manager_hooks)) {
    return(session_policy)
  }
  if (!is.null(session_policy)) {
    err_config("Managed connections own login, refresh and retention policy")
  }
  list(
    auto_redirect = FALSE,
    indefinite_session = FALSE,
    reauth_after_seconds = NULL,
    refresh_proactively = FALSE,
    refresh_lead_seconds = 60,
    refresh_check_interval = 10000,
    revoke_on_session_end = FALSE
  )
}

#' Check login and retention settings before starting observers
#'
#' Validate session lifetime, browser path and revocation prerequisites in the
#' order reported to application authors. Resolve the public base URL for signed
#' requests.
#'
#' @param client Client for the session.
#' @param session_policy Login and retention settings.
#' @param browser_cookie_path Path for the browser binding cookie.
#' @param request_uri_base_url Public URL for request objects.
#' @return The validated request object origin or NULL.
#' @keywords internal
#' @noRd
validate_module_login_settings <- function(
  client,
  session_policy,
  browser_cookie_path,
  request_uri_base_url
) {
  if (
    !(is.null(request_uri_base_url) ||
      is_valid_string(request_uri_base_url))
  ) {
    err_input(
      "`request_uri_base_url` must be NULL or a non-empty string."
    )
  }
  auto_redirect <- session_policy[["auto_redirect"]]
  indefinite_session <- session_policy[["indefinite_session"]]
  reauth_after_seconds <- session_policy[["reauth_after_seconds"]]
  revoke_on_session_end <- session_policy[["revoke_on_session_end"]]
  if (!is_scalar_logical(auto_redirect)) {
    err_input("`auto_redirect` must be a single non-NA logical.")
  }
  if (
    !(is.null(reauth_after_seconds) ||
      (is.numeric(reauth_after_seconds) &&
        length(reauth_after_seconds) == 1 &&
        is.finite(reauth_after_seconds) &&
        reauth_after_seconds > 0))
  ) {
    err_input(
      "`reauth_after_seconds` must be NULL or a single positive number."
    )
  }
  if (!is_scalar_logical(indefinite_session)) {
    err_input("`indefinite_session` must be a single non-NA logical.")
  }
  if (
    !isTRUE(indefinite_session) &&
      !is.null(reauth_after_seconds) &&
      client_uses_smart(client) &&
      provider_uses_oidc(client@provider)
  ) {
    err_config(paste(
      "SMART clients with OIDC identity do not support remote freshness",
      "overrides; set `reauth_after_seconds = NULL`."
    ))
  }
  if (
    !(is.null(browser_cookie_path) ||
      is_valid_cookie_path(browser_cookie_path))
  ) {
    err_input(
      paste(
        "`browser_cookie_path` must be NULL or a cookie path that starts",
        "with '/' and contains no semicolons or control characters."
      )
    )
  }
  if (!is_scalar_logical(revoke_on_session_end)) {
    err_input("`revoke_on_session_end` must be a single non-NA logical.")
  }

  request_uri_base_url <- module_request_uri_origin(
    client,
    request_uri_base_url
  )

  if (isTRUE(revoke_on_session_end)) {
    provider_name <- client@provider@name %||% "(unnamed)"
    revocation_url <- client@provider@revocation_url %||% NA_character_
    if (!is_valid_string(revocation_url)) {
      err_config(
        c(
          "`revoke_on_session_end` = `TRUE` requires\nthe provider to have a `revocation_url` configured.",
          "x" = paste0(
            "Provider ",
            provider_name,
            " does not expose a revocation endpoint."
          ),
          "i" = "Set `revoke_on_session_end` = `FALSE` or\nconfigure the provider with a valid `revocation_url`."
        )
      )
    }
  }

  request_uri_base_url
}

#' Resolve the browser binding cookie policy
#'
#' Explain deployment requirements when the application relaxes the default
#' SameSite setting.
#'
#' @param value Cookie policy selected by the application.
#' @return One SameSite value for the binding cookie.
#' @keywords internal
#' @noRd
module_cookie_same_site <- function(value) {
  browser_cookie_samesite <- match.arg(
    value,
    c("Strict", "Lax", "None")
  )
  if (identical(browser_cookie_samesite, "Lax")) {
    warn_pkg(
      "Verify browser token cookie settings",
      c(
        "!" = "`browser_cookie_samesite = \"Lax\"` relaxes cross-site protections for the session-binding cookie",
        "i" = "Ensure this mode is strictly required for your deployment"
      )
    )
  }
  if (identical(browser_cookie_samesite, "None")) {
    inform_pkg(
      "Enforcing Secure for SameSite=None cookie",
      c(
        "i" = "`browser_cookie_samesite = \"None\"` requires HTTPS. The browser cookie writer will force `Secure` and error on non-HTTPS origins"
      )
    )
  }

  browser_cookie_samesite
}

#' Validate callback title settings
#'
#' Check the title options before registering any observers.
#'
#' @param tab_title_cleaning Whether to clear the browser title after login.
#' @param tab_title_replacement Optional title to use after clearing the
#'   callback.
#' @return Invisible NULL.
#' @keywords internal
#' @noRd
validate_module_tab_title <- function(
  tab_title_cleaning,
  tab_title_replacement
) {
  if (!is_scalar_logical(tab_title_cleaning)) {
    err_input("`tab_title_cleaning` must be a single non-NA logical.")
  }
  if (
    !(is.null(tab_title_replacement) ||
      is_valid_string(tab_title_replacement))
  ) {
    err_input(
      "`tab_title_replacement` must be NULL or a non-empty string."
    )
  }
  invisible(NULL)
}
