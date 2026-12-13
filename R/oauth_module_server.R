# This file contains the main Shiny module that runs the browser login session
# It keeps the login flow tied to one browser session from redirect to
# callback
# Used for managing redirects, callbacks, token refresh, and authenticated
# state inside a Shiny app

# 1 Shiny module entry point ---------------------------------------------------

#' @title
#' OAuth 2.0 authorization and OIDC authentication module for Shiny
#'
#' @description
#' Manage login for a Shiny server module. The module sends the browser to the
#' provider, validates the return, and publishes reactive login status and user
#' information. An [oauth_client()] supplies the registration and policy;
#' [oauth_ui()] handles query callbacks and [oauth_form_post_ui()] handles POST
#' callbacks. The matching UI wrapper includes browser setup.
#'
#' With an OpenID Connect (OIDC) provider, it also validates the signed-in user's
#' identity.
#'
#' @details
#' Login starts automatically by default. With `auto_redirect = FALSE`,
#' `auth[["request_login"]]()` starts the same flow explicitly. The module publishes
#' `auth[["authenticated"]]` and the accepted token after its configured checks pass.
#'
#' After login, `auth$connection()` returns a session-bound reference to the
#' current credentials. `connection$request()` calls a configured API, while
#' `connection$access_token()` supplies a token for another R package. See
#' `vignette("external-integrations", package = "shinyOAuth")`
#' ([online guide](https://lukakoning.github.io/shinyOAuth/articles/external-integrations.html))
#' for examples.
#'
#' See the [usage vignette](https://lukakoning.github.io/shinyOAuth/articles/usage.html) for a complete app and
#' instructions for registration, API calls, and deployment.
#'
#' @section Asynchronous execution:
#' With `async = TRUE` and configured mirai workers or a non-sequential future
#' plan, provider requests run outside the main R process. Synchronous network
#' waits otherwise delay Shiny sessions sharing that process.
#'
#' @section Browser setup:
#' The UI wrapper handles the registered callback URL. IDE viewers and embedded
#' dashboard previews can block the browser navigation used during login.
#' On Posit Connect and Connect Cloud, the direct app URL provides top-level
#' navigation; Connect Cloud exposes it under Settings > URL.
#'
#' The module establishes browser binding through cookies, tab-scoped session
#' storage and Web Crypto, and checks it on return. The advanced security vignette
#' describes these browser boundaries and their deployment implications.
#'
#' @section Session lifetime:
#' Token refresh does not extend the configured maximum login age. A new login
#' after that age expires requests the client's configured permissions again;
#' explicit `auth$reauthorize()` keeps any previously reduced permissions.
#'
#' For OIDC, age-based reauthentication requests `max_age = 0` and requires a
#' valid `auth_time` in the returned identity token. OAuth-only providers cannot
#' guarantee an active provider login, so the age limit ends local access and
#' starts ordinary authorization. With token targets, `authenticated` describes
#' the retained login, while connection methods check the selected API token.
#'
#' @section Advanced worker behavior:
#' Signed-request preparation, pushed authorization requests (PAR) and direct
#' module query JARM verification can run in workers. Both [oauth_ui()] (GET)
#' and [oauth_form_post_ui()] (POST) verify JARM synchronously before handoff.
#' A signing-key cache miss can block the Shiny process even with `async = TRUE`.
#' State-store access, hosted Request Object publication, setup-time discovery
#' and standalone [prepare_call()] also stay synchronous. For timeouts see the
#' [package options reference](https://lukakoning.github.io/shinyOAuth/articles/package-options.html).
#'
#' @param id A name for this Shiny module, such as `"auth"`.
#'
#' @param client The app configuration created with [oauth_client()].
#'
#' @param auto_redirect If `TRUE` (default), start login automatically for unauthenticated
#'   sessions. If `FALSE`, call `auth[["request_login"]]()` to start it.
#'
#' @param async If `TRUE`, run the module's network work through a background
#'   backend. Configure mirai daemons or a non-sequential future plan first;
#'   mirai takes priority when both are configured. Default `FALSE`.
#'   `future::sequential()` runs in the main process. See Asynchronous execution for
#'   operations that remain synchronous.
#'
#' @param indefinite_session If TRUE, the module will not automatically clear
#'   the token due to access-token expiry or the `reauth_after_seconds` window,
#'   and it will not trigger automatic reauthentication when a token expires or
#'   a refresh fails.
#'
#' @param reauth_after_seconds Maximum local login age in seconds, or `NULL`
#'   (default) for no forced reauthentication. Refresh does not reset this timer;
#'   `indefinite_session = TRUE` ignores it. When the limit is reached, local
#'   access is cleared and a new login is required.
#'   With token targets, API-token expiry alone need not end local login; this
#'   argument limits the whole authorization. SMART clients using OIDC require `NULL`
#'   unless `indefinite_session = TRUE`. See Session lifetime for provider behavior.
#'
#' @param refresh_proactively If `TRUE`, obtain a replacement access token before
#'   expiry when a refresh token is available. Default `FALSE`. The module
#'   schedules refresh at approximately `expires_at - refresh_lead_seconds`.
#'
#' @param refresh_lead_seconds Number of seconds before expiry to attempt
#'  proactive refresh (default 60). Supply a positive lead when proactive
#'  refresh is enabled. An already running refresh, including one
#'  requested on demand, has this many seconds plus 5 after access-token expiry
#'  to finish before the module clears the authorization. This grace period
#'  never extends `reauth_after_seconds`.
#' @param refresh_check_interval_ms Fallback interval in milliseconds for checking
#'   expiry and refresh (default 10000). Known expiry times are scheduled
#'   directly; this interval is used as a safety check or when expiry is unknown
#'   or infinite.
#'
#' @param revoke_on_session_end If `TRUE`, attempt to revoke provider tokens
#'   when the Shiny session ends or the module clears the login after expiry,
#'   the maximum login age or a refresh failure. A retained login keeps its grant.
#'   Default `FALSE`. Requires a provider `revocation_url`. Revocation is best
#'   effort and runs in the background only with `async = TRUE`; local cleanup
#'   still happens if the provider is unavailable.
#'
#' @param tab_title_cleaning If TRUE (default), removes any query string suffix
#'   from the browser tab title after the OAuth callback, so titles like
#'   "localhost:8100?code=...&state=..." become "localhost:8100"
#' @param tab_title_replacement Optional character string to explicitly set the
#'   browser tab title after the OAuth callback. If provided, it takes
#'   precedence over `tab_title_cleaning`
#' @param request_uri_base_url Optional absolute base URL used when
#'   `request_object_mode = "request_uri"` publishes Request Objects
#'   through Shiny. By default (`NULL`), shinyOAuth derives the base URL from
#'   the current browser-visible app origin, but only when
#'   `options(shinyOAuth.allowed_hosts = ...)` pins the permitted public host.
#'   Set this when the authorization server must fetch the published Request
#'   Object through a different public host or proxy address than the browser
#'   uses, or when you prefer to declare the public origin explicitly. The
#'   value must use HTTPS and contain no query string or fragment.
#'   Caller-published Request Object URLs require HTTPS even when the ordinary
#'   [is_ok_host()] policy permits HTTP for that host (RFC 9101 Section 5.2).
#'   Wrap the app in `oauth_ui(ui, id, client)` or [oauth_form_post_ui()] to
#'   serve these URLs. Handles contain no Shiny session token and expire within
#'   120 seconds. Shared workers require a shared state store with atomic `take()`.
#'
#' @param browser_cookie_path URL path covered by the login cookie. Default `NULL`
#'   uses `"/"`, covering all app routes. An explicit path, such as `"/app"`,
#'   must cover both the starting page and callback, start with `/`, and contain
#'   no semicolons or control characters. On HTTPS the path is always `"/"`
#'   and the cookie always uses the `__Host-` prefix to prevent sibling-domain
#'   cookie injection. Module identifiers isolate cookie names. Custom paths
#'   apply only to HTTP development; HTTP cannot provide this protection.
#'
#' @param browser_cookie_samesite Cookie setting controlling when the browser sends
#'   the login cookie on requests from other sites. One of `"Strict"` (default),
#'   `"Lax"`, or `"None"`. `"Lax"` allows the cookie on top-level cross-site
#'   navigations, which some proxy arrangements require. `"None"` also allows
#'   cross-site cookie use in other contexts; it requires HTTPS and sets the
#'   cookie's `Secure` attribute.
#'
#' @return A [shiny::reactiveValues()] object. If you assign it to `auth`,
#'   its main fields are:
#'
#'   - `auth[["authenticated"]]`: `TRUE` when a token is present and the configured
#'     checks have passed, otherwise `FALSE`. With `indefinite_session = TRUE`,
#'     the flag stays true while a token is kept, including after refresh errors.
#'     With token targets, it tracks the retained authorization across individual
#'     token expiry and recoverable target failures. Connection methods check the
#'     selected token's lifetime and permissions before use; the configured
#'     authentication-age limit still applies to the whole authorization.
#'   - `auth[["token"]]`: an [OAuthToken], or `NULL` before login or after clearing
#'     the session. Read properties with `@`, for example `auth[["token"]]@userinfo`.
#'     Additional token response parameters are available in
#'     `auth[["token"]]@extra_fields`; `auth[["token"]]@initial_extra_fields` preserves
#'     the parameters from the initial code exchange across refreshes.
#'   - `auth[["error"]]`, `auth[["error_description"]]`: the error code and available
#'     diagnostic detail. Use your own user-facing message; these fields can
#'     include sensitive provider information.
#'   - `auth[["error_uri"]]`: an optional provider help URL. Only absolute HTTPS
#'     URLs on provider or explicitly allowed hosts are surfaced. Treat it as
#'     untrusted navigation input. `NULL` means the provider omitted the URL or
#'     supplied a value that did not pass validation.
#'   - `auth[["token_stale"]]`: `TRUE` when a target authorization retains an
#'     expired primary token, or an indefinite session keeps an expired token
#'     or one whose refresh failed. Resets after successful login, primary-token
#'     refresh, or authorization clearing, including logout and maximum
#'     authentication age. Refreshing a secondary target does not renew the
#'     primary token.
#'
#'   The object also supplies:
#'
#'   - `auth$connection()`: the current [OAuthConnection], or `NULL` before login
#'     or after the module clears the authorization. The reference and its `$id`
#'     survive refresh; logout, reauthorization and session closure invalidate it.
#'     Use `connection <- shiny::req(auth$connection())` inside reactive code,
#'     then `connection$access_token()` for a server-side SDK or database driver.
#'     Accessor-triggered refresh works without `refresh_proactively = TRUE`.
#'   - `auth$reauthorize()`: invalidate the current local authorization and begin
#'     replacement with its retained scope limit, without upstream revocation.
#'     Local state preparation is checked first; rejection preserves current access.
#'     Failed/cancelled replacement after that does not revive old references.
#'     With no prior grant, this starts ordinary login. It does not force account selection or
#'     a password prompt; configured maximum authentication age still applies.
#'   - `auth[["request_login"]]()`: start login. Waits for browser setup when needed
#'     and does nothing if the session is already authenticated. Uses a browser
#'     form when the client selects `authorization_method = "POST"`; the app's
#'     Content Security Policy `form-action` must permit the provider endpoint.
#'   - `auth[["logout"]]()`: clear the local login and attempt to revoke tokens when
#'     supported, following `async`. It does not sign out of the provider account.
#'   - `auth[["build_auth_url"]]()`: advanced helper for a custom login link.
#'     Rejects POST clients; use `request_login()` for their form submission.
#'     Creates pending login state as well as the URL, so retain the result for
#'     the link instead of rebuilding it on every UI update.
#'     Rotates and checks the browser binding before creating state. Returns a
#'     promise resolving to the URL (or `NA` on failure or an obsolete result);
#'     use `promises::then()`. PAR URLs carry `shinyOAuth.par_request_uri`,
#'     `shinyOAuth.par_expires_in`, and `shinyOAuth.par_expires_at` attributes
#'     to help you decide when to regenerate the link. `request_login()`
#'     handles these details for button-based login.
#'     A custom observer's promise handler runs after browser acknowledgment.
#'     Returning `invisible(NULL)` from that observer lets Shiny process the
#'     acknowledgment; awaiting the pending promise in the observer blocks it.
#'   - `auth[["has_browser_token"]]()`: reports browser-binding readiness,
#'     independently of authentication state. The normal login methods manage
#'     browser setup automatically.
#'   - `auth[["set_browser_token"]]()`: asks the browser to establish its binding
#'     when missing. The token becomes available after the browser reports it
#'     back to Shiny.
#'   - `auth[["clear_browser_token"]]()`: clears the browser binding.
#'     `request_login()` manages cookie setup automatically, and `logout()`
#'     handles cookie rotation when ending a session.
#'
#'   Other fields manage the module internally and are not needed in app code.
#'
#' @example inst/examples/oauth_module_server.R
#'
#' @param refresh_check_interval Compatibility alias for `refresh_check_interval_ms`. Supply only one spelling.
#' @export
#'
#' @seealso [oauth_ui()], [oauth_client()], [OAuthToken], [oauth_form_post_ui()]
oauth_module_server <- function(
  id,
  client,
  auto_redirect = TRUE,
  async = FALSE,
  indefinite_session = FALSE,
  reauth_after_seconds = NULL,
  refresh_proactively = FALSE,
  refresh_lead_seconds = 60,
  refresh_check_interval_ms = 10000,
  revoke_on_session_end = FALSE,
  tab_title_cleaning = TRUE,
  tab_title_replacement = NULL,
  request_uri_base_url = NULL,
  browser_cookie_path = NULL,
  browser_cookie_samesite = c("Strict", "Lax", "None"),
  refresh_check_interval = NULL
) {
  refresh_check_interval <- resolve_argument_alias(
    refresh_check_interval_ms,
    refresh_check_interval,
    missing(refresh_check_interval_ms),
    missing(refresh_check_interval),
    "refresh_check_interval_ms",
    "refresh_check_interval"
  )
  oauth_module_server_impl(
    id = id,
    client = client,
    auto_redirect = auto_redirect,
    async = async,
    indefinite_session = indefinite_session,
    reauth_after_seconds = reauth_after_seconds,
    refresh_proactively = refresh_proactively,
    refresh_lead_seconds = refresh_lead_seconds,
    refresh_check_interval = refresh_check_interval,
    revoke_on_session_end = revoke_on_session_end,
    tab_title_cleaning = tab_title_cleaning,
    tab_title_replacement = tab_title_replacement,
    request_uri_base_url = request_uri_base_url,
    browser_cookie_path = browser_cookie_path,
    browser_cookie_samesite = browser_cookie_samesite
  )
}

# Internal manager integration; the exported module keeps its existing defaults.
oauth_module_server_impl <- function(
  id,
  client,
  auto_redirect = TRUE,
  async = FALSE,
  indefinite_session = FALSE,
  reauth_after_seconds = NULL,
  refresh_proactively = FALSE,
  refresh_lead_seconds = 60,
  refresh_check_interval = 10000,
  revoke_on_session_end = FALSE,
  tab_title_cleaning = TRUE,
  tab_title_replacement = NULL,
  request_uri_base_url = NULL,
  browser_cookie_path = NULL,
  browser_cookie_samesite = c("Strict", "Lax", "None"),
  .managed = NULL
) {
  oauth_module_validate_managed_hooks(.managed)
  if (
    !is.null(.managed) &&
      (isTRUE(auto_redirect) ||
        isTRUE(indefinite_session) ||
        isTRUE(refresh_proactively) ||
        isTRUE(revoke_on_session_end) ||
        !is.null(reauth_after_seconds))
  ) {
    err_config("Managed connections own login, refresh and retention policy")
  }
  # 1 Module setup -------------------------------------------------------------

  ## 1.1 Parameter validation --------------------------------------------------

  S7::check_is_S7(client, class = OAuthClient)

  if (!is_valid_string(id)) {
    err_input("`id` must be a single non-empty string.")
  }
  if (
    !(is.logical(refresh_proactively) &&
      length(refresh_proactively) == 1 &&
      !is.na(refresh_proactively))
  ) {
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
  if (!(is.logical(async) && length(async) == 1 && !is.na(async))) {
    err_input("`async` must be a single non-NA logical.")
  }
  if (
    !(is.logical(tab_title_cleaning) &&
      length(tab_title_cleaning) == 1 &&
      !is.na(tab_title_cleaning))
  ) {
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
  if (
    !(is.null(request_uri_base_url) ||
      is_valid_string(request_uri_base_url))
  ) {
    err_input(
      "`request_uri_base_url` must be NULL or a non-empty string."
    )
  }
  if (
    !(is.logical(auto_redirect) &&
      length(auto_redirect) == 1 &&
      !is.na(auto_redirect))
  ) {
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
  if (
    !(is.logical(indefinite_session) &&
      length(indefinite_session) == 1 &&
      !is.na(indefinite_session))
  ) {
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
  if (
    !(is.logical(revoke_on_session_end) &&
      length(revoke_on_session_end) == 1 &&
      !is.na(revoke_on_session_end))
  ) {
    err_input("`revoke_on_session_end` must be a single non-NA logical.")
  }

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

  ## 1.2 Browser and async prerequisites ---------------------------------------

  # Fail fast: revoke_on_session_end requires a revocation URL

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

  warn_about_browser_deployment()

  warn_about_missing_js_dependency()
  if (is.null(.managed)) {
    warn_about_missing_form_post_ui(id, client)
  }

  browser_cookie_samesite <- match.arg(browser_cookie_samesite)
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

  # Validate async settings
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

  # 2 Shiny module -------------------------------------------------------------

  shiny::moduleServer(id, function(input, output, session) {
    # Managed modules are nested under their manager; the HTTP registry uses
    # their full Shiny namespace. Preserve the legacy module's ID contract.
    callback_module_id <- if (is.null(.managed)) {
      id
    } else {
      sub("-$", "", session[["ns"]](""))
    }
    if (!is.null(.managed)) {
      warn_about_missing_form_post_ui(callback_module_id, client)
    }
    exclude_oauth_module_bookmarks(session)
    ## 2.1 Reactive values -----------------------------------------------------

    # Set browser token initial value to "__SKIPPED__" in test mode
    browser_token_initial <- NULL
    if (isTRUE(allow_skip_browser_token())) {
      browser_token_initial <- "__SKIPPED__"
    }

    # Core reactive values
    values <- shiny::reactiveValues(
      token = NULL,
      error = NULL,
      error_description = NULL,
      error_uri = NULL,
      authenticated = FALSE,
      token_stale = FALSE,
      browser_token = browser_token_initial,
      pending_callback = NULL,
      pending_login = FALSE,
      auto_redirected = FALSE,
      reauth_triggered = FALSE,
      auth_started_at = NA_real_,
      last_login_async_used = FALSE,
      refresh_in_progress = FALSE,
      refresh_last_attempt_at = NA_real_,
      refresh_last_success_at = NA_real_,
      refresh_next_attempt_at = 0,
      refresh_success_generation = 0L,
      refresh_failure_count = 0L
    )

    # Authentication work can outlive the state that launched it. Keep a
    # non-reactive lifecycle epoch and per-operation owner IDs so late promise
    # callbacks cannot install credentials or overwrite newer state.
    auth_operations <- new.env(parent = emptyenv())
    auth_operations[["epoch"]] <- 0
    auth_operations[["next_id"]] <- 0
    auth_operations[["active_login_id"]] <- NULL
    auth_operations[["active_refresh_id"]] <- NULL
    auth_operations[["session_active"]] <- TRUE
    auth_operations[["force_oidc_reauth"]] <- FALSE
    authorization_epoch <- shiny::reactiveVal(0)

    .advance_auth_epoch <- function() {
      values[["pending_callback"]] <- NULL
      values[["targets"]] <- NULL
      auth_operations[["refresh_scope_narrowed"]] <- FALSE
      auth_operations[["target_next_attempt"]] <- list()
      auth_operations[["target_failure_count"]] <- list()
      auth_operations[["refresh_retry_after_at"]] <- 0
      auth_operations[["epoch"]] <- auth_operations[["epoch"]] + 1
      auth_operations[["active_login_id"]] <- NULL
      auth_operations[["active_refresh_id"]] <- NULL
      values[["refresh_in_progress"]] <- FALSE
      values[["refresh_next_attempt_at"]] <- 0
      values[["refresh_failure_count"]] <- 0L
      authorization_epoch(auth_operations[["epoch"]])
      invisible(auth_operations[["epoch"]])
    }

    .begin_auth_operation <- function(kind, source_token, new_epoch = FALSE) {
      if (isTRUE(new_epoch)) {
        .advance_auth_epoch()
      }

      auth_operations[["next_id"]] <- auth_operations[["next_id"]] + 1
      operation <- list(
        epoch = auth_operations[["epoch"]],
        id = auth_operations[["next_id"]],
        source_token = source_token
      )
      auth_operations[[paste0("active_", kind, "_id")]] <- operation[["id"]]
      if (identical(kind, "refresh")) {
        values[["refresh_in_progress"]] <- TRUE
      }
      operation
    }

    .auth_operation_is_owner <- function(operation, kind) {
      isTRUE(auth_operations[["session_active"]]) &&
        identical(auth_operations[["epoch"]], operation[["epoch"]]) &&
        identical(
          auth_operations[[paste0("active_", kind, "_id")]],
          operation[["id"]]
        )
    }

    .auth_operation_can_apply <- function(operation, kind) {
      .auth_operation_is_owner(operation, kind) &&
        identical(values[["token"]], operation[["source_token"]])
    }

    .finish_auth_operation <- function(operation, kind) {
      if (!isTRUE(.auth_operation_is_owner(operation, kind))) {
        return(invisible(FALSE))
      }

      auth_operations[[paste0("active_", kind, "_id")]] <- NULL
      if (identical(kind, "refresh")) {
        values[["refresh_in_progress"]] <- FALSE
      }
      invisible(TRUE)
    }

    .revoke_stale_credentials <- function(
      tok,
      shiny_session = NULL,
      cleanup = NULL,
      operation_epoch = NULL,
      bounded = FALSE
    ) {
      if (
        !is.null(operation_epoch) &&
          operation_epoch <=
            (auth_operations[["no_revoke_before_epoch"]] %||% -Inf)
      ) {
        return(invisible(NULL))
      }
      if (!S7::S7_inherits(tok, OAuthToken)) {
        return(invisible(NULL))
      }

      if (!is.null(.managed)) {
        try(
          if (is.null(cleanup)) {
            .managed[["discard"]](tok)
          } else {
            cleanup[["discard"]](tok)
          },
          silent = TRUE
        )
        return(invisible(NULL))
      }

      use_async_revocation <- isTRUE(async)
      if (isTRUE(bounded)) {
        try(
          module_revoke_targets(
            client,
            tok,
            secondary = NULL,
            async = use_async_revocation,
            shiny_session = shiny_session
          ),
          silent = TRUE
        )
        return(invisible(NULL))
      }
      try(
        revoke_token(
          client,
          tok,
          token_kind = "refresh",
          async = use_async_revocation,
          shiny_session = shiny_session
        ),
        silent = TRUE
      )
      try(
        revoke_token(
          client,
          tok,
          token_kind = "access",
          async = use_async_revocation,
          shiny_session = shiny_session
        ),
        silent = TRUE
      )
      invisible(NULL)
    }

    .revoke_automatically_retired_credentials <- function(tok, secondary) {
      if (!isTRUE(revoke_on_session_end)) {
        return(invisible(NULL))
      }
      # Local access has already been cleared. Retire this batch immediately
      # so a later login cannot overwrite credentials awaiting session cleanup.
      try(
        module_revoke_targets(
          client,
          tok,
          secondary,
          async = isTRUE(async),
          shiny_session = capture_shiny_session_context(
            is_async = isTRUE(async)
          )
        ),
        silent = TRUE
      )
      invisible(NULL)
    }

    .interactive_auth_started_at <- function(tok) {
      now <- as.numeric(Sys.time())
      if (
        !S7::S7_inherits(tok, OAuthToken) ||
          !isTRUE(tok@id_token_validated)
      ) {
        return(now)
      }

      auth_time <- suppressWarnings(as.numeric(
        tok@id_token_claims[["auth_time"]] %||% NA_real_
      ))
      if (length(auth_time) != 1L || !is.finite(auth_time)) {
        return(now)
      }
      min(auth_time, now)
    }

    # A verified replacement remains restricted even if code exchange fails or
    # consent is denied in a new callback session. Call only after browser binding
    # and single-use state validation, never merely after decrypting state.
    .retain_reauthorization_policy <- function(payload) {
      if (!is.null(.managed) || !is.null(values[["token"]])) {
        return(invisible(NULL))
      }
      # A callback can start a new Shiny session, even after a denial.
      if (identical(payload_requested_max_age(payload), 0)) {
        auth_operations[["force_oidc_reauth"]] <- TRUE
      }
      if (
        is.null(payload[["configured_scopes"]]) &&
          is.null(payload[["accepted_extra_scopes"]])
      ) {
        return(invisible(NULL))
      }
      scopes <- if (!is.null(payload[["configured_scopes"]])) {
        authorization_scope_limit(client, as_scope_tokens(payload[["scopes"]]))
      }
      limits <- if (!is.null(payload[["target_limits"]])) {
        validate_token_target_limits(
          client,
          connection_data_decode(payload[["target_limits"]])
        )
      }
      extra <- if (!is.null(payload[["accepted_extra_scopes"]])) {
        connection_data_decode(payload[["accepted_extra_scopes"]])
      }
      extra <- authorization_extra_scope_limit(client, extra, scopes)
      auth_operations[["reauth_scopes"]] <- scopes
      auth_operations[["reauth_extra_scopes"]] <- extra
      auth_operations[["target_limits"]] <- limits
      invisible(NULL)
    }

    .accept_login_token <- function(
      tok,
      context,
      target_limits = NULL,
      refresh_scope_narrowed = !is.null(auth_operations[["reauth_scopes"]]) ||
        !is.null(auth_operations[["reauth_extra_scopes"]]),
      requested_scopes = auth_operations[["reauth_scopes"]] %||%
        effective_client_scopes(client),
      operation_epoch = NULL,
      shiny_session = NULL
    ) {
      if (is.null(.managed)) {
        # Compute all fallible acceptance state before retaining the result.
        # A successful exchange rejected locally still owns live credentials.
        accepted <- tryCatch(
          {
            validate_token_acceptance_deadline(tok)
            targets <- token_target_bundle(client, tok, target_limits)
            extra_scopes <- authorization_extra_scopes(client, tok)
            scopes <- if (token_targets_configured(client)) {
              token_target_authorization_scopes(client, targets[["limits"]])
            } else {
              authorization_retained_scopes(client, tok, requested_scopes)
            }
            auth_started_at <- .interactive_auth_started_at(tok)
            validate_token_acceptance_deadline(tok)
            list(
              targets = targets,
              extra_scopes = extra_scopes,
              scopes = scopes,
              auth_started_at = auth_started_at
            )
          },
          error = function(e) {
            .revoke_stale_credentials(
              tok,
              shiny_session = shiny_session,
              operation_epoch = operation_epoch
            )
            stop(e)
          }
        )
        values[["targets"]] <- accepted[["targets"]]
        auth_operations[["target_limits"]] <- accepted[["targets"]][["limits"]]
        auth_operations[["refresh_scope_narrowed"]] <- refresh_scope_narrowed
        auth_operations[["last_authorized_scope_narrowed"]] <-
          refresh_scope_narrowed
        auth_operations[[
          "last_authorized_extra_scopes"
        ]] <- accepted[["extra_scopes"]]
        auth_operations[["last_authorized_scopes"]] <- accepted[["scopes"]]
        values[["auth_started_at"]] <- accepted[["auth_started_at"]]
        values[["token"]] <- tok
      } else {
        tryCatch(
          {
            validate_token_acceptance_deadline(tok)
            if (!isTRUE(.managed[["validate"]](context[["data"]]))) {
              err_invalid_state("Managed authorization owner is unavailable")
            }
            .managed[["accept"]](
              tok,
              context[["data"]],
              .interactive_auth_started_at(tok)
            )
          },
          error = function(e) {
            .revoke_stale_credentials(
              tok,
              cleanup = context[["cleanup"]],
              operation_epoch = operation_epoch
            )
            stop(e)
          }
        )
        # The existing module must never refresh or revoke a retained grant.
        values[["token"]] <- NULL
        values[["auth_started_at"]] <- NULL
      }
      # The replacement request has completed. Keep its accepted permission
      # history above, but do not apply this request override to ordinary login
      # after a later authentication-age or access-token expiry.
      auth_operations[["reauth_scopes"]] <- NULL
      auth_operations[["reauth_extra_scopes"]] <- NULL
      invisible(NULL)
    }

    form_post_module_registry <- tryCatch(
      session[["userData"]][["shinyOAuth_form_post_module_registry"]],
      error = function(...) NULL
    )
    if (!is.environment(form_post_module_registry)) {
      form_post_module_registry <- new.env(parent = emptyenv())
      session[["userData"]][["shinyOAuth_form_post_module_registry"]] <-
        form_post_module_registry
    }
    assign(callback_module_id, TRUE, envir = form_post_module_registry)

    # Test snapshots are browser-accessible in Shiny test mode. Keep credentials,
    # callback payloads and provider-controlled text out of this surface.
    shiny::exportTestValues(
      token_present = !is.null(values[["token"]]),
      token_expires_at = if (!is.null(values[["token"]])) {
        values[["token"]]@expires_at
      } else {
        NULL
      },
      id_token_validated = !is.null(values[["token"]]) &&
        isTRUE(values[["token"]]@id_token_validated),
      error_present = !is.null(values[["error"]]),
      authenticated = values[["authenticated"]],
      browser_token_present = is_valid_string(values[["browser_token"]]),
      callback_pending = !is.null(values[["pending_callback"]]),
      pending_login = values[["pending_login"]],
      auto_redirected = values[["auto_redirected"]],
      reauth_triggered = values[["reauth_triggered"]],
      auth_started_at = values[["auth_started_at"]],
      token_stale = values[["token_stale"]],
      last_login_async_used = values[["last_login_async_used"]],
      refresh_in_progress = values[["refresh_in_progress"]],
      refresh_last_attempt_at = values[["refresh_last_attempt_at"]],
      refresh_last_success_at = values[["refresh_last_success_at"]],
      refresh_next_attempt_at = values[["refresh_next_attempt_at"]],
      refresh_success_generation = values[["refresh_success_generation"]],
      refresh_failure_count = values[["refresh_failure_count"]]
    )

    with_otel_span(
      "shinyOAuth.module.init",
      {
        try(
          audit_event(
            "session_started",
            context = list(
              module_id = id,
              ns_prefix = tryCatch(session[["ns"]](""), error = function(...) {
                NA_character_
              }),
              client_provider = client@provider@name %||% NA_character_,
              client_issuer = client@provider@issuer %||% NA_character_,
              client_id_digest = string_digest(client@client_id)
            )
          ),
          silent = TRUE
        )
      },
      attributes = otel_client_attributes(
        client = client,
        module_id = id,
        phase = "module.init",
        extra = list(
          oauth.auto_redirect = isTRUE(auto_redirect),
          oauth.refresh_proactively = isTRUE(refresh_proactively),
          oauth.revoke_on_session_end = isTRUE(revoke_on_session_end),
          oauth.indefinite_session = isTRUE(indefinite_session),
          oauth.reauth_after_seconds = reauth_after_seconds %||% NULL,
          oauth.refresh_lead_seconds = refresh_lead_seconds,
          oauth.browser_cookie_samesite = browser_cookie_samesite,
          oauth.browser_cookie_path_root = otel_browser_cookie_path_root(
            browser_cookie_path
          )
        )
      ),
      parent = NA
    )

    ## 2.2 Session-end hooks ---------------------------------------------------

    # Capture session context now while we still have it (it won't be
    # available in onSessionEnded callback). Keep separate sync/async variants
    # so main-thread lifecycle events are not mislabeled as async workers.
    captured_session_end_context <- capture_shiny_session_context(
      is_async = FALSE
    )
    captured_session_end_async_context <- capture_shiny_session_context(
      is_async = TRUE
    )

    ended_targets <- NULL
    ended_token <- NULL
    # Always log session end, regardless of revoke_on_session_end setting
    session[["onSessionEnded"]](function() {
      ended_targets <<- shiny::isolate(values[["targets"]][["tokens"]])
      ended_token <<- shiny::isolate(values[["token"]])
      auth_operations[["session_active"]] <- FALSE
      .advance_auth_epoch()

      # Capture authentication state at session end
      was_authenticated <- tryCatch(
        isTRUE(shiny::isolate(values[["authenticated"]])),
        error = function(...) FALSE
      )
      values[["token"]] <- NULL

      # Audit: session ended (always emitted)
      try(
        audit_event(
          "session_ended",
          context = list(
            provider = client@provider@name %||% NA_character_,
            issuer = client@provider@issuer %||% NA_character_,
            client_id_digest = string_digest(client@client_id),
            was_authenticated = was_authenticated
          ),
          shiny_session = captured_session_end_context
        ),
        silent = TRUE
      )
    })

    # Session-end revocation: revoke tokens if configured
    if (isTRUE(revoke_on_session_end)) {
      session[["onSessionEnded"]](function() {
        # Capture token at session end; may be NULL if never authenticated
        tok <- ended_token
        if (!is.null(tok)) {
          with_trace_id(
            NULL,
            with_otel_span(
              "shinyOAuth.session.end.revoke",
              {
                # Audit: session ending with revocation attempt
                try(
                  audit_event(
                    "session_ended_revoke",
                    context = list(
                      provider = client@provider@name %||% NA_character_,
                      issuer = client@provider@issuer %||% NA_character_,
                      client_id_digest = string_digest(client@client_id)
                    ),
                    shiny_session = captured_session_end_context
                  ),
                  silent = TRUE
                )
                # Best-effort revocation: async only when module async = TRUE
                use_async_revocation <- isTRUE(async)
                if (token_targets_configured(client)) {
                  try(
                    module_revoke_targets(
                      client,
                      tok,
                      ended_targets,
                      async = use_async_revocation,
                      shiny_session = if (use_async_revocation) {
                        captured_session_end_async_context
                      } else {
                        captured_session_end_context
                      }
                    ),
                    silent = TRUE
                  )
                } else {
                  try(revoke_token(
                    client,
                    tok,
                    token_kind = "refresh",
                    async = use_async_revocation,
                    shiny_session = if (isTRUE(use_async_revocation)) {
                      captured_session_end_async_context
                    } else {
                      captured_session_end_context
                    }
                  ))
                  try(revoke_token(
                    client,
                    tok,
                    token_kind = "access",
                    async = use_async_revocation,
                    shiny_session = if (isTRUE(use_async_revocation)) {
                      captured_session_end_async_context
                    } else {
                      captured_session_end_context
                    }
                  ))
                }
              },
              attributes = otel_client_attributes(
                client = client,
                module_id = id,
                shiny_session = captured_session_end_context,
                phase = "session.end.revoke"
              ),
              parent = NA
            )
          )
        }
      })
    }

    ## 2.3 Error handling helpers ----------------------------------------------

    # Internal helper: write the module's exposed error fields.
    # Used throughout `oauth_module_server()` whenever login, callback, or
    # refresh work fails, so reactive error state stays consistent.
    # @param code Stable module error code.
    # @param e Optional condition to format.
    # @param phase Optional phase label passed to `oauth_module_compose_error()`.
    # @param description Optional explicit user-facing description.
    # @return No return value; mutates `values[["error"]]`,
    #   `values[["error_description"]]`, and `values[["error_uri"]]`.
    .set_error <- function(code, e = NULL, phase = NULL, description = NULL) {
      values[["error"]] <- code
      values[["error_description"]] <- description %||%
        if (!is.null(e)) oauth_module_compose_error(e, phase) else NULL
      # Internal errors never carry error_uri; clear any stale provider value.
      values[["error_uri"]] <- NULL
    }

    ## 2.4 Browser token cookie ------------------------------------------------

    browser_controller <- module_browser_controller(
      session,
      input,
      client,
      id,
      values,
      auth_operations,
      cookie = list(
        path = browser_cookie_path,
        same_site = browser_cookie_samesite
      ),
      set_error = .set_error
    )
    browser_ack <- browser_controller[["ack"]]

    ## 2.5 Authentication state ------------------------------------------------

    # Internal helper: compute whether the current module state counts as
    # authenticated. Used by `.is_authenticated_now()` and the authenticated
    # observer.
    # @return `TRUE` when the current token or session state should count as
    #   authenticated.
    .compute_authenticated <- function() {
      # In indefinite_session mode we ignore module error flags when computing
      # authenticated; otherwise, any error flips authenticated to FALSE
      no_error <- if (isTRUE(indefinite_session)) {
        TRUE
      } else {
        is.null(values[["error"]]) && is.null(values[["error_description"]])
      }
      tok <- values[["token"]]
      if (is.null(tok) || !no_error) {
        return(FALSE)
      }

      now <- as.numeric(Sys.time())

      # Optional maximum interactive-authentication age (reauth window).
      # Ignored when indefinite_session = TRUE
      if (!isTRUE(indefinite_session) && !is.null(reauth_after_seconds)) {
        started <- tryCatch(values[["auth_started_at"]], error = function(...) {
          NA_real_
        })
        if (is.finite(started) && !is.na(started)) {
          if ((now - started) >= reauth_after_seconds) {
            return(FALSE)
          }
        }
      }

      # Expiry-aware check that tolerates Inf or NA. Ignored when
      # indefinite_session = TRUE. Target authorizations retain their session;
      # each connection operation checks the selected token's own expiry.
      if (!isTRUE(indefinite_session) && !token_targets_configured(client)) {
        exp <- tryCatch(tok@expires_at, error = function(...) NA_real_)
        if (is.finite(exp) && !is.na(exp)) {
          if (now >= exp) {
            return(FALSE)
          }
        }
      }
      # If exp is NA or Inf, treat as not expired here.
      TRUE
    }

    # Internal helper: read the latest authenticated state immediately.
    # Used by login helpers during redirect decisions without waiting for the
    # observer to flush `values[["authenticated"]]`.
    # @return Latest authentication boolean computed from current module state.
    .is_authenticated_now <- function() {
      # Refresh failures can clear token/error and immediately request reauth
      # before the authenticated observer has flushed its cached flag.
      isTRUE(.compute_authenticated())
    }

    # Keep authenticated in sync like other values; store a plain logical
    # Also emit audit event when authenticated state changes
    .previous_authenticated <- FALSE
    shiny::observe({
      # depend on these so we recalc when any changes
      values[["token"]]
      values[["error"]]
      values[["error_description"]]
      values[["browser_token"]]
      new_authenticated <- .compute_authenticated()

      # Schedule a timer to re-evaluate at the next relevant expiry boundary
      # so that authenticated flips promptly even without other reactive changes.
      # This addresses the gap where .compute_authenticated() uses Sys.time()
      # but the observer only recalculates on reactive dependency changes.
      if (isTRUE(new_authenticated) && !isTRUE(indefinite_session)) {
        tok <- values[["token"]]
        now <- as.numeric(Sys.time())
        next_boundary <- Inf

        # Check token expiry boundary
        if (!is.null(tok) && !token_targets_configured(client)) {
          exp <- tryCatch(tok@expires_at, error = function(...) NA_real_)
          if (is.finite(exp) && !is.na(exp) && exp > now) {
            next_boundary <- min(next_boundary, exp - now)
          }
        }

        # Check reauth_after_seconds boundary
        if (!is.null(reauth_after_seconds)) {
          started <- tryCatch(
            values[["auth_started_at"]],
            error = function(...) {
              NA_real_
            }
          )
          if (is.finite(started) && !is.na(started)) {
            reauth_at <- started + reauth_after_seconds
            if (reauth_at > now) {
              next_boundary <- min(next_boundary, reauth_at - now)
            }
          }
        }

        # Schedule wakeup at boundary + small buffer to ensure we're past it
        if (is.finite(next_boundary) && next_boundary > 0) {
          wake_ms <- shiny_timer_delay_ms(
            next_boundary,
            buffer_seconds = 0.05
          )
          shiny::invalidateLater(wake_ms, session)
        }
      }

      # Emit audit event if authenticated state changed
      if (!identical(new_authenticated, .previous_authenticated)) {
        # Derive reason from current state
        reason <- if (isTRUE(new_authenticated)) {
          "login"
        } else if (!is.null(values[["error"]])) {
          values[["error"]]
        } else if (is.null(values[["token"]])) {
          "token_cleared"
        } else {
          "unknown"
        }

        try(
          audit_event(
            "authenticated_changed",
            context = list(
              provider = client@provider@name %||% NA_character_,
              issuer = client@provider@issuer %||% NA_character_,
              client_id_digest = string_digest(client@client_id),
              authenticated = new_authenticated,
              previous_authenticated = .previous_authenticated,
              reason = reason
            )
          ),
          silent = TRUE
        )
        .previous_authenticated <<- new_authenticated
      }

      values[["authenticated"]] <- new_authenticated
    })

    # Keep token_stale consistent when the token changes directly
    # If a fresh (non-expired) token is set, or the token is cleared,
    # reset the stale flag to FALSE. This covers unit tests and manual
    # flows that assign values[["token"]] without going through login/refresh
    # helpers where we also reset the flag.
    shiny::observeEvent(
      values[["token"]],
      {
        tok <- values[["token"]]
        # Retiring renewal alone does not make a failed refresh fresh again.
        if (
          !is.null(tok) &&
            identical(tok, auth_operations[["retired_refresh_snapshot"]])
        ) {
          return(invisible(NULL))
        }
        auth_operations[["retired_refresh_snapshot"]] <- NULL
        if (is.null(tok)) {
          values[["token_stale"]] <- FALSE
        } else {
          exp <- tryCatch(tok@expires_at, error = function(...) NA_real_)
          now <- as.numeric(Sys.time())
          # If expiry is unknown (NA/Inf) or in the future, this token isn't stale
          if (!is.finite(exp) || is.na(exp) || now < exp) {
            values[["token_stale"]] <- FALSE
          }
        }
      },
      ignoreNULL = FALSE,
      ignoreInit = FALSE
    )

    ## 2.6 Authorization URL and redirection helpers ---------------------------

    # Internal helper: warn when code tries to start a new login while already
    # authenticated.
    # @param action Helper name that attempted to start login.
    # @return Invisibly returns `FALSE` after emitting a warning.
    .warn_about_authenticated_login_request <- function(action) {
      warn_pkg(
        "Ignoring OAuth login request while already authenticated",
        c(
          "i" = paste0(
            "`",
            action,
            "()` does not start a new OAuth flow when `authenticated` is TRUE."
          ),
          "i" = "Call `logout()` first if you need to start a fresh authorization flow."
        ),
        class = "shinyOAuth_authenticated_login_request",
        .frequency = "once",
        .frequency_id = paste0(
          "shinyOAuth-authenticated-login-request-",
          action
        )
      )

      invisible(FALSE)
    }

    # Internal helper: build the next login URL and convert failures into
    # module error state. Used by `.initiate_login()` and the public
    # `values[["build_auth_url"]]()` helper.
    # @return Authorization URL string, or `NA_character_` after recording a
    #   module error.
    .build_auth_url <- function(.authorization_request = FALSE) {
      if (.is_authenticated_now()) {
        .warn_about_authenticated_login_request("build_auth_url")
        return(NA_character_)
      }

      # If no browser token yet, defer URL building (return NA) so callers can
      # render a button/link reactively once the cookie arrives
      if (!browser_controller[["has_token"]]()) {
        abort_pkg(
          "No browser token available",
          c(
            "i" = paste(
              "Call `has_browser_token()` to check and `set_browser_token()`",
              "to set one before calling `build_auth_url()`"
            )
          ),
          class = c("shinyOAuth_state_error", "shinyOAuth_error"),
          call = rlang::current_env()
        )
      }

      publisher <- function(
        request_object,
        request_handle_id,
        expires_at,
        oauth_client
      ) {
        publish_shiny_request_object(
          session,
          request_object,
          request_handle_id,
          expires_at,
          base_url = request_uri_base_url,
          oauth_client = oauth_client
        )
      }
      requested_max_age <- if (
        isTRUE(auth_operations[["force_oidc_reauth"]]) &&
          provider_uses_oidc(client@provider)
      ) {
        0
      } else {
        NULL
      }
      provider_work <- is_valid_string(client@provider@par_url) ||
        !identical(client@request_object_mode, "parameters")
      managed_context <- tryCatch(
        if (!is.null(.managed)) .managed[["prepare"]]() else NULL,
        error = function(e) {
          .set_error("auth_url_error", e, phase = "build_auth_url")
          NA
        }
      )
      if (identical(managed_context, NA)) {
        return(NA_character_)
      }
      managed_parameters <- tryCatch(
        if (!is.null(.managed) && is.function(.managed[["parameters"]])) {
          .managed[["parameters"]](managed_context)
        } else {
          NULL
        },
        error = function(e) {
          .set_error("auth_url_error", e, phase = "build_auth_url")
          NA
        }
      )
      if (identical(managed_parameters, NA)) {
        if (!is.null(.managed)) {
          .managed[["cancel"]](managed_context)
        }
        return(NA_character_)
      }
      managed_launch <- managed_parameters[["launch"]]
      target_limits <- managed_parameters[["target_limits"]] %||%
        if (!is.null(auth_operations[["reauth_scopes"]])) {
          auth_operations[["target_limits"]]
        } else {
          NULL
        }
      requested_scopes <- managed_parameters[["requested_scopes"]] %||%
        auth_operations[["reauth_scopes"]]
      accepted_extra_scopes <- managed_parameters[[
        "accepted_extra_scopes"
      ]] %||%
        auth_operations[["reauth_extra_scopes"]]
      register_prepared <- function(prepared) {
        if (!is.null(.managed) && is.function(.managed[["prepared"]])) {
          .managed[["prepared"]](prepared, managed_context)
        }
        invisible(NULL)
      }
      prepared <- NULL
      cleanup <- function() {
        if (!is.null(prepared)) {
          try(
            client@state_store[["remove"]](prepared[["state_key"]]),
            silent = TRUE
          )
        }
        if (!is.null(.managed)) .managed[["cancel"]](managed_context)
      }
      if (!isTRUE(async) || !provider_work) {
        return(tryCatch(
          {
            if (!is.null(.managed) && is.function(.managed[["prepared"]])) {
              prepared <- prepare_call_internal(
                client,
                values[["browser_token"]],
                .requested_max_age = requested_max_age,
                .defer_build = TRUE,
                .transaction_context = managed_context,
                .smart_launch = managed_launch,
                .requested_scopes = requested_scopes,
                .target_limits = target_limits,
                .accepted_extra_scopes = accepted_extra_scopes
              )
              register_prepared(prepared)
              finish_prepared_authorization(
                build_prepared_authorization(client, prepared),
                client,
                prepared,
                publisher
              )
            } else {
              prepare_call_internal(
                client,
                values[["browser_token"]],
                publisher,
                requested_max_age,
                .transaction_context = managed_context,
                .smart_launch = managed_launch,
                .authorization_request = .authorization_request,
                .requested_scopes = requested_scopes,
                .target_limits = target_limits,
                .accepted_extra_scopes = accepted_extra_scopes
              )
            }
          },
          error = function(e) {
            cleanup()
            .set_error("auth_url_error", e, phase = "build_auth_url")
            NA_character_
          }
        ))
      }

      operation <- .begin_auth_operation(
        "authorization",
        source_token = values[["token"]],
        new_epoch = TRUE
      )
      browser <- values[["browser_token"]]
      fail <- function(e) {
        cleanup()
        if (.auth_operation_can_apply(operation, "authorization")) {
          .set_error("auth_url_error", e, phase = "build_auth_url")
          .finish_auth_operation(operation, "authorization")
        }
        NA_character_
      }
      tryCatch(
        {
          prepared <- prepare_call_internal(
            client,
            browser,
            .requested_max_age = requested_max_age,
            .defer_build = TRUE,
            .transaction_context = managed_context,
            .smart_launch = managed_launch,
            .requested_scopes = requested_scopes,
            .target_limits = target_limits,
            .accepted_extra_scopes = accepted_extra_scopes
          )
          register_prepared(prepared)
          worker <- prepare_client_for_worker(client)
          dispatch <- async_dispatch
          if (is.null(worker)) {
            warn_async_worker_fallback()
            worker <- client
            dispatch <- dispatch_in_current_process
          }
          dispatch(
            quote({
              .ns <- asNamespace("shinyOAuth")
              .ns[["with_async_options"]](captured_options, {
                .ns[["with_async_session_context"]](
                  captured_session,
                  .ns[["build_prepared_authorization"]](worker, prepared)
                )
              })
            }),
            args = list(
              worker = worker,
              prepared = prepared,
              captured_options = capture_async_options(),
              captured_session = capture_shiny_session_context()
            ),
            otel_context = list(
              headers = prepared[["otel_headers"]],
              worker_span_name = "shinyOAuth.login.request.worker",
              shiny_session = capture_shiny_session_context(),
              attributes = otel_client_attributes(
                client,
                module_id = id,
                async = TRUE,
                phase = "login.request.worker"
              )
            )
          ) |>
            promises::then(function(raw) {
              if (
                !.auth_operation_can_apply(operation, "authorization") ||
                  !identical(values[["browser_token"]], browser) ||
                  (!is.null(.managed) &&
                    !isTRUE(.managed[["validate"]](managed_context)))
              ) {
                cleanup()
                return(NA_character_)
              }
              result <- replay_async_conditions(raw)
              url <- finish_prepared_authorization(
                result,
                client,
                prepared,
                publisher
              )
              .finish_auth_operation(operation, "authorization")
              url
            }) |>
            promises::catch(fail)
        },
        error = fail
      )
    }

    # Internal helper: redirect the browser if there is a usable URL. Used by
    # `.initiate_login()` after `.build_auth_url()` succeeds.
    # @param url Candidate authorization URL.
    # @return Invisibly returns `TRUE` when a redirect was sent, otherwise
    #   `FALSE`.
    .redirect_to <- function(url) {
      if (identical(url, NA_character_)) {
        return(invisible(FALSE))
      }
      send_oauth_module_redirect(session, url)
      invisible(TRUE)
    }

    # Internal helper: start the browser redirect for a login request. Used by
    # `.request_login()` and pending-login resume logic.
    # @return No return value; may redirect the browser and set
    #   `values[["auto_redirected"]]`.
    .initiate_login <- function(cookie_acknowledged = FALSE) {
      generation <- auth_operations[["login_generation"]]
      if (
        !is.null(.managed) &&
          !identical(generation, .managed[["login_generation"]]())
      ) {
        values[["pending_login"]] <- FALSE
        return(invisible(FALSE))
      }
      if (!cookie_acknowledged) {
        return(browser_controller[["with_fresh_token"]](function() {
          .initiate_login(TRUE)
        }))
      }
      values[["pending_login"]] <- FALSE
      url <- .build_auth_url(.authorization_request = TRUE)
      epoch <- auth_operations[["epoch"]]
      redirect <- function(url) {
        if (
          !isTRUE(auth_operations[["session_active"]]) ||
            !identical(epoch, auth_operations[["epoch"]]) ||
            (!is.null(.managed) &&
              !identical(generation, .managed[["login_generation"]]())) ||
            .is_authenticated_now()
        ) {
          return(invisible(FALSE))
        }
        if (isTRUE(.redirect_to(url))) {
          values[["auto_redirected"]] <- TRUE
        }
        invisible(NULL)
      }
      if (inherits(url, "promise")) {
        promises::then(url, redirect)
      } else {
        redirect(url)
      }
    }

    # Internal helper: request a login, ensuring the browser token exists
    # first. Used by auto-redirect, manual login, and reauthentication.
    # @return Invisibly returns `FALSE` only when the request is rejected
    #   because the session is already authenticated.
    .request_login <- function() {
      if (.is_authenticated_now()) {
        .warn_about_authenticated_login_request("request_login")
        return(invisible(FALSE))
      }

      .advance_auth_epoch()
      if (!is.null(.managed)) {
        auth_operations[["login_generation"]] <- .managed[[
          "login_generation"
        ]]()
      }
      values[["pending_login"]] <- TRUE
      if (
        isTRUE(allow_skip_browser_token()) &&
          !browser_controller[["has_token"]]()
      ) {
        browser_controller[["set"]]()
      } else {
        .initiate_login()
      }
      invisible(TRUE)
    }

    # Expose helpers for manual login flows when `auto_redirect = FALSE`.

    # Module value helper: set or refresh the browser token cookie.
    # Used by app code when manual login flows need to prepare the browser
    # session before building an authorization URL.
    # @return No return value; sends a browser-token message.
    values[["set_browser_token"]] <- function() {
      browser_controller[["set"]]()
    }

    # Module value helper: clear the browser token cookie.
    # Used by app code when it needs to reset the browser-session binding
    # outside the built-in logout flow.
    # @return No return value; clears browser and server token state.
    values[["clear_browser_token"]] <- function() {
      browser_controller[["clear"]]()
    }

    # Module value helper: report browser-token availability.
    # Used by app code to decide whether an auth URL can be built yet.
    # @return `TRUE` when a browser token is available, otherwise `FALSE`.
    values[["has_browser_token"]] <- function() {
      browser_controller[["has_token"]]()
    }

    # Module value helper: build the next authorization URL.
    # Used by app code in manual login flows when it wants to render a link or
    # button target instead of redirecting immediately.
    # @return Authorization URL string, or `NA_character_` after recording a
    #   module error.
    values[["build_auth_url"]] <- function() {
      if (identical(client@authorization_method, "POST")) {
        err_config(
          "POST authorization requires request_login(); build_auth_url() returns a URL only"
        )
      }
      if (!.is_authenticated_now()) {
        .advance_auth_epoch()
      }
      browser_controller[["with_fresh_token"]](.build_auth_url)
    }

    # Module value helper: request a login redirect.
    # Used by app code in manual login flows when a click or other event should
    # start authentication.
    # @return Invisibly returns `FALSE` only when the request is rejected
    #   because the session is already authenticated.
    values[["request_login"]] <- function() {
      .request_login()
    }

    .reauthorize <- function(scopes = NULL) {
      if (
        !isTRUE(auth_operations[["session_active"]]) ||
          !identical(
            connection_session_root(session),
            connection_session_root(shiny::getDefaultReactiveDomain())
          )
      ) {
        connection_access_error("authorization_unavailable")
      }
      current <- values[["token"]]
      started <- values[["auth_started_at"]]
      target_limits <- token_target_reauthorization_limits(
        client,
        auth_operations[["target_limits"]]
      )
      retained_scopes <- if (
        token_targets_configured(client) &&
          !is.null(target_limits)
      ) {
        token_target_authorization_scopes(
          client,
          target_limits
        )
      } else if (!is.null(current)) {
        authorization_retained_scopes(
          client,
          current,
          auth_operations[["last_authorized_scopes"]] %||%
            current@granted_scopes
        )
      } else {
        auth_operations[["reauth_scopes"]] %||%
          auth_operations[["last_authorized_scopes"]]
      }
      if (!is.null(retained_scopes)) {
        retained_scopes <- authorization_replacement_scopes(
          client,
          retained_scopes
        )
      }
      requested_scopes <- scopes %||% retained_scopes
      if (!length(requested_scopes)) {
        requested_scopes <- NULL
      }
      extra_scopes <- authorization_extra_scope_limit(
        client,
        if (!is.null(current)) {
          authorization_extra_scopes(client, current)
        } else {
          auth_operations[["reauth_extra_scopes"]] %||%
            auth_operations[["last_authorized_extra_scopes"]]
        },
        requested_scopes
      )
      # Epoch resets clear current refresh policy; retain an empty historical
      # bound across failed callbacks and refreshes until explicit logout.
      if (
        !length(extra_scopes) &&
          is.null(auth_operations[["reauth_extra_scopes"]]) &&
          !isTRUE(auth_operations[["last_authorized_scope_narrowed"]])
      ) {
        extra_scopes <- NULL
      }
      force_oidc_reauth <- isTRUE(auth_operations[["force_oidc_reauth"]]) ||
        (!indefinite_session &&
          !is.null(reauth_after_seconds) &&
          length(started) == 1L &&
          is.finite(started) &&
          as.numeric(Sys.time()) >= started + reauth_after_seconds &&
          provider_uses_oidc(client@provider))
      if (is.null(.managed)) {
        preflight_reauthorization(
          client,
          scopes = requested_scopes,
          target_limits = target_limits,
          extra_scopes = extra_scopes,
          max_age = if (force_oidc_reauth) 0 else NULL
        )
      }
      auth_operations[["target_limits"]] <- target_limits
      auth_operations[["reauth_scopes"]] <- requested_scopes
      auth_operations[["reauth_extra_scopes"]] <- extra_scopes
      auth_operations[["no_revoke_before_epoch"]] <- auth_operations[["epoch"]]
      .advance_auth_epoch()
      values[["token"]] <- NULL
      values[["token_stale"]] <- FALSE
      values[["auth_started_at"]] <- NA_real_
      values[["error"]] <- NULL
      values[["error_description"]] <- NULL
      values[["error_uri"]] <- NULL
      auth_operations[["force_oidc_reauth"]] <- force_oidc_reauth
      browser_controller[["clear"]]()
      .request_login()
    }
    values[["reauthorize"]] <- function() .reauthorize()
    values[[".reauthorize"]] <- .reauthorize

    # Internal helper: expose a logout helper that revokes tokens best-effort
    # and clears session state. Used by app code through `values[["logout"]]()`.
    # @param reason Optional logout reason string for audit trails.
    # @return No return value; clears module auth state, rotates the browser
    #   token, and emits logout side effects.
    values[["logout"]] <- function(reason = "manual_logout") {
      auth_operations[["reauth_scopes"]] <- NULL
      auth_operations[["reauth_extra_scopes"]] <- NULL
      auth_operations[["last_authorized_scopes"]] <- NULL
      auth_operations[["last_authorized_extra_scopes"]] <- NULL
      auth_operations[["last_authorized_scope_narrowed"]] <- NULL
      auth_operations[["target_limits"]] <- NULL
      logout_shiny_session <- capture_shiny_session_context(is_async = FALSE)
      logout_async_shiny_session <- if (isTRUE(async)) {
        capture_shiny_session_context(is_async = TRUE)
      } else {
        NULL
      }
      with_trace_id(
        NULL,
        with_otel_span(
          "shinyOAuth.logout",
          {
            # Invalidate local access before attempting provider cleanup.
            tok <- values[["token"]]
            secondary <- values[["targets"]][["tokens"]]
            .advance_auth_epoch()
            auth_operations[["force_oidc_reauth"]] <- FALSE
            values[["token"]] <- NULL
            values[["error"]] <- "logged_out"
            values[["error_description"]] <- NULL
            values[["error_uri"]] <- NULL
            values[["token_stale"]] <- FALSE
            browser_controller[["clear"]]()
            # A later manual login still needs a fresh browser binding.
            browser_controller[["set"]]()
            if (!is.null(tok)) {
              # Async revocation follows module async setting
              use_async_revocation <- isTRUE(async)
              if (token_targets_configured(client)) {
                try(
                  module_revoke_targets(
                    client,
                    tok,
                    secondary,
                    async = use_async_revocation,
                    shiny_session = if (use_async_revocation) {
                      logout_async_shiny_session
                    } else {
                      logout_shiny_session
                    }
                  ),
                  silent = TRUE
                )
              } else {
                try(revoke_token(
                  client,
                  tok,
                  token_kind = "refresh",
                  async = use_async_revocation,
                  shiny_session = if (isTRUE(use_async_revocation)) {
                    logout_async_shiny_session
                  } else {
                    NULL
                  }
                ))
                try(revoke_token(
                  client,
                  tok,
                  token_kind = "access",
                  async = use_async_revocation,
                  shiny_session = if (isTRUE(use_async_revocation)) {
                    logout_async_shiny_session
                  } else {
                    NULL
                  }
                ))
              }
            }

            # Clear token and browser cookie, emit audit trail
            try(
              audit_event(
                "logout",
                context = list(
                  provider = client@provider@name %||% NA_character_,
                  issuer = client@provider@issuer %||% NA_character_,
                  client_id_digest = string_digest(client@client_id),
                  reason = reason
                ),
                shiny_session = logout_shiny_session
              )
            )
          },
          attributes = otel_client_attributes(
            client = client,
            module_id = id,
            phase = "logout"
          ),
          parent = NA
        )
      )
    }

    ## 2.7 Callback handling and auto-redirect ---------------------------------

    callback_config <- list(
      id = id,
      callback_module_id = callback_module_id,
      auto_redirect = auto_redirect,
      async = async,
      managed = .managed,
      tab_title_replacement = tab_title_replacement,
      tab_title_cleaning = tab_title_cleaning
    )
    handlers <- module_callback_handlers(
      client,
      session,
      values,
      callback_config,
      browser_controller,
      auth_operations,
      hooks = list(
        begin = .begin_auth_operation,
        can_apply = .auth_operation_can_apply,
        finish = .finish_auth_operation,
        discard = .revoke_stale_credentials,
        accept = .accept_login_token,
        retain_policy = .retain_reauthorization_policy,
        set_error = .set_error
      )
    )
    .process_query <- module_callback_router(
      client,
      session,
      values,
      callback_config,
      handlers,
      .set_error,
      .request_login,
      form_post_module_registry
    )

    # Handle OAuth flow by listening to clientData[["url_search"]]
    shiny::observeEvent(
      session[["clientData"]][["url_search"]],
      {
        .process_query(
          shiny::isolate(session[["clientData"]][["url_search"]]) %||% "",
          current_uri = shiny::isolate(
            oauth_shiny_session_callback_uri(session)
          ) %||%
            NA_character_
        )
      },
      priority = 100
    )

    # Resume the deferred callback once the JS cookie has populated the input
    shiny::observeEvent(
      values[["browser_token"]],
      {
        pc <- shiny::isolate(values[["pending_callback"]])
        if (
          !is.null(pc) &&
            (!isTRUE(auth_operations[["session_active"]]) ||
              !identical(pc[["auth_epoch"]], auth_operations[["epoch"]]) ||
              !identical(
                pc[["browser_generation"]],
                browser_ack[["generation"]]
              ))
        ) {
          values[["pending_callback"]] <- NULL
          return(invisible(NULL))
        }
        if (!is.null(pc) && browser_controller[["has_token"]]()) {
          values[["pending_callback"]] <- NULL
          pending_type <- pc[["type"]] %||%
            if (!is.null(pc[["normalized_response"]])) {
              "jarm"
            } else if (!is.null(pc[["code"]])) {
              "code"
            } else if (!is.null(pc[["error"]])) {
              "error"
            } else {
              NULL
            }

          if (identical(pending_type, "jarm")) {
            handlers[["resume_jarm"]](
              normalized_response = pc[["normalized_response"]] %||% NULL,
              decrypted_payload = pc[["decrypted_payload"]] %||% NULL,
              phase = "callback_response_resume",
              drop_response = isTRUE(pc[["drop_response"]] %||% FALSE)
            )
          } else if (identical(pending_type, "error")) {
            handlers[["error"]](
              error = pc[["error"]],
              error_description = pc[["error_description"]],
              error_uri = pc[["error_uri"]],
              state = pc[["state"]],
              iss = pc[["iss"]] %||% NULL,
              decrypted_payload = pc[["decrypted_payload"]] %||% NULL,
              state_store_values = pc[["state_store_values"]] %||% NULL
            )
          } else {
            handlers[["code"]](
              pc[["code"]],
              pc[["state"]],
              pc[["iss"]] %||% NULL,
              decrypted_payload = pc[["decrypted_payload"]] %||% NULL,
              state_store_values = pc[["state_store_values"]] %||% NULL,
              drop_response = isTRUE(pc[["drop_response"]] %||% FALSE),
              callback_validated = isTRUE(
                pc[["callback_validated"]] %||% FALSE
              )
            )
          }
        }
      },
      ignoreInit = FALSE
    )

    # If a login was requested while no cookie was present, proceed once it is.
    shiny::observeEvent(
      values[["browser_token"]],
      {
        if (
          isTRUE(allow_skip_browser_token()) &&
            isTRUE(shiny::isolate(values[["pending_login"]])) &&
            browser_controller[["has_token"]]()
        ) {
          # Guard against running during callback processing
          qs <- tryCatch(
            shiny::parseQueryString(
              session[["clientData"]][["url_search"]] %||% ""
            ),
            error = function(...) list()
          )
          if (
            is.null(qs[["code"]]) &&
              is.null(qs[["error"]]) &&
              is.null(shiny::isolate(values[["pending_callback"]])) &&
              !isTRUE(shiny::isolate(values[["auto_redirected"]]))
          ) {
            values[["pending_login"]] <- FALSE
            .initiate_login()
          }
        }
      },
      ignoreInit = FALSE
    )

    # Testing hooks: expose helpers for unit tests
    values[[".process_query"]] <- .process_query
    values[[".strip_oauth_query"]] <- strip_oauth_module_callback_query

    ## 2.8 Shared refresh ownership --------------------------------------------

    # A blocking refresh can finish before the expiry observer gets to run.
    .expire_access_token <- function(tok) {
      secondary <- values[["targets"]][["tokens"]]
      .advance_auth_epoch()
      auth_operations[["force_oidc_reauth"]] <- FALSE
      values[["token"]] <- NULL
      values[["error"]] <- "token_expired"
      .revoke_automatically_retired_credentials(tok, secondary)
      values[["error_description"]] <- "Access token expired"
      try(
        audit_event(
          "session_cleared",
          context = list(
            provider = client@provider@name %||% NA_character_,
            issuer = client@provider@issuer %||% NA_character_,
            client_id_digest = string_digest(client@client_id),
            reason = "token_expired"
          )
        ),
        silent = TRUE
      )
      if (
        isTRUE(auto_redirect) &&
          !isTRUE(values[["reauth_triggered"]])
      ) {
        values[["reauth_triggered"]] <- TRUE
        try(values[["request_login"]]())
      }
    }

    .refresh_current_token <- module_refresh_controller(
      client,
      values,
      auth_operations,
      hooks = list(
        begin = .begin_auth_operation,
        can_apply = .auth_operation_can_apply,
        finish = .finish_auth_operation,
        discard = .revoke_stale_credentials,
        expire = .expire_access_token,
        retire = .revoke_automatically_retired_credentials,
        set_error = .set_error
      ),
      indefinite_session = indefinite_session,
      auto_redirect = auto_redirect,
      refresh_lead_seconds = refresh_lead_seconds,
      reauth_after_seconds = reauth_after_seconds
    )
    if (is.null(.managed)) {
      values[["connection"]] <- module_connection_factory(
        client,
        values,
        session,
        auth_operations,
        authorization_epoch,
        .refresh_current_token,
        async,
        indefinite_session,
        reauth_after_seconds
      )
    }
    if (isTRUE(refresh_proactively)) {
      module_proactive_refresh(
        values,
        session,
        .refresh_current_token,
        auth_operations,
        async,
        refresh_lead_seconds,
        refresh_check_interval
      )
    }

    ## 2.9 Expiry watch --------------------------------------------------------

    # Always-on expiry watcher to clear expired tokens and optionally reauth
    shiny::observe({
      tok <- values[["token"]]

      # default wake
      wake_ms <- refresh_check_interval

      if (!is.null(tok)) {
        now <- as.numeric(Sys.time())

        # Reauth-after window (max session age); ignored when indefinite_session
        if (!isTRUE(indefinite_session) && !is.null(reauth_after_seconds)) {
          started <- tryCatch(
            values[["auth_started_at"]],
            error = function(...) {
              NA_real_
            }
          )
          if (is.finite(started) && !is.na(started)) {
            until_reauth <- reauth_after_seconds - (now - started)
            if (
              is.finite(until_reauth) &&
                !is.na(until_reauth) &&
                until_reauth > 0
            ) {
              wake_ms <- min(
                wake_ms,
                shiny_timer_delay_ms(until_reauth)
              )
            } else if ((now - started) >= reauth_after_seconds) {
              # Default behavior clears token and triggers reauth; skip when indefinite_session
              if (!isTRUE(indefinite_session)) {
                secondary <- values[["targets"]][["tokens"]]
                .advance_auth_epoch()
                auth_operations[["force_oidc_reauth"]] <-
                  provider_uses_oidc(client@provider)
                values[["token"]] <- NULL
                values[["error"]] <- "reauth_required"
                .revoke_automatically_retired_credentials(tok, secondary)
                values[["error_description"]] <- paste0(
                  "Reauthentication required after ",
                  format(
                    reauth_after_seconds,
                    scientific = FALSE,
                    trim = TRUE
                  ),
                  " seconds"
                )
                try(
                  audit_event(
                    "session_cleared",
                    context = list(
                      provider = client@provider@name %||% NA_character_,
                      issuer = client@provider@issuer %||% NA_character_,
                      client_id_digest = string_digest(client@client_id),
                      reason = "reauth_window"
                    )
                  ),
                  silent = TRUE
                )
                if (
                  isTRUE(auto_redirect) &&
                    !isTRUE(values[["reauth_triggered"]])
                ) {
                  values[["reauth_triggered"]] <- TRUE
                  try(values[["request_login"]]())
                }
                # schedule soon to continue flow
                shiny::invalidateLater(250L, session)
                return()
              }
            }
          }
        }

        # Target entries expire separately; the shared authorization remains
        # available for on-demand acquisition until its owner lifetime ends.
        if (token_targets_configured(client)) {
          exp <- tryCatch(tok@expires_at, error = function(...) NA_real_)
          if (is.finite(exp)) {
            if (now >= exp) {
              values[["token_stale"]] <- TRUE
            } else {
              wake_ms <- min(wake_ms, shiny_timer_delay_ms(exp - now))
            }
          }
          shiny::invalidateLater(wake_ms, session)
          return()
        }
        # Standard expiry check; ignored when indefinite_session
        if (!isTRUE(indefinite_session)) {
          exp <- tryCatch(tok@expires_at, error = function(...) NA_real_)
          if (is.finite(exp) && !is.na(exp)) {
            remaining <- exp - now

            # Give any owned refresh bounded time to finish, regardless of how
            # it started. Maximum authentication age was enforced above and
            # cannot be extended by this access-token expiry grace period.
            refresh_grace_seconds <- refresh_lead_seconds + 5
            in_grace_window <- (remaining > -refresh_grace_seconds)

            if (!is.na(remaining) && remaining <= 0) {
              # Skip clearing if a refresh is in progress and we're within grace
              if (isTRUE(values[["refresh_in_progress"]]) && in_grace_window) {
                # Defer: wake soon and check again after refresh completes
                shiny::invalidateLater(500L, session)
                return()
              }
              .expire_access_token(tok)
              shiny::invalidateLater(250L, session)
              return()
            }
            # schedule to wake right at expiry as a safeguard
            wake_ms <- min(wake_ms, shiny_timer_delay_ms(remaining))
          }
        } else {
          # When indefinite_session = TRUE, flag a past-expiry token as stale
          exp <- tryCatch(tok@expires_at, error = function(...) NA_real_)
          if (is.finite(exp) && !is.na(exp)) {
            if (now >= exp) {
              values[["token_stale"]] <- TRUE
            } else {
              wake_ms <- min(
                wake_ms,
                shiny_timer_delay_ms(exp - now, minimum_ms = 1)
              )
            }
          }
        }
      }

      shiny::invalidateLater(wake_ms, session)
    })

    ## 2.10 Return reactive values ---------------------------------------------

    return(values)
  })
}
