# 1 Login preparation and redirection ------------------------------------------

#' Prepare and start a browser login
#'
#' Prepare requests under the current operation owner. If work finishes
#' asynchronously, check that the owner, browser and managed transaction are
#' still current before publishing the redirect.
#'
#' @param client The [OAuthClient] for this login.
#' @param session The Shiny module session.
#' @param values Reactive login state.
#' @param browser_controller Browser binding controller.
#' @param lifecycle Authorization ownership and error transitions.
#' @param is_authenticated Read the current authentication status.
#' @param config Module, request, managed login and expiry settings.
#' @return Functions to build, initiate, request or replace a login.
#' @keywords internal
#' @noRd
module_login_controller <- function(
  client,
  session,
  values,
  browser_controller,
  lifecycle,
  is_authenticated,
  config
) {
  id <- config[["id"]]
  async <- config[["async"]]
  .managed <- config[["managed"]]
  request_uri_base_url <- config[["request_uri_base_url"]]
  indefinite_session <- config[["indefinite_session"]]
  reauth_after_seconds <- config[["reauth_after_seconds"]]
  auth_operations <- lifecycle[["operations"]]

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
    if (is_authenticated()) {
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
        lifecycle[["set_error"]]("auth_url_error", e, phase = "build_auth_url")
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
        lifecycle[["set_error"]]("auth_url_error", e, phase = "build_auth_url")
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
          lifecycle[["set_error"]](
            "auth_url_error",
            e,
            phase = "build_auth_url"
          )
          NA_character_
        }
      ))
    }

    operation <- lifecycle[["begin"]](
      "authorization",
      source_token = values[["token"]],
      new_epoch = TRUE
    )
    browser <- values[["browser_token"]]
    fail <- function(e) {
      cleanup()
      if (lifecycle[["can_apply"]](operation, "authorization")) {
        lifecycle[["set_error"]]("auth_url_error", e, phase = "build_auth_url")
        lifecycle[["finish"]](operation, "authorization")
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
              !lifecycle[["can_apply"]](operation, "authorization") ||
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
            lifecycle[["finish"]](operation, "authorization")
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
          is_authenticated()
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
    if (is_authenticated()) {
      .warn_about_authenticated_login_request("request_login")
      return(invisible(FALSE))
    }

    lifecycle[["advance"]]()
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
    lifecycle[["advance"]]()
    values[["token"]] <- NULL
    values[["token_stale"]] <- FALSE
    values[["auth_started_at"]] <- NA_real_
    lifecycle[["set_error"]](NULL)
    auth_operations[["force_oidc_reauth"]] <- force_oidc_reauth
    browser_controller[["clear"]]()
    .request_login()
  }

  list(
    build = .build_auth_url,
    initiate = .initiate_login,
    request = .request_login,
    reauthorize = .reauthorize
  )
}
