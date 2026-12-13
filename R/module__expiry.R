# 1 Access token and authentication deadlines ----------------------------------

#' Schedule access token and session expiry
#'
#' Check maximum authentication age first. A pending refresh can extend the
#' access token grace period only within that window.
#'
#' @param client The [OAuthClient] for this login.
#' @param session The Shiny module session.
#' @param values Reactive login state.
#' @param expire Retire a token or require a new interactive login.
#' @param indefinite_session Whether to retain an expired authorization.
#' @param reauth_after_seconds Maximum authentication age or NULL.
#' @param refresh_lead_seconds Lead time for a pending refresh.
#' @param refresh_check_interval Maximum interval between checks in
#'   milliseconds.
#' @return The Shiny observer.
#' @keywords internal
#' @noRd
observe_module_expiry <- function(
  client,
  session,
  values,
  expire,
  indefinite_session,
  reauth_after_seconds,
  refresh_lead_seconds,
  refresh_check_interval
) {
  shiny::observe({
    tok <- values[["token"]]
    wake_ms <- refresh_check_interval
    if (is.null(tok)) {
      shiny::invalidateLater(wake_ms, session)
      return()
    }

    now <- as.numeric(Sys.time())
    targeted <- token_targets_configured(client)
    deadlines <- module_session_deadlines(
      tok,
      values[["auth_started_at"]],
      indefinite_session,
      reauth_after_seconds,
      targeted
    )
    until_reauth <- deadlines[["reauth"]] - now
    if (until_reauth <= 0) {
      expire(tok, reauth_after_seconds)
      shiny::invalidateLater(250L, session)
      return()
    }
    if (is.finite(until_reauth)) {
      wake_ms <- min(wake_ms, shiny_timer_delay_ms(until_reauth))
    }

    expires_at <- deadlines[["token"]]
    if (is.finite(expires_at)) {
      remaining <- expires_at - now
      if (remaining > 0) {
        minimum_ms <- if (indefinite_session && !targeted) 1 else 100
        wake_ms <- min(
          wake_ms,
          shiny_timer_delay_ms(remaining, minimum_ms = minimum_ms)
        )
      } else if (targeted || indefinite_session) {
        values[["token_stale"]] <- TRUE
      } else if (
        isTRUE(values[["refresh_in_progress"]]) &&
          now < module_refresh_deadline(expires_at, refresh_lead_seconds)
      ) {
        wake_ms <- 500L
      } else {
        expire(tok)
        wake_ms <- 250L
      }
    }
    shiny::invalidateLater(wake_ms, session)
  })
}

#' Bound the wait for an in-flight refresh
#'
#' Use the same grace deadline when scheduling expiry and when a refresh
#' completes.
#'
#' @param expires_at Primary token expiry in Unix seconds.
#' @param refresh_lead_seconds Lead time configured for this module.
#' @return The deadline in Unix seconds.
#' @keywords internal
#' @noRd
module_refresh_deadline <- function(expires_at, refresh_lead_seconds) {
  expires_at + refresh_lead_seconds + 5
}

#' Determine when interactive login is required
#'
#' Use an unlimited lifetime when no age limit or start time is available.
#'
#' @param started Last interactive login time in Unix seconds.
#' @param indefinite_session Whether the session can outlive interactive login.
#' @param reauth_after_seconds Maximum login age or NULL.
#' @return The deadline in Unix seconds, or Inf.
#' @keywords internal
#' @noRd
module_reauth_deadline <- function(
  started,
  indefinite_session,
  reauth_after_seconds
) {
  if (
    indefinite_session ||
      is.null(reauth_after_seconds) ||
      length(started) != 1L ||
      !is.finite(started)
  ) {
    return(Inf)
  }
  started + reauth_after_seconds
}

#' Separate session lifetime from access token lifetime
#'
#' The primary token may become stale while a targeted or indefinite session
#' stays authenticated. Refresh grace delays cleanup only.
#'
#' @param token The current token, or NULL.
#' @param started Interactive login time in Unix seconds.
#' @param indefinite_session Whether to retain the session after expiry.
#' @param reauth_after_seconds Maximum login age or NULL.
#' @param targeted Whether the session has independently expiring target tokens.
#' @return Token expiry, interactive login expiry and the authentication
#'   deadline in Unix seconds.
#' @keywords internal
#' @noRd
module_session_deadlines <- function(
  token,
  started,
  indefinite_session,
  reauth_after_seconds,
  targeted
) {
  reauth <- module_reauth_deadline(
    started,
    indefinite_session,
    reauth_after_seconds
  )
  expiry <- tryCatch(token@expires_at, error = function(...) NA_real_)
  if (length(expiry) != 1L || !is.finite(expiry)) {
    expiry <- Inf
  }
  list(
    token = expiry,
    reauth = reauth,
    authenticated = if (indefinite_session || targeted) {
      reauth
    } else {
      min(reauth, expiry)
    }
  )
}
