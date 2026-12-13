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
    if (!indefinite_session && !is.null(reauth_after_seconds)) {
      started <- tryCatch(values[["auth_started_at"]], error = function(...) {
        NA_real_
      })
      if (is.finite(started)) {
        until_reauth <- reauth_after_seconds - (now - started)
        if (is.finite(until_reauth) && until_reauth > 0) {
          wake_ms <- min(wake_ms, shiny_timer_delay_ms(until_reauth))
        } else if ((now - started) >= reauth_after_seconds) {
          expire(tok, reauth_after_seconds)
          shiny::invalidateLater(250L, session)
          return()
        }
      }
    }

    # Target entries expire independently. Their shared authorization and an
    # indefinite session can still acquire tokens after primary token expiry.
    targeted <- token_targets_configured(client)
    expires_at <- tryCatch(tok@expires_at, error = function(...) NA_real_)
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
