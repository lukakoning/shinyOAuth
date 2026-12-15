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
#' @param session_policy Validated session lifetime and refresh settings.
#' @return The Shiny observer.
#' @keywords internal
#' @noRd
observe_module_expiry <- function(
  client,
  session,
  values,
  expire,
  session_policy
) {
  indefinite_session <- session_policy[["indefinite_session"]]
  reauth_after_seconds <- session_policy[["reauth_after_seconds"]]
  refresh_lead_seconds <- session_policy[["refresh_lead_seconds"]]
  refresh_check_interval <- session_policy[["refresh_check_interval"]]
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


# 2 Publishing authentication state --------------------------------------------

#' Publish authentication status and track stale tokens
#'
#' Keep the reactive status up to date at expiry boundaries. A redirect needs an
#' immediate check even before the next reactive flush.
#'
#' @param client Client for the session.
#' @param session Shiny session.
#' @param values Reactive session state.
#' @param auth_operations Session operation and ownership records.
#' @param session_policy Validated session lifetime and refresh settings.
#' @return A function that checks authentication immediately.
#' @keywords internal
#' @noRd
observe_module_authentication <- function(
  client,
  session,
  values,
  auth_operations,
  session_policy
) {
  indefinite_session <- session_policy[["indefinite_session"]]
  reauth_after_seconds <- session_policy[["reauth_after_seconds"]]
  # Redirect decisions must see a refresh failure before the observer flushes.
  authenticated_until <- function() {
    tok <- values[["token"]]
    if (
      is.null(tok) ||
        (!indefinite_session &&
          (!is.null(values[["error"]]) ||
            !is.null(values[["error_description"]])))
    ) {
      return(-Inf)
    }
    module_session_deadlines(
      tok,
      values[["auth_started_at"]],
      indefinite_session,
      reauth_after_seconds,
      token_targets_configured(client)
    )[["authenticated"]]
  }

  # Publish a plain logical and report changes only.
  previous_authenticated <- FALSE
  shiny::observe({
    # Retain dependencies even when a missing token short-circuits the check.
    values[["token"]]
    values[["error"]]
    values[["error_description"]]
    values[["browser_token"]]
    deadline <- authenticated_until()
    now <- as.numeric(Sys.time())
    new_authenticated <- now < deadline
    if (new_authenticated && is.finite(deadline)) {
      shiny::invalidateLater(
        shiny_timer_delay_ms(deadline - now, buffer_seconds = 0.05),
        session
      )
    }

    # Emit audit event if authenticated state changed
    if (!identical(new_authenticated, previous_authenticated)) {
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
            previous_authenticated = previous_authenticated,
            reason = reason
          )
        ),
        silent = TRUE
      )
      previous_authenticated <<- new_authenticated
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

  function() as.numeric(Sys.time()) < authenticated_until()
}
