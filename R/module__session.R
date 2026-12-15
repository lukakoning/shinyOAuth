# 1 Ending a session -----------------------------------------------------------

#' Release session credentials on disconnect
#'
#' Capture the session context while the connection is open. Invalidate local
#' access before attempting revocation.
#'
#' @param client Client for the session.
#' @param session Shiny session.
#' @param values Reactive session state.
#' @param lifecycle Authorization lifecycle for the session.
#' @param id Module identifier.
#' @param async Whether to use asynchronous revocation.
#' @param revoke_on_session_end Whether session end should revoke credentials.
#' @return The registration returned by Shiny.
#' @keywords internal
#' @noRd
register_module_session_end <- function(
  client,
  session,
  values,
  lifecycle,
  id,
  async,
  revoke_on_session_end
) {
  captured_session_end_context <- capture_shiny_session_context(
    is_async = FALSE
  )
  captured_session_end_async_context <- capture_shiny_session_context(
    is_async = TRUE
  )

  session[["onSessionEnded"]](function() {
    secondary <- shiny::isolate(values[["targets"]][["tokens"]])
    tok <- shiny::isolate(values[["token"]])
    lifecycle[["operations"]][["session_active"]] <- FALSE
    lifecycle[["advance"]]()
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

    if (!revoke_on_session_end || is.null(tok)) {
      return(invisible(NULL))
    }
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
          revoke_module_session(
            client,
            tok,
            secondary,
            async,
            if (async) {
              captured_session_end_async_context
            } else {
              captured_session_end_context
            }
          )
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
  })
}

#' Revoke a session on logout or disconnect
#'
#' Use the target bundle when configured. Otherwise try refresh and access token
#' revocation independently in that order.
#'
#' @param client Client for the session.
#' @param token Current primary token.
#' @param secondary Other target tokens.
#' @param async_mode Whether revocation runs asynchronously.
#' @param shiny_session Captured session context for the revocation.
#' @return No return value.
#' @keywords internal
#' @noRd
revoke_module_session <- function(
  client,
  token,
  secondary,
  async_mode,
  shiny_session
) {
  if (token_targets_configured(client)) {
    try(
      module_revoke_targets(
        client,
        token,
        secondary,
        async = async_mode,
        shiny_session = shiny_session
      ),
      silent = TRUE
    )
  } else {
    for (kind in c("refresh", "access")) {
      try(revoke_token(
        client,
        token,
        token_kind = kind,
        async = async_mode,
        shiny_session = shiny_session
      ))
    }
  }
  invisible(NULL)
}
