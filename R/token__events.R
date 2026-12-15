# 1 Revocation audit and tracing -----------------------------------------------

#' Emit a token revocation audit event
#'
#' Used by [revoke_token()] whenever a revocation attempt reaches a final
#' result. The audit event intentionally records only safe identifiers and the
#' normalized result status, not token values.
#'
#' @param oauth_client [OAuthClient] associated with the token operation.
#' @param which Token kind that was revoked: `"access"` or `"refresh"`.
#' @param result Revocation result list with `supported`, `revoked`, and
#'   `status` fields.
#' @param shiny_session Optional Shiny session context to attach to the audit
#'   event.
#' @return Invisibly returns `NULL`.
#'
#' @keywords internal
#' @noRd
emit_token_revocation_audit <- function(
  oauth_client,
  which,
  result,
  shiny_session = NULL
) {
  try(
    audit_event(
      "token_revocation",
      context = list(
        provider = oauth_client@provider@name %||% NA_character_,
        issuer = oauth_client@provider@issuer %||% NA_character_,
        client_id_digest = string_digest(oauth_client@client_id),
        which = which,
        supported = isTRUE(result[["supported"]]),
        revoked = result[["revoked"]] %||% NA,
        status = result[["status"]] %||% NA_character_
      ),
      shiny_session = shiny_session
    ),
    silent = TRUE
  )

  invisible(NULL)
}

#' Annotate a span with a revocation result
#'
#' Used by [revoke_token()] immediately before returning its normalized result.
#' This keeps every exit path tagged consistently in OpenTelemetry.
#'
#' @param which Token kind that was revoked: `"access"` or `"refresh"`.
#' @param result Revocation result list with `supported`, `revoked`, and
#'   `status` fields.
#' @return The same `result` list, unchanged.
#'
#' @keywords internal
#' @noRd
annotate_token_revocation_span_result <- function(which, result) {
  otel_record_token_operation_result(result)
  revoked <- result[["revoked"]] %||% NA
  otel_set_span_attributes(
    attributes = compact_list(list(
      oauth.supported = isTRUE(result[["supported"]]),
      oauth.revoked = if (length(revoked) == 1L && !is.na(revoked)) {
        isTRUE(revoked)
      } else {
        NULL
      },
      oauth.status = result[["status"]] %||% NULL
    ))
  )
  result
}


# 2 Introspection audit and tracing --------------------------------------------

#' Emit a token introspection audit event
#'
#' Used by [introspect_token()] whenever introspection reaches a final result.
#' The audit event records digests of selected identifiers from the
#' introspection body, never the raw token or full provider response.
#'
#' @param oauth_client [OAuthClient] associated with the token operation.
#' @param which Token kind that was introspected: `"access"` or `"refresh"`.
#' @param result Introspection result list with `supported`, `active`, `raw`,
#'   and `status` fields.
#' @param shiny_session Optional Shiny session context to attach to the audit
#'   event.
#' @return Invisibly returns `NULL`.
#'
#' @keywords internal
#' @noRd
emit_token_introspection_audit <- function(
  oauth_client,
  which,
  result,
  shiny_session = NULL
) {
  raw <- result[["raw"]] %||% NULL
  if (!is.list(raw)) {
    raw <- NULL
  }

  sub_digest <- NA_character_
  if (
    !is.null(raw) &&
      is_valid_string(raw[["sub"]] %||% NA_character_)
  ) {
    sub_digest <- string_digest(as.character(raw[["sub"]])[1])
  }
  introspected_client_id_digest <- NA_character_
  if (
    !is.null(raw) &&
      is_valid_string(raw[["client_id"]] %||% NA_character_)
  ) {
    introspected_client_id_digest <- string_digest(as.character(
      raw[["client_id"]]
    )[1])
  }
  scope_digest <- NA_character_
  if (
    !is.null(raw) &&
      !is.null(raw[["scope"]]) &&
      is_valid_string(as.character(raw[["scope"]])[1])
  ) {
    scope_digest <- string_digest(as.character(raw[["scope"]])[1])
  }

  active <- result[["active"]] %||% NA
  try(
    audit_event(
      "token_introspection",
      context = list(
        provider = oauth_client@provider@name %||% NA_character_,
        issuer = oauth_client@provider@issuer %||% NA_character_,
        client_id_digest = string_digest(oauth_client@client_id),
        which = which,
        supported = isTRUE(result[["supported"]]),
        active = if (length(active) == 1L && is.na(active)) {
          NA
        } else {
          isTRUE(active)
        },
        status = result[["status"]] %||% NA_character_,
        sub_digest = sub_digest,
        introspected_client_id_digest = introspected_client_id_digest,
        scope_digest = scope_digest
      ),
      shiny_session = shiny_session
    ),
    silent = TRUE
  )

  invisible(NULL)
}

#' Annotate a span with an introspection result
#'
#' Used by [introspect_token()] immediately before returning its normalized
#' result. This keeps every success, fallback, and unsupported path tagged
#' consistently in OpenTelemetry.
#'
#' @param which Token kind that was introspected: `"access"` or `"refresh"`.
#' @param result Introspection result list with `supported`, `active`, `raw`,
#'   and `status` fields.
#' @return The same `result` list, unchanged.
#'
#' @keywords internal
#' @noRd
annotate_token_introspection_span_result <- function(which, result) {
  otel_record_token_operation_result(result)
  active <- result[["active"]] %||% NA
  otel_set_span_attributes(
    attributes = compact_list(list(
      oauth.supported = isTRUE(result[["supported"]]),
      oauth.active = if (length(active) == 1L && !is.na(active)) {
        isTRUE(active)
      } else {
        NULL
      },
      oauth.status = result[["status"]] %||% NULL
    ))
  )
  result
}
