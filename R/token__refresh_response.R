# 1 Parse the refresh response -------------------------------------------------

#' Read the new credentials and record rotation
#'
#' Classify the response before later validation can reject a replacement.
#' Preserve usable credentials for cleanup only when the owner requested it.
#'
#' @param oauth_client Client that submitted the grant.
#' @param token Token set being renewed.
#' @param resp Token endpoint response.
#' @param requested_scopes Scopes sent with the grant.
#' @param target_request Selected resource, if any.
#' @param outcome Tracks possible credential consumption and credentials held
#'   for cleanup.
#' @param capture_rejected Whether the owner can retire credentials rejected
#'   during validation.
#' @return Token fields for verification and the provider-specific fields.
#' @keywords internal
#' @noRd
parse_refresh_response <- function(
  oauth_client,
  token,
  resp,
  requested_scopes,
  target_request,
  outcome,
  capture_rejected
) {
  check_refresh_status(oauth_client, resp, target_request, outcome)
  tok <- parse_token_response(
    resp,
    allow_empty_scope = client_uses_smart_scopes(oauth_client) ||
      length(
        requested_scopes %||% effective_client_scopes(oauth_client)
      ) ==
        0L
  )
  # A malformed success cannot tell us whether rotation occurred.
  if (
    "refresh_token" %in%
      names(tok) &&
      !is_valid_string(tok[["refresh_token"]])
  ) {
    err_parse("Replacement refresh_token must be a non-empty string")
  }
  tok[["scope"]] <- normalize_provider_response_scope(
    oauth_client@provider,
    tok[["scope"]]
  )
  extra_fields <- token_response_extra_fields(tok)
  outcome[["value"]] <- if (
    is_valid_string(tok[["refresh_token"]]) &&
      !identical(tok[["refresh_token"]], token@refresh_token)
  ) {
    "consumed"
  } else {
    "not_consumed"
  }
  if (
    isTRUE(capture_rejected) &&
      is_valid_access_token(tok[["access_token"]])
  ) {
    # Retain usable credentials before lifetime, type, identity or scope
    # validation can reject a response that has already rotated the grant.
    cleanup_refresh <- tok[["refresh_token"]] %||% token@refresh_token
    outcome[["rejected_token"]] <- OAuthToken(
      access_token = tok[["access_token"]],
      refresh_token = if (is_valid_string(cleanup_refresh)) {
        cleanup_refresh
      } else {
        NA_character_
      },
      cnf = token@cnf
    )
  }
  tok <- normalize_token_response_lifetime(oauth_client, tok)
  context <- list(phase = "refresh_token")
  validate_response_lifetime(
    tok[["expires_in"]],
    "refresh_token",
    context
  )
  validate_response_access_token(tok[["access_token"]], context)
  tok <- apply_missing_token_type_policy(oauth_client, tok)
  verify_token_type_allowlist(oauth_client, tok)

  token_set <- list(
    access_token = tok[["access_token"]],
    token_type = tok[["token_type"]],
    refresh_token = tok[["refresh_token"]],
    id_token = tok[["id_token"]],
    cnf = tok[["cnf"]],
    userinfo = NULL,
    expires_in = tok[["expires_in"]],
    scope = tok[["scope"]]
  )
  token_set <- c(
    token_set,
    tok[intersect("authorization_details", names(tok))]
  )

  list(token_set = token_set, extra_fields = extra_fields)
}

#' Classify a refresh response before reading its body
#'
#' A provider denial can clarify whether the old refresh credential remains
#' usable. Keep the uncertain outcome for unexpected status codes.
#'
#' @param oauth_client Client that submitted the grant.
#' @param resp Token endpoint response.
#' @param target_request Selected resource, if any.
#' @param outcome Tracks possible credential consumption and credentials held
#'   for cleanup.
#' @return Invisible NULL on HTTP 200.
#' @keywords internal
#' @noRd
check_refresh_status <- function(oauth_client, resp, target_request, outcome) {
  if (httr2::resp_is_error(resp)) {
    tryCatch(
      err_http(
        c("x" = "Token refresh failed"),
        resp,
        context = list(phase = "refresh_token")
      ),
      error = function(e) {
        outcome[["value"]] <- refresh_error_outcome(
          e[["oauth_error"]],
          nonce_challenge = client_has_dpop(oauth_client) &&
            resp_is_dpop_nonce_challenge(resp),
          microsoft_target = !is.null(target_request) &&
            identical(
              oauth_client@provider@token_target_mode,
              "microsoft"
            )
        )
        stop(e)
      }
    )
  }

  if (httr2::resp_status(resp) != 200L) {
    # An unexpected status cannot establish whether a rotating renewal
    # credential was consumed; retain the conservative outcome.
    err_http(
      "Token refresh failed: successful token responses require HTTP 200",
      resp,
      context = list(phase = "refresh_token")
    )
  }

  invisible(NULL)
}
