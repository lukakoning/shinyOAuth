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


# 2 Verify the replacement grant -----------------------------------------------

#' Verify the replacement grant against the original login
#'
#' Check the resource and scope limits before verifying the returned tokens.
#' Keep the resolved request scopes for the subsequent introspection check.
#'
#' @param oauth_client Client that owns this grant.
#' @param token Current token set.
#' @param token_set Parsed fields from the response.
#' @param policy Validated resource, scope and introspection settings.
#' @param requested_scopes Scopes sent with the grant.
#' @param original_id_token Identity established at the initial login.
#' @param token_request_started_at Request start time in seconds since the Unix
#'   epoch.
#' @param shiny_session Optional session context for tracing.
#' @return The verified fields and the effective requested scopes.
#' @keywords internal
#' @noRd
verify_refresh_grant <- function(
  oauth_client,
  token,
  token_set,
  policy,
  requested_scopes,
  original_id_token,
  token_request_started_at,
  shiny_session
) {
  scope_request <- policy[["scope_request"]]
  target_request <- policy[["target_request"]]
  effective_introspect <- policy[["introspect"]]
  token_set <- token_target_response(
    oauth_client,
    token_set,
    target_request
  )
  if (!is.null(target_request)) {
    validate_token_target_grant(
      oauth_client,
      normalize_scope_tokens(
        token_set[["scope"]] %||% requested_scopes
      ),
      target_request
    )
  }
  if (!is.null(scope_request)) {
    # RFC 6749 permits omission only when the response matches the
    # current request. Preserve the unverified evidence flag; SMART
    # still requires an explicit response scope.
    grant <- resolve_granted_scope_state(
      smart_response_scope(oauth_client, token_set),
      scope_request[["scopes"]],
      is_refresh = TRUE,
      previous_granted_scopes = scope_request[["scopes"]],
      smart = client_uses_smart_scopes(oauth_client)
    )
    validate_refresh_scope_grant(
      oauth_client,
      grant[["granted_scopes"]],
      scope_request
    )
  }
  defer_certificate_binding <- isTRUE(effective_introspect) &&
    client_requires_observed_mtls_cnf(oauth_client) &&
    !is_valid_string(
      token_cnf_x5t_s256(
        access_token = token_set[["access_token"]],
        cnf = token_set[["cnf"]]
      )
    )
  if (!is.null(target_request)) {
    requested_scopes <- token_target_verification_scopes(
      oauth_client,
      target_request,
      token_set
    )
  }
  # Explicit OIDC refresh consent is not an access-token permission.
  # Preserve ordinary scope inheritance when the response omits scope.
  token_set <- verify_token_set(
    oauth_client,
    token_set = token_set,
    nonce = NULL,
    is_refresh = TRUE,
    original_id_token = original_id_token,
    refresh_request_started_at = token_request_started_at,
    requested_scopes = requested_scopes,
    prior_granted_scopes = requested_scopes %||% token@granted_scopes,
    shiny_session = shiny_session,
    defer_certificate_binding = defer_certificate_binding,
    introspection_pending = isTRUE(effective_introspect)
  )
  list(token_set = token_set, requested_scopes = requested_scopes)
}

#' Construct a candidate token after refresh
#'
#' Measure expiration from the start of the request. Carry forward the old
#' refresh credential and ID token when the provider omits them.
#'
#' @param oauth_client Client that owns this grant.
#' @param token Current token set.
#' @param token_set Verified fields from the response.
#' @param original_id_token Identity established at the initial login.
#' @param token_request_started_at Request start time in seconds since the Unix
#'   epoch.
#' @param extra_fields Additional provider fields from the refresh response.
#' @return An OAuthToken awaiting final acceptance checks.
#' @keywords internal
#' @noRd
build_refreshed_token <- function(
  oauth_client,
  token,
  token_set,
  original_id_token,
  token_request_started_at,
  extra_fields
) {
  effective_token_type <- resolve_effective_access_token_type(
    oauth_client,
    token_set = token_set
  )

  expires_at <- if (
    is.numeric(token_set[["expires_in"]]) &&
      is.finite(token_set[["expires_in"]])
  ) {
    token_request_started_at +
      as.numeric(token_set[["expires_in"]])
  } else {
    resolve_missing_expires_in(
      phase = "refresh_token",
      now = token_request_started_at
    )
  }

  has_new_id <- is_valid_string(token_set[["id_token"]])
  refreshed_id_token <- if (has_new_id) {
    token_set[["id_token"]]
  } else {
    token@id_token
  }
  refreshed_id_token_validated <- if (has_new_id) {
    isTRUE(token_set[[".id_token_validated"]])
  } else {
    isTRUE(token@id_token_validated)
  }
  refreshed_cnf <- resolve_refresh_token_cnf(
    cnf = token_set[["cnf"]],
    access_token = token_set[["access_token"]]
  )

  OAuthToken(
    access_token = token_set[["access_token"]],
    token_type = effective_token_type,
    refresh_token = token_set[["refresh_token"]] %||%
      token@refresh_token,
    expires_at = expires_at,
    id_token = refreshed_id_token %||% NA_character_,
    original_id_token = original_id_token,
    id_token_validated = refreshed_id_token_validated,
    userinfo = token@userinfo %||% list(),
    cnf = refreshed_cnf,
    granted_scopes = token_set[["granted_scopes"]] %||%
      character(0),
    granted_scopes_verified = isTRUE(
      token_set[["granted_scopes_verified"]]
    ),
    extra_fields = extra_fields,
    initial_extra_fields = token@initial_extra_fields,
    original_granted_scopes = token@original_granted_scopes
  )
}
