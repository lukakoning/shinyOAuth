#' Prepare the refresh for an existing authorization
#'
#' Resolve the token and permission limits before either controller claims a
#' refresh or sends a request. The caller retains the original explicit
#' scopes separately for the next authorization.
#'
#' @param record Current client, primary token, target bundle and retained
#'   scope history.
#' @param target Resolved target name or NULL for an ordinary authorization.
#' @param scopes Explicitly requested scopes or NULL to follow the retained
#'   grant.
#' @return The source token, effective scopes and mutually exclusive target
#'   and scope requests.
#' @keywords internal
#' @noRd
prepare_connection_refresh <- function(record, target, scopes) {
  client <- record[["client"]]
  token <- record[["token"]]
  target_request <- NULL
  scope_request <- NULL

  if (!is.null(target)) {
    target_request <- token_target_refresh_request(
      client,
      target,
      record[["targets"]][["limits"]],
      scopes
    )
    token <- token_target_refresh_source(record, target_request)
  } else {
    authorized <- record[["authorization_scopes"]]
    extra <- NULL
    if (is.null(scopes)) {
      policy <- automatic_refresh_policy(
        client,
        token,
        isTRUE(record[["refresh_scope_narrowed"]]),
        authorized
      )
      scopes <- policy[["scopes"]]
      extra <- policy[["extra"]]
    }
    if (!is.null(scopes)) {
      scope_request <- refresh_scope_request(
        client,
        token,
        scopes,
        accepted_extra_scopes = extra,
        refresh_consent = authorization_refresh_consent(client, authorized)
      )
    }
  }

  list(
    source = token,
    scopes = scopes,
    target_request = target_request,
    scope_request = scope_request
  )
}

#' Check whether a caller can share a pending refresh
#'
#' Callers requesting explicit scopes must wait for a matching request. A caller
#' following the current grant may share any refresh of the same target.
#'
#' @param flight Pending refresh with its target and effective scopes.
#' @param target Resolved target name, or NULL for an ordinary request.
#' @param scopes Requested scopes, or NULL to follow the current grant.
#' @return Whether the pending refresh matches this request.
#' @keywords internal
#' @noRd
refresh_matches_request <- function(flight, target, scopes) {
  identical(target, flight[["target"]]) &&
    (is.null(scopes) || identical(scopes, flight[["scopes"]]))
}

# Explicit managed refresh requests use the target's existing scope evaluator.
# The request is bounded plain data so the same policy can run in async workers.
authorization_scopes_bounded <- function(scopes, client = NULL) {
  scopes <- normalize_scope_tokens(scopes)
  if (!is.null(client) && client_uses_smart_scopes(client)) {
    return(
      length(scopes) <= 256L && sum(nchar(scopes, type = "bytes")) <= 65536L
    )
  }
  length(scopes) <= 128L && sum(nchar(scopes, type = "bytes")) <= 8192L
}

#' Check whether SMART negotiated offline renewal for an online request
#' @param client OAuth client.
#' @param token Current access grant.
#' @return Whether this grant may renew with offline access.
#' @keywords internal
#' @noRd
smart_negotiated_offline <- function(client, token) {
  client_uses_smart(client) &&
    identical(client@smart[["online_access_policy"]], "allow_offline") &&
    "online_access" %in% effective_client_scopes(client) &&
    "offline_access" %in% token@granted_scopes
}

# Consent to issue a refresh token is an authorization request property. OIDC
# providers need not repeat offline_access in the access token's scope evidence.
# Pass the previous policy on automatic refresh, or the explicit scope request
# when narrowing, so a deliberately removed consent is never restored.
authorization_retained_scopes <- function(client, token, requested) {
  # A replacement login must request the configured persistence permission.
  if (smart_negotiated_offline(client, token)) {
    requested <- normalize_scope_tokens(requested)
    requested[requested == "offline_access"] <- "online_access"
  }
  retained <- if (client_uses_smart_scopes(client)) {
    smart_authorization_retained_scopes(client, token@granted_scopes, requested)
  } else {
    setdiff(token@granted_scopes, authorization_extra_scopes(client, token))
  }
  # Standalone launch context is requested on the next authorization, not
  # established by access-token scope evidence. Automatic refresh carries this
  # policy forward; an explicit scope list replaces optional context requests.
  context <- if (
    client_uses_smart(client) &&
      identical(client@smart[["launch"]], "standalone")
  ) {
    intersect(
      normalize_scope_tokens(requested),
      intersect(client@scopes, c("launch/patient", "launch/encounter"))
    )
  } else {
    character()
  }
  union(
    retained,
    union(authorization_refresh_consent(client, requested), context)
  )
}

# Even on the first ordinary refresh, provider-added permissions are evidence
# only. If all scopes are provider defaults, omit scope and bound the response
# by that evidence, just as on a replacement login.
automatic_refresh_policy <- function(client, token, narrowed, requested) {
  smart <- client_uses_smart_scopes(client)
  if (smart && !narrowed) {
    return(NULL)
  }
  extra <- authorization_extra_scopes(client, token)
  if (!narrowed && !length(extra)) {
    return(NULL)
  }
  scopes <- if (smart) {
    smart_automatic_refresh_scopes(client, token, requested)
  } else {
    setdiff(token@granted_scopes, extra)
  }
  list(scopes = scopes, extra = extra)
}

# Launch hints retained for a future login need not be in the actual grant.
# Only send one on refresh if the provider included it in its scope evidence.
smart_automatic_refresh_scopes <- function(client, token, requested) {
  retained <- authorization_retained_scopes(client, token, requested)
  if (smart_negotiated_offline(client, token)) {
    retained[retained == "online_access"] <- "offline_access"
  }
  hints <- c("launch/patient", "launch/encounter")
  setdiff(retained, setdiff(hints, token@granted_scopes))
}

# Only authenticated authorization history can supply consent omitted from an
# ordinary OIDC access token. It is never evidence of an API permission.
authorization_refresh_consent <- function(client, scopes) {
  if (
    !provider_uses_oidc(client@provider) ||
      client_uses_smart(client) ||
      token_targets_configured(client)
  ) {
    return(character())
  }
  intersect(as_scope_tokens(scopes), "offline_access")
}

# Ordinary OAuth accepts provider evidence beyond the configured permissions.
# Keep it as evidence, never as an outgoing request or an operation permission.
# SMART evidence is compared semantically and never sent as an extra request.
authorization_extra_scopes <- function(client, token) {
  if (token_targets_configured(client)) {
    return(character())
  }
  if (client_uses_smart_scopes(client)) {
    if (
      connection_scope_covered(
        client,
        token@granted_scopes,
        effective_client_scopes(client)
      )
    ) {
      return(character())
    }
    return(Filter(
      function(scope) {
        !connection_scope_covered(
          client,
          scope,
          effective_client_scopes(client)
        )
      },
      token@granted_scopes
    ))
  }
  setdiff(token@granted_scopes, effective_client_scopes(client))
}

authorization_extra_scope_limit <- function(client, scopes, requested) {
  if (is.null(scopes)) {
    return(character())
  }
  validate_scopes(scopes)
  scopes <- normalize_scope_tokens(scopes)
  if (
    (length(scopes) &&
      token_targets_configured(client)) ||
      (!client_uses_smart_scopes(client) &&
        length(intersect(scopes, effective_client_scopes(client)))) ||
      !(if (client_uses_smart_scopes(client)) {
        authorization_scopes_bounded(requested, client) &&
          authorization_scopes_bounded(scopes, client) &&
          sum(nchar(c(requested, scopes), type = "bytes")) <= 65536L
      } else {
        authorization_scopes_bounded(c(requested, scopes))
      })
  ) {
    err_input("Invalid previously accepted extra scope limit")
  }
  scopes
}

#' Derive the permission limits for a replacement login
#'
#' A module can start its first login without history. A stored connection must
#' still satisfy its permission limits if a failed refresh removed the token.
#'
#' @param client Client starting a new authorization.
#' @param scopes Previously authorized scopes, or NULL before a first login.
#' @param extra_scopes Provider grants outside the requested scopes.
#' @param target_limits Retained scopes for individual token targets.
#' @param narrowed Whether an empty extra scope limit must remain binding.
#' @param requested Explicit scopes supplied to reauthorize(), if any.
#' @param require_history Whether this login must replace an existing
#'   authorization.
#' @return Requested scopes, the bound on extra grants and per-target limits.
#' @keywords internal
#' @noRd
authorization_replacement_limits <- function(
  client,
  scopes,
  extra_scopes,
  target_limits,
  narrowed,
  requested = NULL,
  require_history = FALSE
) {
  target_limits <- token_target_reauthorization_limits(client, target_limits)
  if (
    token_targets_configured(client) &&
      (require_history || !is.null(target_limits))
  ) {
    scopes <- token_target_authorization_scopes(client, target_limits)
  }
  if (require_history || !is.null(scopes)) {
    scopes <- authorization_replacement_scopes(client, scopes)
  }
  requested <- requested %||% scopes
  if (!length(requested)) {
    requested <- NULL
  }

  # An empty bound forbids additional grants after narrowing. NULL leaves
  # ordinary logins free to accept provider defaults.
  extra_scopes <- authorization_extra_scope_limit(
    client,
    extra_scopes,
    requested
  )
  if (!length(extra_scopes) && !narrowed) {
    extra_scopes <- NULL
  }
  list(
    scopes = requested,
    extra_scopes = extra_scopes,
    target_limits = target_limits
  )
}

# Derive a replacement request from authorization history. An unscoped OAuth
# client still omits scope; an ordinary OIDC login restores its protocol scope
# even when the access token reported only provider-default permissions.
authorization_replacement_scopes <- function(client, scopes) {
  if (!token_targets_configured(client) && !client_uses_smart(client)) {
    scopes <- ensure_openid_scope(scopes, client@provider, warn = FALSE)
  }
  if (!length(scopes)) {
    if (length(effective_client_scopes(client))) {
      connection_access_error("interaction_required")
    }
    return(NULL)
  }
  authorization_scope_limit(client, scopes)
}

authorization_scope_limit <- function(client, scopes) {
  validate_scopes(scopes)
  scopes <- smart_request_syntax(client, normalize_scope_tokens(scopes))
  if (!length(scopes)) {
    err_input("Reauthorization requires a non-empty retained permission limit")
  }
  # A new OIDC login always needs openid, independently of the previous access
  # token's scope evidence. Optional identity and API permissions stay narrowed.
  scopes <- ensure_openid_scope(scopes, client@provider, warn = FALSE)
  # Standalone patient access needs a new patient selection on each login.
  # Launch context need not appear in the previous access token's scope claim.
  if (
    client_uses_smart(client) &&
      identical(client@smart[["launch"]], "standalone") &&
      any(startsWith(scopes, "patient/")) &&
      "launch/patient" %in% client@scopes
  ) {
    scopes <- union(scopes, "launch/patient")
  }
  required <- client@required_scopes
  if (
    provider_uses_oidc(client@provider) &&
      isTRUE(client@provider@userinfo_required)
  ) {
    required <- union(required, "openid")
  }
  if (
    !length(scopes) ||
      !authorization_scopes_bounded(scopes, client) ||
      !(if (token_targets_configured(client)) {
        token_target_authorization_allowed(client, scopes)
      } else {
        connection_scope_covered(
          client,
          scopes,
          effective_client_scopes(client)
        )
      }) ||
      !connection_scope_covered(client, required, scopes)
  ) {
    err_input(
      "Reauthorization scopes must retain required permissions within the client configuration"
    )
  }
  scopes
}

refresh_scope_request <- function(
  client,
  token,
  scopes,
  required_scopes = character(),
  accepted_extra_scopes = NULL,
  refresh_consent = character()
) {
  # Automatic refresh can have only retained extra evidence. Omit scope on the
  # wire but still bound the response; public explicit empty scope requests
  # supply no such evidence and remain invalid.
  evidence_only <- !is.null(accepted_extra_scopes) &&
    !client_uses_smart(client) &&
    !token_targets_configured(client)
  if (
    !is.character(scopes) ||
      (!length(scopes) && !evidence_only) ||
      anyNA(scopes) ||
      length(scopes) > (if (client_uses_smart_scopes(client)) 256L else 128L) ||
      sum(nchar(scopes, type = "bytes")) >
        (if (client_uses_smart_scopes(client)) 65536L else 8192L) ||
      !authorization_scopes_bounded(scopes, client)
  ) {
    err_input("Refresh scopes must be a non-empty, bounded character vector")
  }
  validate_scopes(scopes)
  scopes <- normalize_scope_tokens(scopes)
  if (!authorization_scopes_bounded(scopes, client)) {
    err_input("Too many refresh scope tokens")
  }
  covered <- function(requested, granted) {
    identical(
      client_scope_coverage(client, requested, granted)[["status"]],
      "covered"
    )
  }
  configured <- effective_client_scopes(client)
  if (
    !is.character(refresh_consent) ||
      anyNA(refresh_consent) ||
      !identical(
        refresh_consent,
        authorization_refresh_consent(client, refresh_consent)
      )
  ) {
    err_config("Invalid retained refresh consent")
  }
  refresh_consent <- intersect(refresh_consent, scopes)
  # Retain accepted SMART persistence negotiation when narrowing permissions.
  # Only extend this ceiling with explicit opt-in and a current offline grant.
  if (smart_negotiated_offline(client, token)) {
    configured <- union(configured, "offline_access")
  }
  if (
    !covered(scopes, union(token@granted_scopes, refresh_consent)) ||
      !covered(scopes, configured)
  ) {
    err_token(
      "Refresh scopes must be covered by the current grant and target configuration"
    )
  }
  required_scopes <- normalize_scope_tokens(c(
    required_scopes,
    client@required_scopes
  ))
  # Refresh still performs the provider's required UserInfo request. Reject
  # removal of its OIDC permission before a rotating refresh token is used.
  if (
    provider_uses_oidc(client@provider) &&
      isTRUE(client@provider@userinfo_required)
  ) {
    if (!"openid" %in% scopes) {
      err_token(
        "Refresh scopes must retain openid while OIDC UserInfo is required"
      )
    }
    required_scopes <- normalize_scope_tokens(c(required_scopes, "openid"))
  }
  if (!covered(required_scopes, scopes)) {
    err_token("Refresh scopes must retain the target's required permissions")
  }
  request <- list(scopes = scopes, required_scopes = required_scopes)
  extra <- authorization_extra_scope_limit(
    client,
    accepted_extra_scopes,
    scopes
  )
  if (!all(extra %in% authorization_extra_scopes(client, token))) {
    err_token("Extra scopes must have been accepted in the current grant")
  }
  if (length(extra) || (evidence_only && !length(scopes))) {
    request[["accepted_extra_scopes"]] <- extra
  }
  if (length(refresh_consent)) {
    request[["refresh_consent"]] <- refresh_consent
  }
  request
}

validate_refresh_scope_request <- function(client, token, request) {
  if (is.null(request)) {
    return(NULL)
  }
  if (
    !is.list(request) ||
      is.null(names(request)) ||
      anyDuplicated(names(request)) ||
      !all(
        names(request) %in%
          c(
            "scopes",
            "required_scopes",
            "accepted_extra_scopes",
            "refresh_consent"
          )
      ) ||
      !is.character(request[["required_scopes"]])
  ) {
    err_config("Invalid internal refresh scope request")
  }
  checked <- refresh_scope_request(
    client,
    token,
    request[["scopes"]],
    request[["required_scopes"]],
    request[["accepted_extra_scopes"]],
    request[["refresh_consent"]] %||% character()
  )
  if (!identical(request, checked)) {
    err_config("Invalid internal refresh scope request")
  }
  request
}

validate_refresh_scope_grant <- function(client, granted, request) {
  if (is.null(request)) {
    return(invisible(NULL))
  }
  limit <- union(request[["scopes"]], request[["accepted_extra_scopes"]])
  if (
    client_uses_smart_scopes(client) &&
      length(request[["accepted_extra_scopes"]])
  ) {
    # Keep each side within the SMART comparison budget. Broader prior grants
    # can already cover many requested tokens despite having different spelling.
    extra <- request[["accepted_extra_scopes"]]
    coverage <- client_scope_coverage(client, request[["scopes"]], extra)
    limit <- union(
      extra,
      union(coverage[["missing"]], coverage[["indeterminate"]])
    )
  }
  if (
    !identical(
      client_scope_coverage(
        client,
        granted,
        limit
      )[["status"]],
      "covered"
    )
  ) {
    err_token(
      "Refreshed grant exceeds or cannot be compared with the requested scope limit"
    )
  }
  if (
    !identical(
      client_scope_coverage(client, request[["required_scopes"]], granted)[[
        "status"
      ]],
      "covered"
    )
  ) {
    err_token(
      "Refreshed grant does not retain the target's required permissions"
    )
  }
  invisible(NULL)
}

# SMART 2.2 permits explicit scope only for a strict subset of the original
# launch grant. Compare permissions, including equivalent SMART spellings.
smart_refresh_request_scopes <- function(client, token, request = NULL) {
  scopes <- request[["scopes"]] %||% token@granted_scopes
  original <- token@original_granted_scopes
  if (!length(scopes) || !length(original)) {
    err_token(
      "SMART refresh requires a non-empty grant and its original scope evidence; authorize again"
    )
  }
  covered <- function(need, grant) {
    identical(client_scope_coverage(client, need, grant)[["status"]], "covered")
  }
  if (!covered(scopes, original)) {
    err_token("SMART refresh scopes cannot exceed the original grant")
  }
  if (covered(original, scopes)) NULL else smart_request_syntax(client, scopes)
}
