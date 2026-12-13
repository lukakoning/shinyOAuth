# 1 Apply introspection policy -------------------------------------------------

#' Enforce the client's token-introspection policy
#'
#' Applies the configured `introspect` and `introspect_elements` requirements
#' to a normalized [introspect_token()] result. Used after initial login and
#' refresh when access-token introspection is required.
#'
#' @param oauth_client [OAuthClient] carrying the introspection policy.
#' @param token [OAuthToken] being validated.
#' @param introspection_result Normalized result list returned by
#'   [introspect_token()].
#' @param phase Optional token-processing phase used in structured token
#'   errors.
#' @param token_response_cnf Optional raw `cnf` claim returned by the token or
#'   refresh response. When supplied, this preserves token-surface provenance
#'   so conflicts with introspection can be rejected before `cnf` values are
#'   collapsed.
#' @param requested_scopes Optional scope baseline to enforce when
#'   `"scope"` is listed in `client@introspect_elements`. Defaults to the
#'   client's effective scopes.
#' @param expires_in_missing Whether the token response omitted its lifetime.
#' @param defer_subject_match Defer subject comparison that needs UserInfo.
#' @param target_request Optional validated target request, used to qualify
#'   Microsoft introspection scopes for the resource being acquired.
#' @return The updated [OAuthToken], with `cnf` and `token_type` augmented from
#'   the introspection response when available.
#' @keywords internal
#' @noRd
enforce_token_introspection_policy <- function(
  oauth_client,
  token,
  introspection_result,
  requested_scopes = NULL,
  phase = NULL,
  token_response_cnf = NULL,
  expires_in_missing = FALSE,
  defer_subject_match = FALSE,
  target_request = NULL
) {
  S7::check_is_S7(oauth_client, class = OAuthClient)
  S7::check_is_S7(token, class = OAuthToken)

  if (!is.list(introspection_result) || length(introspection_result) == 0L) {
    err_token("Invalid token introspection result")
  }

  if (!isTRUE(introspection_result[["supported"]])) {
    err_token(c(
      "x" = "Token introspection required but provider does not support it",
      "i" = "Set `introspect = FALSE` or configure an introspection_url on the provider"
    ))
  }

  if (!isTRUE(introspection_result[["active"]])) {
    err_token(c(
      "x" = "Token introspection indicates the access token is not active",
      "i" = paste0(
        "Introspection status: ",
        introspection_result[["status"]] %||% "unknown"
      )
    ))
  }

  token_cnf_input <- token_response_cnf %||% token@cnf
  validate_token_cnf_consistency(
    access_token = token@access_token,
    cnf = token_cnf_input,
    introspection_result = introspection_result,
    error_context = "token",
    phase = phase
  )
  token@cnf <- resolve_token_cnf(
    cnf = token_cnf_input,
    access_token = token@access_token,
    introspection_result = introspection_result
  )

  raw <- introspection_result[["raw"]] %||% list()
  if (!is.list(raw)) {
    raw <- list()
  }

  if ("exp" %in% names(raw)) {
    exp <- raw[["exp"]]
    if (!is.numeric(exp) || length(exp) != 1L || !is.finite(exp)) {
      err_token("Token introspection exp must be a finite numeric timestamp")
    }
    if (exp <= as.numeric(Sys.time())) {
      err_token("Token introspection exp has already elapsed")
    }
    token@expires_at <- if (isTRUE(expires_in_missing)) {
      exp
    } else {
      min(token@expires_at, exp, na.rm = TRUE)
    }
  }

  introspect_elements <- oauth_client@introspect_elements %||% character(0)
  intro_token_type <- token_type_from_introspection(introspection_result)
  token@token_type <- resolve_effective_access_token_type(
    oauth_client,
    token_set = list(
      token_type = token@token_type,
      access_token = token@access_token,
      cnf = token_cnf_input
    ),
    introspection_result = introspection_result,
    phase = phase
  )

  if ("token_type" %in% introspect_elements) {
    if (!is_valid_string(intro_token_type)) {
      err_token(c(
        "x" = "Token introspection response missing required token_type",
        "i" = paste(
          "Disable this check or ensure your provider returns token_type in",
          "introspection."
        )
      ))
    }
  }

  if ("client_id" %in% introspect_elements) {
    cid <- raw[["client_id"]] %||% NA_character_
    if (!is_valid_string(cid)) {
      err_token(c(
        "x" = "Token introspection response missing required client_id",
        "i" = "Disable this check or ensure your provider returns client_id in introspection"
      ))
    }
    if (
      !identical(as.character(cid)[1], as.character(oauth_client@client_id)[1])
    ) {
      err_claim_validation(
        "Token introspection client_id does not match configured client_id",
        claim = "client_id",
        expected = oauth_client@client_id,
        received = cid,
        error = err_token
      )
    }
  }

  enforce_token_introspection_subject(
    oauth_client,
    token,
    introspection_result,
    defer_userinfo = defer_subject_match
  )

  if ("scope" %in% introspect_elements) {
    scope_validation_mode <- oauth_client@scope_validation %||% "warn"
    requested_scopes <- normalize_scope_tokens(
      requested_scopes %||% effective_client_scopes(oauth_client)
    )
    intro_scope_raw <- raw[["scope"]] %||% NULL
    if (!is.null(intro_scope_raw) && is_valid_string(token@refresh_token)) {
      requested_scopes <- setdiff(
        requested_scopes,
        authorization_refresh_consent(oauth_client, requested_scopes)
      )
    }
    if (token_targets_configured(oauth_client) && !is.null(intro_scope_raw)) {
      # Introspection describes the access token, including when the token
      # endpoint omitted scope. Refresh consent is retained separately.
      requested_scopes <- setdiff(
        requested_scopes,
        intersect("offline_access", token_target_oidc_scopes(oauth_client))
      )
    }
    if ("scope" %in% names(raw)) {
      validate_response_scope(
        intro_scope_raw,
        err_token,
        allow_empty = client_uses_smart_scopes(oauth_client) ||
          length(requested_scopes) == 0L
      )
    }
    if (!is.null(intro_scope_raw) && !is.null(target_request)) {
      # Introspection describes the same selected resource as the token
      # response. Validate its raw shape before applying provider conventions.
      intro_scope_raw <- token_target_response(
        oauth_client,
        list(scope = intro_scope_raw),
        target_request
      )[["scope"]]
    }
    if (client_uses_smart_scopes(oauth_client)) {
      if (is.null(intro_scope_raw)) {
        err_token(
          "SMART introspection scope check requires an explicit scope string"
        )
      }
      smart_verify_scope_grant(
        oauth_client,
        normalize_scope_tokens(intro_scope_raw),
        TRUE,
        token@granted_scopes
      )
    }

    if (!is.null(intro_scope_raw)) {
      token@granted_scopes <- normalize_scope_tokens(intro_scope_raw)
      token@granted_scopes_verified <- TRUE
    }

    if (
      !client_uses_smart_scopes(oauth_client) &&
        !identical(scope_validation_mode, "none") &&
        length(requested_scopes) > 0
    ) {
      if (is.null(intro_scope_raw)) {
        msg <- "Token introspection response missing scope; cannot validate requested scopes"
        if (identical(scope_validation_mode, "strict")) {
          err_token(c(
            "x" = msg,
            "i" = "Set scope_validation = 'warn' or 'none', or disable the scope introspection requirement"
          ))
        } else if (identical(scope_validation_mode, "warn")) {
          warn_pkg(
            "Unable to validate requested scopes from token introspection",
            c(
              "!" = msg,
              "i" = "Set scope_validation = 'none' to suppress this warning"
            ),
            .frequency = "once",
            .frequency_id = "introspection-scope-validation-missing-scope"
          )
        }
      } else {
        intro_scopes <- normalize_scope_tokens(intro_scope_raw)

        missing <- client_scope_coverage(
          oauth_client,
          requested_scopes,
          intro_scopes
        )[[
          "missing"
        ]]
        if (length(missing) > 0) {
          msg <- paste0(
            "Introspected scopes missing requested entries: ",
            paste(missing, collapse = ", ")
          )
          if (identical(scope_validation_mode, "strict")) {
            err_token(c(
              "x" = msg,
              "i" = "Set scope_validation = 'warn' or 'none' to allow reduced scopes"
            ))
          } else if (identical(scope_validation_mode, "warn")) {
            warn_pkg(
              "Introspected scopes missing requested entries",
              c(
                "!" = msg,
                "i" = "Set scope_validation = 'none' to suppress this warning"
              ),
              .frequency = "once",
              .frequency_id = "introspection-scope-validation-missing-scopes"
            )
          }
        }
      }
    }
  }

  token
}


# Compare the subject separately after UserInfo, while requiring a valid sub
# and checking any validated ID-token baseline before resource access.
enforce_token_introspection_subject <- function(
  oauth_client,
  token,
  introspection_result,
  defer_userinfo = FALSE
) {
  introspect_elements <- oauth_client@introspect_elements %||% character(0)
  raw <- introspection_result[["raw"]] %||% list()
  if (!is.list(raw)) {
    raw <- list()
  }
  if ("sub" %in% introspect_elements) {
    intro_sub <- raw[["sub"]] %||% NA_character_
    if (!is_valid_string(intro_sub)) {
      err_token(c(
        "x" = "Token introspection response missing required sub",
        "i" = "Disable this check or ensure your provider returns sub in introspection"
      ))
    }

    expected_sub <- NA_character_
    if (isTRUE(token@id_token_validated) && is_valid_string(token@id_token)) {
      pl <- try(parse_jwt_payload(token@id_token), silent = TRUE)
      if (!inherits(pl, "try-error")) {
        expected_sub <- pl[["sub"]] %||% NA_character_
      }
    }
    if (!is_valid_string(expected_sub) && isTRUE(defer_userinfo)) {
      return(invisible(NULL))
    }
    if (!is_valid_string(expected_sub)) {
      ui <- token@userinfo %||% list()
      if (is.list(ui)) {
        expected_sub <- resolve_userinfo_subject(oauth_client, ui)
      }
    }

    if (!is_valid_string(expected_sub)) {
      err_token(c(
        "x" = "Cannot validate introspection sub: no subject is available from a validated ID token or userinfo",
        "i" = "Enable ID token validation and/or userinfo, or disable the sub requirement"
      ))
    }

    if (!identical(as.character(intro_sub)[1], as.character(expected_sub)[1])) {
      err_token(c(
        "x" = "Token introspection sub does not match authenticated subject",
        "i" = "This may indicate a provider inconsistency or a token mix-up"
      ))
    }
  }

  invisible(NULL)
}


# 2 Resolve the UserInfo subject -----------------------------------------------

#' Resolve the authenticated subject from a userinfo payload
#'
#' Uses the provider's `userinfo_id_selector` when configured, falling back to
#' `userinfo[["sub"]]` only when no selector is configured. Used by login auditing
#' and token-introspection subject checks.
#'
#' @param oauth_client [OAuthClient] carrying the provider selector.
#' @param userinfo Userinfo payload list.
#' @return Scalar character subject, or `NA_character_` when unavailable.
#' @keywords internal
#' @noRd
resolve_userinfo_subject <- function(oauth_client, userinfo) {
  S7::check_is_S7(oauth_client, class = OAuthClient)

  if (!is.list(userinfo) || length(userinfo) == 0L) {
    return(NA_character_)
  }

  selector <- oauth_client@provider@userinfo_id_selector
  if (is.function(selector)) {
    subject <- try(selector(userinfo), silent = TRUE)
    if (
      inherits(subject, "try-error") ||
        is.null(subject) ||
        length(subject) != 1L
    ) {
      return(NA_character_)
    }

    if (!is.character(subject)) {
      subject <- try(as.character(subject), silent = TRUE)
      if (inherits(subject, "try-error") || length(subject) != 1L) {
        return(NA_character_)
      }
    }

    subject <- subject[[1]]
    if (is_valid_string(subject)) {
      return(subject)
    }

    return(NA_character_)
  }

  subject <- userinfo[["sub"]] %||% NA_character_
  if (!is_valid_string(subject)) {
    return(NA_character_)
  }

  as.character(subject)[[1]]
}


# 3 Normalize the active flag --------------------------------------------------

#' Internal: normalize an RFC 7662 active field
#'
#' Used by [introspect_token()] to require the RFC 7662 JSON Boolean.
#'
#' @param x Provider-supplied `active` field value.
#' @return `TRUE`, `FALSE`, or `NA` when the value cannot be normalized safely.
#' @keywords internal
#' @noRd
coerce_introspection_active <- function(x) {
  if (!is.logical(x) || length(x) != 1L) {
    return(NA)
  }
  x[[1]]
}


# 4 Validate a refresh against introspection -----------------------------------

#' Apply introspection to a candidate refresh
#'
#' Reconcile granted scopes, token type and sender binding. The session checks
#' the subject after fetching any required UserInfo.
#'
#' @param oauth_client Client that owns the grant.
#' @param refreshed_token Candidate token for this refresh.
#' @param token_set Verified response fields.
#' @param policy Validated resource and scope limits.
#' @param requested_scopes Scopes used to verify this grant.
#' @param intro_res Provider introspection result.
#' @return The candidate token with the observed binding and token type.
#' @keywords internal
#' @noRd
apply_refresh_introspection <- function(
  oauth_client,
  refreshed_token,
  token_set,
  policy,
  requested_scopes,
  intro_res
) {
  scope_request <- policy[["scope_request"]]
  target_request <- policy[["target_request"]]
  if (!is.null(scope_request) && "scope" %in% names(intro_res[["raw"]])) {
    validate_response_scope(
      intro_res[["raw"]][["scope"]],
      err_token,
      allow_empty = client_uses_smart_scopes(oauth_client) ||
        length(scope_request[["scopes"]]) == 0L
    )
    validate_refresh_scope_grant(
      oauth_client,
      normalize_scope_tokens(intro_res[["raw"]][["scope"]]),
      scope_request
    )
  }
  scopes <- requested_scopes %||% effective_client_scopes(oauth_client)
  if (
    length(scope_request[["refresh_consent"]]) &&
      !is.null(intro_res[["raw"]][["scope"]])
  ) {
    scopes <- setdiff(scopes, scope_request[["refresh_consent"]])
  }
  refreshed_token <- enforce_token_introspection_policy(
    oauth_client = oauth_client,
    token = refreshed_token,
    introspection_result = intro_res,
    requested_scopes = scopes,
    phase = "refresh_token",
    token_response_cnf = token_set[["cnf"]],
    expires_in_missing = is.null(token_set[["expires_in"]]),
    defer_subject_match = TRUE,
    target_request = target_request
  )
  validate_token_cnf_consistency(
    access_token = refreshed_token@access_token,
    cnf = token_set[["cnf"]],
    introspection_result = intro_res,
    error_context = "token",
    phase = "refresh_token"
  )
  refreshed_token@cnf <- resolve_refresh_token_cnf(
    cnf = token_set[["cnf"]],
    access_token = refreshed_token@access_token,
    introspection_result = intro_res
  )
  refreshed_token@token_type <- resolve_effective_access_token_type(
    oauth_client,
    token_set = token_set,
    introspection_result = intro_res,
    phase = "refresh_token"
  )
  validate_token_dpop_binding(
    oauth_client = oauth_client,
    token = refreshed_token,
    error_context = "token",
    phase = "refresh_token"
  )
  validate_observed_dpop_cnf_required(
    oauth_client = oauth_client,
    token = refreshed_token,
    introspection_result = intro_res,
    error_context = "token",
    phase = "refresh_token"
  )

  # Validate newly observed binding even when missing confirmation
  # was permitted before introspection.
  validate_token_certificate_binding(
    token = refreshed_token,
    oauth_client = oauth_client,
    error_context = "token",
    phase = "refresh_token"
  )
  refreshed_token
}
