# 1 Coordinate refresh requests ------------------------------------------------

# Process-local coordination happens before dispatch. Workers execute only the
# implementation, including when a sequential future executes in this process.
refresh_flights <- new.env(parent = emptyenv())
refresh_flights[["active"]] <- new.env(parent = emptyenv())

refresh_flight_key <- function(client, token) {
  if (is.null(refresh_flights[["key"]])) {
    refresh_flights[["key"]] <- openssl::rand_bytes(32L)
  }
  raw_to_hex_lower(openssl::sha256(
    serialize(
      list(
        client@provider@issuer,
        client@provider@token_url,
        client@client_id,
        token@refresh_token
      ),
      NULL,
      version = 2
    ),
    key = refresh_flights[["key"]]
  ))
}


# 2 Record credential outcomes -------------------------------------------------

# Preserve the original condition class and expose only lifecycle metadata.
refresh_outcome_error <- function(error, outcome) {
  if (is.null(error[["refresh_credential_outcome"]])) {
    error[["refresh_credential_outcome"]] <- outcome
  }
  error
}

refresh_credential_retryable <- function(error) {
  identical(error[["refresh_credential_outcome"]], "not_consumed")
}

validate_refresh_delivery <- function(token, previous) {
  tryCatch(
    validate_token_acceptance_deadline(token),
    error = function(e) {
      outcome <- if (identical(token@refresh_token, previous@refresh_token)) {
        "not_consumed"
      } else {
        "consumed"
      }
      stop(refresh_outcome_error(e, outcome))
    }
  )
}

with_refresh_outcome <- function(expr, outcome) {
  tryCatch(force(expr), error = function(e) {
    error <- refresh_outcome_error(e, outcome[["value"]])
    if (!is.null(outcome[["rejected_token"]])) {
      # Only authorization owners opt into this private result. Credentials
      # never become fields on a condition, audit event or public rejection.
      return(structure(
        list(error = error, token = outcome[["rejected_token"]]),
        class = "shinyOAuth_rejected_refresh"
      ))
    }
    stop(error)
  })
}


# 3 Refresh and validate the response ------------------------------------------

#' Check refresh options and scope limits
#'
#' Apply the same checks before sharing a pending refresh and before sending the
#' grant, including inside a worker.
#'
#' @param oauth_client Client that owns the token.
#' @param token Current token set.
#' @param async Whether to dispatch to a worker.
#' @param introspect Optional request for additional introspection.
#' @param scope_request Optional limit on the refreshed scopes.
#' @param target_request Optional resource and scope selection.
#' @return The validated scope, target and introspection settings.
#' @keywords internal
#' @noRd
validate_refresh_policy <- function(
  oauth_client,
  token,
  async,
  introspect,
  scope_request,
  target_request
) {
  target_request <- validate_token_target_request(oauth_client, target_request)
  if (!is.null(target_request) && !is.null(scope_request)) {
    err_config("Conflicting refresh scope requests")
  }
  scope_request <- validate_refresh_scope_request(
    oauth_client,
    token,
    scope_request
  )
  if (!is_scalar_logical(async)) {
    err_input("`async` must be a single non-NA logical.")
  }
  if (!is.null(introspect) && !is_scalar_logical(introspect)) {
    err_input("`introspect` must be NULL or a single non-NA logical.")
  }
  list(
    scope_request = scope_request,
    target_request = target_request,
    introspect = isTRUE(oauth_client@introspect) || isTRUE(introspect)
  )
}

#' Exchange a refresh token and validate the response
#'
#' Dispatch once when requested. A worker runs the exchange locally without
#' acquiring a second reservation.
#'
#' @param oauth_client Client that owns the token.
#' @param token Current token set.
#' @param async Whether to dispatch to a worker.
#' @param introspect Optional request for additional introspection.
#' @param shiny_session Optional session context for tracing.
#' @param scope_request Optional limit on the refreshed scopes.
#' @param target_request Optional resource and scope selection.
#' @param .capture_rejected Allow the owner to retire credentials rejected
#'   during validation.
#' @return The refreshed token set, a private cleanup result or a promise for
#'   either.
#' @keywords internal
#' @noRd
exchange_refresh_token <- function(
  oauth_client,
  token,
  async = FALSE,
  introspect = NULL,
  shiny_session = NULL,
  scope_request = NULL,
  target_request = NULL,
  .capture_rejected = FALSE
) {
  S7::check_is_S7(oauth_client, OAuthClient)
  S7::check_is_S7(token, OAuthToken)
  policy <- validate_refresh_policy(
    oauth_client,
    token,
    async,
    introspect,
    scope_request,
    target_request
  )
  scope_request <- policy[["scope_request"]]
  target_request <- policy[["target_request"]]
  effective_introspect <- policy[["introspect"]]
  auth_client <- endpoint_auth_client(oauth_client, "token")

  async_attr <- isTRUE(tryCatch(
    shiny_session[["is_async"]],
    error = function(...) {
      NULL
    }
  )) ||
    isTRUE(get_async_session_context()[["is_async"]]) ||
    isTRUE(is_async_worker_context())
  trace_id <- resolve_trace_id()

  outcome <- new.env(parent = emptyenv())
  outcome[["value"]] <- "not_consumed"
  # Optional async execution using mirai if requested and available.
  with_refresh_outcome(
    with_trace_id(trace_id, {
      if (isTRUE(async)) {
        return(dispatch_token_async(
          function_name = "exchange_refresh_token",
          call_args = list(
            oauth_client = oauth_client,
            token = token,
            introspect = effective_introspect,
            scope_request = scope_request,
            target_request = target_request,
            .capture_rejected = .capture_rejected
          ),
          client = oauth_client,
          shiny_session = shiny_session,
          trace_id = trace_id,
          span_name = "shinyOAuth.refresh",
          phase = "refresh",
          worker_span_name = "shinyOAuth.refresh.worker",
          worker_phase = "refresh.worker",
          parent_extra = list(
            oauth.client_auth_style = otel_client_auth_style(auth_client),
            oauth.extra_token_params_count = otel_count_items(
              oauth_client@provider@extra_token_params
            ),
            oauth.extra_token_headers_count = otel_count_items(
              auth_client@provider@extra_token_headers
            )
          )
        ))
      }
      with_otel_span(
        "shinyOAuth.refresh",
        {
          if (!is_valid_string(token@refresh_token)) {
            err_input("No refresh token available")
          }

          # Snapshot the pre-refresh refresh token so the audit event can report
          # whether the provider rotated it (returned a new one) or preserved it.
          pre_refresh_token <- token@refresh_token
          original_id_token <- if (is_valid_string(token@original_id_token)) {
            token@original_id_token
          } else {
            token@id_token
          }

          grant <- refresh_grant_parameters(
            oauth_client,
            token,
            scope_request,
            target_request
          )
          requested_scopes <- grant[["scopes"]]
          request <- send_token_request(
            oauth_client,
            grant[["params"]],
            auth_client,
            token,
            outcome
          )
          resp <- request[["response"]]
          token_request_started_at <- request[["started_at"]]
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
              !identical(tok[["refresh_token"]], pre_refresh_token)
          ) {
            "consumed"
          } else {
            "not_consumed"
          }
          if (
            isTRUE(.capture_rejected) &&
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
          # Normalize expires_in when provided as a quoted number (form or JSON)
          if (!is.null(tok[["expires_in"]])) {
            tok[["expires_in"]] <- coerce_expires_in(
              tok[["expires_in"]]
            )
          }

          otel_set_span_attributes(
            attributes = otel_token_response_attributes(
              tok,
              client = oauth_client
            )
          )

          # Validate expires_in if present (align with swap_code_for_token_set())
          if (!is.null(tok[["expires_in"]])) {
            if (
              !is.numeric(tok[["expires_in"]]) ||
                length(tok[["expires_in"]]) != 1L ||
                !is.finite(tok[["expires_in"]]) ||
                tok[["expires_in"]] < 0
            ) {
              err_token(
                "Invalid expires_in in token response",
                context = list(phase = "refresh_token")
              )
            }

            if (tok[["expires_in"]] <= 0) {
              warn_about_nonpositive_expires_in(
                tok[["expires_in"]],
                phase = "refresh_token"
              )
            }
          }

          # Verify the response contains a new access token
          if (!is_valid_string(tok[["access_token"]])) {
            err_token(
              "Token response missing access_token",
              context = list(phase = "refresh_token")
            )
          }

          # Validate credentials immediately after refresh, before any userinfo call.
          if (!is_valid_access_token(tok[["access_token"]])) {
            err_token(
              "Token response access_token contains invalid characters",
              context = list(phase = "refresh_token")
            )
          }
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

          refreshed_id_token <- if (is_valid_string(token_set[["id_token"]])) {
            token_set[["id_token"]]
          } else {
            token@id_token
          }
          refreshed_id_token_validated <- if (
            is_valid_string(token_set[["id_token"]])
          ) {
            isTRUE(token_set[[".id_token_validated"]])
          } else {
            isTRUE(token@id_token_validated)
          }
          refreshed_cnf <- resolve_refresh_token_cnf(
            cnf = token_set[["cnf"]],
            access_token = token_set[["access_token"]]
          )

          refreshed_token <- OAuthToken(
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

          intro_res <- NULL
          if (isTRUE(effective_introspect)) {
            intro_res <- call_with_optional_shiny_session(
              introspect_token,
              oauth_client = oauth_client,
              oauth_token = refreshed_token,
              which = "access",
              async = FALSE,
              shiny_session = shiny_session
            )
            if (
              !is.null(scope_request) && "scope" %in% names(intro_res[["raw"]])
            ) {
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
            refreshed_token <- enforce_token_introspection_policy(
              oauth_client = oauth_client,
              token = refreshed_token,
              introspection_result = intro_res,
              requested_scopes = if (
                length(scope_request[["refresh_consent"]]) &&
                  !is.null(intro_res[["raw"]][["scope"]])
              ) {
                setdiff(
                  requested_scopes %||% effective_client_scopes(oauth_client),
                  scope_request[["refresh_consent"]]
                )
              } else {
                requested_scopes %||% effective_client_scopes(oauth_client)
              },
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
          }

          validate_token_target_grant(
            oauth_client,
            refreshed_token@granted_scopes,
            target_request
          )
          validate_refresh_scope_grant(
            oauth_client,
            refreshed_token@granted_scopes,
            scope_request
          )
          if (isTRUE(oauth_client@provider@userinfo_required)) {
            userinfo_baseline_id_token <- if (
              isTRUE(token_set[[".id_token_validated"]]) &&
                is_valid_string(token_set[["id_token"]])
            ) {
              token_set[["id_token"]]
            } else {
              token@id_token
            }
            userinfo_baseline_id_token_validated <- if (
              isTRUE(token_set[[".id_token_validated"]]) &&
                is_valid_string(token_set[["id_token"]])
            ) {
              TRUE
            } else {
              isTRUE(token@id_token_validated)
            }

            refreshed_token@id_token <- userinfo_baseline_id_token %||%
              NA_character_
            refreshed_token@id_token_validated <-
              userinfo_baseline_id_token_validated

            ui <- call_with_optional_shiny_session(
              fetch_userinfo,
              oauth_client = oauth_client,
              token = refreshed_token,
              shiny_session = shiny_session
            )

            refreshed_token@id_token <- refreshed_id_token %||% NA_character_
            refreshed_token@id_token_validated <- refreshed_id_token_validated

            enforce_userinfo_id_token_subject_match(
              oauth_client,
              userinfo = ui,
              token_set = token_set,
              token = token
            )

            token_set[["userinfo"]] <- ui
            refreshed_token@userinfo <- ui
          }

          if (isTRUE(effective_introspect)) {
            enforce_token_introspection_subject(
              oauth_client,
              refreshed_token,
              intro_res
            )
          }

          refreshed_token <- smart_update_token_context(
            oauth_client,
            refreshed_token,
            token
          )
          validate_token_acceptance_deadline(refreshed_token)
          S7::props(token) <- S7::props(
            refreshed_token,
            c(
              "access_token",
              "refresh_token",
              "token_type",
              "expires_at",
              "granted_scopes",
              "granted_scopes_verified",
              "id_token",
              "original_id_token",
              "id_token_validated",
              "cnf",
              "userinfo",
              "extra_fields",
              "initial_extra_fields",
              "smart_context",
              "original_granted_scopes"
            )
          )

          audit_event(
            "token_refresh",
            context = list(
              provider = oauth_client@provider@name %||% NA_character_,
              issuer = oauth_client@provider@issuer %||% NA_character_,
              client_id_digest = string_digest(oauth_client@client_id),
              refresh_token_rotated = is_valid_string(token_set[[
                "refresh_token"
              ]]) &&
                !identical(
                  token_set[["refresh_token"]],
                  pre_refresh_token
                ),
              new_expires_at = token@expires_at,
              expires_in_synthesized = !(is.numeric(token_set[[
                "expires_in"
              ]]) &&
                is.finite(token_set[["expires_in"]]))
            ),
            shiny_session = shiny_session
          )

          token
        },
        attributes = otel_client_attributes(
          client = oauth_client,
          shiny_session = shiny_session,
          async = async_attr,
          phase = "refresh",
          extra = list(
            oauth.client_auth_style = otel_client_auth_style(auth_client),
            oauth.extra_token_params_count = otel_count_items(
              oauth_client@provider@extra_token_params
            ),
            oauth.extra_token_headers_count = otel_count_items(
              auth_client@provider@extra_token_headers
            )
          )
        ),
        parent = if (isTRUE(async_attr)) NULL else NA
      )
    }),
    outcome
  )
}


# 4 Refresh grant and rejection policy -----------------------------------------

#' Prepare the refresh grant and expected scopes
#'
#' Keep the scopes sent on the wire separate from the grant used to verify a
#' response that omitted its scope.
#'
#' @param oauth_client Client requesting refresh.
#' @param token Current token.
#' @param scope_request Optional request to narrow permissions.
#' @param target_request Optional resource and scope selection.
#' @return Form parameters and requested scopes.
#' @keywords internal
#' @noRd
refresh_grant_parameters <- function(
  oauth_client,
  token,
  scope_request,
  target_request
) {
  requested_scopes <- scope_request[["scopes"]]
  params <- list(
    grant_type = "refresh_token",
    refresh_token = token@refresh_token
  )
  if (client_uses_smart(oauth_client)) {
    scopes <- smart_refresh_request_scopes(
      oauth_client,
      token,
      scope_request
    )
    if (!is.null(scopes)) {
      params[["scope"]] <- paste(scopes, collapse = " ")
    }
  } else {
    # RFC 6749 section 6: omitting scope requests the original refresh
    # grant, which can exceed the preceding access-token grant. Request
    # the retained scope explicitly so omitted responses are unambiguous.
    requested_scopes <- scope_request[["scopes"]] %||%
      token@granted_scopes
    if (length(requested_scopes)) {
      params[["scope"]] <- paste(requested_scopes, collapse = " ")
    } else {
      requested_scopes <- NULL
    }
  }
  if (!is.null(target_request)) {
    requested_scopes <- target_request[["scopes"]]
    params <- utils::modifyList(
      params,
      token_target_parameters(oauth_client, target_request)
    )
  }
  list(params = params, scopes = requested_scopes)
}

#' Classify an unsuccessful refresh response
#'
#' A known request rejection can leave the refresh credential usable. Unknown
#' responses do not establish whether rotation occurred.
#'
#' @param code OAuth error code or NULL.
#' @param nonce_challenge Whether this was a recognized DPoP nonce challenge.
#' @param microsoft_target Whether the request selected a Microsoft target.
#' @return The credential outcome for the response.
#' @keywords internal
#' @noRd
refresh_error_outcome <- function(code, nonce_challenge, microsoft_target) {
  if (identical(code, "invalid_grant")) {
    return("rejected")
  }
  if (
    (identical(code, "use_dpop_nonce") && nonce_challenge) ||
      (identical(code, "invalid_resource") && microsoft_target) ||
      isTRUE(
        code %in%
          c(
            "invalid_request",
            "invalid_client",
            "unauthorized_client",
            "unsupported_grant_type",
            "invalid_scope",
            "invalid_target",
            "temporarily_unavailable"
          )
      )
  ) {
    return("not_consumed")
  }
  "possibly_consumed"
}
