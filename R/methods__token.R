# 1 Revoke a token -------------------------------------------------------------

#' @title
#' Revoke an OAuth 2.0 token
#'
#' @description
#' Ask the provider to invalidate an access or refresh token, for example when
#' a user disconnects their account or your application disposes of stored
#' credentials. The provider must support token revocation. The Shiny module
#' calls this during logout; use `auth[["logout"]]()` to also clear its local session.
#' Revocation does not end the user's login session at the provider.
#'
#' @details
#' Uses the client's configured credentials and `token_auth_style`. The returned
#' `status` distinguishes an absent endpoint or token from an unsuccessful HTTP
#' response; these leave the revocation result unknown. A successful response means
#' the provider accepted the request; local logout does not depend on it.
#'
#' @param client [OAuthClient] object
#' @param token [OAuthToken] object containing tokens to revoke
#' @param token_kind Which token to revoke: "refresh" (default) or "access"
#' @param async If `TRUE`, return a promise resolving to the result, using
#'   configured mirai daemons or a future plan; mirai takes priority. A
#'   non-sequential backend moves work outside the main R process.
#'   Default `FALSE` waits and returns the result directly.
#'
#' @param shiny_session Optional captured Shiny session details for audit events,
#'   normally supplied by the module.
#'
#' @return A list with fields:
#' - `supported`: logical, `TRUE` when a revocation endpoint is configured.
#' - `revoked`: logical or `NA`, `TRUE` when the provider accepted the
#'   revocation request, `NA` when revocation could not be attempted or the
#'   result is unknown.
#' - `status`: machine-readable status such as `"ok"`, `"missing_token"`,
#'   `"revocation_unsupported"`, or `"http_<code>"`.
#'
#' @example inst/examples/token_methods.R
#'
#' @param oauth_client Compatibility alias for `client`. Supply only one spelling.
#' @param oauth_token Compatibility alias for `token`. Supply only one spelling.
#' @param which Compatibility alias for `token_kind`. Supply only one spelling.
#' @export
revoke_token <- function(
  client,
  token,
  token_kind = c("refresh", "access"),
  async = FALSE,
  shiny_session = NULL,
  oauth_client = NULL,
  oauth_token = NULL,
  which = NULL
) {
  which <- resolve_argument_alias(
    token_kind,
    which,
    missing(token_kind),
    missing(which),
    "token_kind",
    "which"
  )
  oauth_token <- resolve_argument_alias(
    token,
    oauth_token,
    missing(token),
    missing(oauth_token),
    "token",
    "oauth_token"
  )
  oauth_client <- resolve_argument_alias(
    client,
    oauth_client,
    missing(client),
    missing(oauth_client),
    "client",
    "oauth_client"
  )
  S7::check_is_S7(oauth_client, OAuthClient)
  S7::check_is_S7(oauth_token, OAuthToken)
  if (!(is.logical(async) && length(async) == 1 && !is.na(async))) {
    err_input("`async` must be a single non-NA logical.")
  }

  which <- match.arg(which, c("refresh", "access"))
  auth_client <- endpoint_auth_client(oauth_client, "revocation")
  async_attr <- isTRUE(tryCatch(
    shiny_session[["is_async"]],
    error = function(...) {
      NULL
    }
  )) ||
    isTRUE(get_async_session_context()[["is_async"]]) ||
    isTRUE(is_async_worker_context())
  trace_id <- resolve_trace_id()

  with_trace_id(trace_id, {
    if (isTRUE(async)) {
      return(dispatch_token_async(
        function_name = "revoke_token",
        call_args = list(
          oauth_client = oauth_client,
          oauth_token = oauth_token,
          which = which
        ),
        client = oauth_client,
        shiny_session = shiny_session,
        trace_id = trace_id,
        span_name = "shinyOAuth.token.revoke",
        phase = "token.revoke",
        worker_span_name = "shinyOAuth.token.revoke.worker",
        worker_phase = "token.revoke.worker",
        parent_extra = list(
          oauth.token.which = which,
          oauth.client_auth_style = otel_client_auth_style(auth_client),
          oauth.extra_token_params_count = 0L,
          oauth.extra_token_headers_count = otel_count_items(
            auth_client@provider@extra_token_headers
          )
        ),
        worker_extra = list(oauth.token.which = which)
      ))
    }

    with_otel_span(
      "shinyOAuth.token.revoke",
      {
        url <- resolve_provider_endpoint_url(
          oauth_client@provider,
          "revocation_endpoint",
          prefer_mtls = client_uses_mtls_endpoint(
            auth_client,
            token = oauth_token
          )
        ) %||%
          NA_character_
        if (!is_valid_string(url)) {
          result <- list(
            supported = FALSE,
            revoked = NA,
            status = "revocation_unsupported"
          )
          emit_token_revocation_audit(
            oauth_client,
            which,
            result,
            shiny_session
          )
          return(annotate_token_revocation_span_result(which, result))
        }

        tok_val <- if (which == "access") {
          oauth_token@access_token
        } else {
          oauth_token@refresh_token
        }

        if (!is_valid_string(tok_val)) {
          result <- list(
            supported = TRUE,
            revoked = NA,
            status = "missing_token"
          )
          emit_token_revocation_audit(
            oauth_client,
            which,
            result,
            shiny_session
          )
          return(annotate_token_revocation_span_result(which, result))
        }

        params <- list(token = tok_val)
        params[["token_type_hint"]] <- if (which == "access") {
          "access_token"
        } else {
          "refresh_token"
        }

        req <- httr2::request(url)
        prepared <- apply_direct_client_auth(
          req = req,
          params = params,
          client = auth_client,
          context = "revoke_token"
        )
        req <- prepared[["req"]]
        params <- prepared[["params"]]
        req <- req_apply_authorization_server_mtls(
          req,
          auth_client,
          token = oauth_token
        )

        req <- add_req_defaults(req, client = oauth_client)
        req <- req_no_redirect(req)
        extra_headers <- as.list(auth_client@provider@extra_token_headers)
        if (length(extra_headers)) {
          req <- do.call(httr2::req_headers, c(list(req), extra_headers))
        }
        req <- do.call(httr2::req_body_form, c(list(req), params))
        req <- req_refresh_jwt_client_assertion_on_retry(
          req = req,
          params = params,
          client = auth_client,
          context = "revoke_token",
          body_mode = "form"
        )
        req <- httr2::req_method(req, "POST")
        req <- httr2::req_error(req, is_error = function(resp) FALSE)
        resp <- with_otel_span(
          "shinyOAuth.token.revoke.http",
          {
            resp <- req_with_retry(req)
            otel_record_http_result(resp)
            resp
          },
          attributes = otel_http_attributes(
            method = "POST",
            url = url,
            extra = c(
              list(oauth.phase = "token.revoke"),
              otel_mtls_endpoint_alias_attributes(
                provider = oauth_client@provider,
                endpoint = "revocation_endpoint",
                url = url
              )
            )
          ),
          options = list(kind = "client"),
          mark_ok = FALSE
        )

        redirect_err <- try(
          reject_redirect_response(resp, context = "token_revocation"),
          silent = TRUE
        )
        if (
          inherits(redirect_err, "try-error") || inherits(redirect_err, "error")
        ) {
          status_code <- paste0("http_", httr2::resp_status(resp))
          result <- list(
            supported = TRUE,
            revoked = NA,
            status = status_code
          )
          emit_token_revocation_audit(
            oauth_client,
            which,
            result,
            shiny_session
          )
          return(annotate_token_revocation_span_result(which, result))
        }

        if (httr2::resp_status(resp) != 200L) {
          status_code <- paste0("http_", httr2::resp_status(resp))
          result <- list(
            supported = TRUE,
            revoked = NA,
            status = status_code
          )
          emit_token_revocation_audit(
            oauth_client,
            which,
            result,
            shiny_session
          )
          return(annotate_token_revocation_span_result(which, result))
        }

        result <- list(
          supported = TRUE,
          revoked = TRUE,
          status = "ok"
        )
        emit_token_revocation_audit(
          oauth_client,
          which,
          result,
          shiny_session
        )
        annotate_token_revocation_span_result(which, result)
      },
      attributes = otel_client_attributes(
        client = oauth_client,
        shiny_session = shiny_session,
        async = async_attr,
        phase = "token.revoke",
        extra = list(
          oauth.token.which = which,
          oauth.client_auth_style = otel_client_auth_style(auth_client),
          oauth.extra_token_params_count = 0L,
          oauth.extra_token_headers_count = otel_count_items(
            auth_client@provider@extra_token_headers
          )
        )
      ),
      mark_ok = FALSE,
      parent = if (isTRUE(async_attr)) NULL else NA
    )
  })
}


# 2 Introspect a token ---------------------------------------------------------

#' @title
#' Introspect an OAuth 2.0 token
#'
#' @description
#' Ask the provider to check an access or refresh token. This is called token
#' introspection and requires a configured `introspection_url`. A token may be
#' revoked before its expiry; introspection checks its current status. To require it
#' automatically during login and refresh, set `introspect = TRUE` on
#' [oauth_client()].
#'
#' @details
#' `result[["active"]]` is `TRUE` for an active token, `FALSE` for an inactive
#' token, and `NA` when the result is unknown.
#'
#' Unsupported endpoints, missing tokens, unsuccessful HTTP responses, and
#' unusable response bodies return a descriptive `status`. The provider must
#' return `active` as a JSON boolean. Other types return `"invalid_active"`.
#' Encoded or decoded body limits return `"body_too_large"`; unsupported
#' compression returns `"unsupported_encoding"`. Both leave `active = NA`.
#' Other transport failures and decoding errors raise conditions (or reject
#' the asynchronous promise) instead of returning a status result.
#' Requests use the client's configured credentials and `token_auth_style`.
#'
#' @param client [OAuthClient] object
#' @param token [OAuthToken] object to introspect
#' @param token_kind Which token to introspect: "access" (default) or "refresh".
#' @param async If `TRUE`, return a promise resolving to the result, using
#'   configured mirai daemons or a future plan; mirai takes priority. A
#'   non-sequential backend moves work outside the main R process.
#'   Default `FALSE` waits and returns the result directly.
#'
#' @param shiny_session Optional captured Shiny session details for audit events,
#'   normally supplied by the module.
#'
#' @return A list with fields:
#' - `supported`: logical, `TRUE` when an introspection endpoint is configured.
#' - `active`: logical or `NA`, where `NA` means the provider did not return a
#'   usable RFC 7662 `active` value.
#' - `raw`: parsed introspection response list, or `NULL` when the endpoint is
#'   unsupported or the response could not be parsed.
#' - `status`: machine-readable status such as `"ok"`,
#'   `"introspection_unsupported"`, `"missing_token"`, `"invalid_json"`,
#'   `"missing_active"`, `"invalid_active"`, or `"http_<code>"`.
#'
#' @example inst/examples/token_methods.R
#'
#' @param oauth_client Compatibility alias for `client`. Supply only one spelling.
#' @param oauth_token Compatibility alias for `token`. Supply only one spelling.
#' @param which Compatibility alias for `token_kind`. Supply only one spelling.
#' @export

introspect_token <- function(
  client,
  token,
  token_kind = c("access", "refresh"),
  async = FALSE,
  shiny_session = NULL,
  oauth_client = NULL,
  oauth_token = NULL,
  which = NULL
) {
  which <- resolve_argument_alias(
    token_kind,
    which,
    missing(token_kind),
    missing(which),
    "token_kind",
    "which"
  )
  oauth_token <- resolve_argument_alias(
    token,
    oauth_token,
    missing(token),
    missing(oauth_token),
    "token",
    "oauth_token"
  )
  oauth_client <- resolve_argument_alias(
    client,
    oauth_client,
    missing(client),
    missing(oauth_client),
    "client",
    "oauth_client"
  )
  # Type checks
  S7::check_is_S7(oauth_client, OAuthClient)
  S7::check_is_S7(oauth_token, OAuthToken)
  if (!(is.logical(async) && length(async) == 1 && !is.na(async))) {
    err_input("`async` must be a single non-NA logical.")
  }

  which <- match.arg(which, c("access", "refresh"))
  auth_client <- endpoint_auth_client(oauth_client, "introspection")
  async_attr <- isTRUE(tryCatch(
    shiny_session[["is_async"]],
    error = function(...) {
      NULL
    }
  )) ||
    isTRUE(get_async_session_context()[["is_async"]]) ||
    isTRUE(is_async_worker_context())
  trace_id <- resolve_trace_id()

  with_trace_id(trace_id, {
    if (isTRUE(async)) {
      return(dispatch_token_async(
        function_name = "introspect_token",
        call_args = list(
          oauth_client = oauth_client,
          oauth_token = oauth_token,
          which = which
        ),
        client = oauth_client,
        shiny_session = shiny_session,
        trace_id = trace_id,
        span_name = "shinyOAuth.token.introspect",
        phase = "token.introspect",
        worker_span_name = "shinyOAuth.token.introspect.worker",
        worker_phase = "token.introspect.worker",
        parent_extra = list(
          oauth.token.which = which,
          oauth.client_auth_style = otel_client_auth_style(auth_client),
          oauth.extra_token_params_count = 0L,
          oauth.extra_token_headers_count = otel_count_items(
            auth_client@provider@extra_token_headers
          )
        ),
        worker_extra = list(oauth.token.which = which)
      ))
    }
    with_otel_span(
      "shinyOAuth.token.introspect",
      {
        url <- resolve_provider_endpoint_url(
          oauth_client@provider,
          "introspection_endpoint",
          prefer_mtls = client_uses_mtls_endpoint(
            auth_client,
            token = oauth_token
          )
        ) %||%
          NA_character_
        if (!is_valid_string(url)) {
          result <- list(
            supported = FALSE,
            active = NA,
            raw = NULL,
            status = "introspection_unsupported"
          )
          emit_token_introspection_audit(
            oauth_client,
            which,
            result,
            shiny_session
          )
          return(annotate_token_introspection_span_result(which, result))
        }

        tok_val <- if (which == "access") {
          oauth_token@access_token
        } else {
          oauth_token@refresh_token
        }
        if (!is_valid_string(tok_val)) {
          result <- list(
            supported = TRUE,
            active = NA,
            raw = NULL,
            status = "missing_token"
          )
          emit_token_introspection_audit(
            oauth_client,
            which,
            result,
            shiny_session
          )
          return(annotate_token_introspection_span_result(which, result))
        }

        params <- list(token = tok_val)
        if (which == "refresh") {
          params[["token_type_hint"]] <- "refresh_token"
        } else {
          params[["token_type_hint"]] <- "access_token"
        }

        req <- httr2::request(url)
        prepared <- apply_direct_client_auth(
          req = req,
          params = params,
          client = auth_client,
          context = "introspect_token"
        )
        req <- prepared[["req"]]
        params <- prepared[["params"]]
        req <- req_apply_authorization_server_mtls(
          req,
          auth_client,
          token = oauth_token
        )
        req <- add_req_defaults(req, client = oauth_client)
        req <- req_no_redirect(req)
        extra_headers <- as.list(auth_client@provider@extra_token_headers)
        if (length(extra_headers)) {
          req <- do.call(httr2::req_headers, c(list(req), extra_headers))
        }
        req <- do.call(httr2::req_body_form, c(list(req), params))
        req <- req_refresh_jwt_client_assertion_on_retry(
          req = req,
          params = params,
          client = auth_client,
          context = "introspect_token",
          body_mode = "form"
        )
        req <- httr2::req_method(req, "POST")
        req <- httr2::req_error(req, is_error = function(resp) FALSE)
        resp <- tryCatch(
          with_otel_span(
            "shinyOAuth.token.introspect.http",
            {
              resp <- req_with_retry(req)
              otel_record_http_result(resp)
              resp
            },
            attributes = otel_http_attributes(
              method = "POST",
              url = url,
              extra = c(
                list(oauth.phase = "token.introspect"),
                otel_mtls_endpoint_alias_attributes(
                  provider = oauth_client@provider,
                  endpoint = "introspection_endpoint",
                  url = url
                )
              )
            ),
            options = list(kind = "client"),
            mark_ok = FALSE
          ),
          shinyOAuth_parse_error = function(e) {
            if (
              !isTRUE(
                e[["context"]][["reason"]] %in%
                  c("body_too_large", "unsupported_encoding")
              )
            ) {
              stop(e)
            }
            e
          }
        )
        if (inherits(resp, "shinyOAuth_parse_error")) {
          result <- list(
            supported = TRUE,
            active = NA,
            raw = NULL,
            status = resp[["context"]][["reason"]]
          )
          emit_token_introspection_audit(
            oauth_client,
            which,
            result,
            shiny_session
          )
          return(annotate_token_introspection_span_result(which, result))
        }

        redirect_err <- try(
          reject_redirect_response(resp, context = "token_introspection"),
          silent = TRUE
        )
        if (
          inherits(redirect_err, "try-error") || inherits(redirect_err, "error")
        ) {
          result <- list(
            supported = TRUE,
            active = NA,
            raw = NULL,
            status = paste0("http_", httr2::resp_status(resp))
          )
          emit_token_introspection_audit(
            oauth_client,
            which,
            result,
            shiny_session
          )
          return(annotate_token_introspection_span_result(which, result))
        }

        if (httr2::resp_status(resp) != 200L) {
          result <- list(
            supported = TRUE,
            active = NA,
            raw = NULL,
            status = paste0("http_", httr2::resp_status(resp))
          )
          emit_token_introspection_audit(
            oauth_client,
            which,
            result,
            shiny_session
          )
          return(annotate_token_introspection_span_result(which, result))
        }
        raw <- NULL
        active <- NA
        status <- "ok"
        size_ok <- try(
          check_resp_body_size(resp, context = "introspection"),
          silent = TRUE
        )
        if (inherits(size_ok, "try-error")) {
          result <- list(
            supported = TRUE,
            active = NA,
            raw = NULL,
            status = "body_too_large"
          )
          emit_token_introspection_audit(
            oauth_client,
            which,
            result,
            shiny_session
          )
          return(annotate_token_introspection_span_result(which, result))
        }

        body_txt <- httr2::resp_body_string(resp)
        body_trimmed <- trimws(body_txt)
        parsed <- try(
          {
            if (!response_has_json_media_type(resp)) {
              err_parse("Introspection response must use a JSON media type")
            }
            reject_duplicate_json_object_members(
              body_txt,
              "Introspection response JSON"
            )
            value <- jsonlite::parse_json(body_txt, simplifyVector = FALSE)
            if ("scope" %in% names(value)) {
              validate_response_scope(
                value[["scope"]],
                allow_empty = client_uses_smart_scopes(oauth_client) ||
                  length(effective_client_scopes(oauth_client)) == 0L
              )
            }
            value
          },
          silent = TRUE
        )

        if (
          inherits(parsed, "try-error") ||
            !is.list(parsed) ||
            is.data.frame(parsed) ||
            !startsWith(body_trimmed, "{")
        ) {
          status <- "invalid_json"
          raw <- NULL
        } else {
          raw <- parsed
          if (is.null(raw[["active"]])) {
            status <- "missing_active"
          } else {
            active <- coerce_introspection_active(raw[["active"]])
            if (is.na(active)) {
              status <- "invalid_active"
            }
          }
        }

        if (identical(status, "ok") && is.null(raw)) {
          status <- "invalid_json"
        }
        if (identical(status, "ok") && is.na(active)) {
          status <- "missing_active"
        }

        result <- list(
          supported = TRUE,
          active = active,
          raw = raw,
          status = status
        )

        emit_token_introspection_audit(
          oauth_client,
          which,
          result,
          shiny_session
        )
        annotate_token_introspection_span_result(which, result)
      },
      attributes = otel_client_attributes(
        client = oauth_client,
        shiny_session = shiny_session,
        async = async_attr,
        phase = "token.introspect",
        extra = list(
          oauth.token.which = which,
          oauth.client_auth_style = otel_client_auth_style(auth_client),
          oauth.extra_token_params_count = 0L,
          oauth.extra_token_headers_count = otel_count_items(
            auth_client@provider@extra_token_headers
          )
        )
      ),
      mark_ok = FALSE,
      parent = if (isTRUE(async_attr)) NULL else NA
    )
  })
}


# 3 Refresh a token ------------------------------------------------------------

#' @title
#' Refresh an OAuth 2.0 token
#'
#' @description
#' Obtains a new access token using a refresh token, without an interactive login.
#' This low-level helper returns a new [OAuthToken]; it does not replace the input
#' object. [oauth_module_server()] and [oauth_connections_server()] manage token
#' replacement and automatic refresh for their connections.
#'
#' @details
#' When requesting OIDC `offline_access` at login, set
#' `extra_auth_params = list(prompt = "consent")` on the provider unless it
#' allows offline access under other conditions. SMART OIDC adds this prompt
#' by default. The provider decides whether to issue a refresh token.
#'
#' The provider may replace the refresh token too; otherwise the old refresh
#' token is kept. Required userinfo is fetched again, and configured client
#' introspection must succeed before the refreshed token is returned.
#'
#' For ordinary OAuth clients, refresh explicitly requests the token's retained
#' `granted_scopes` when known. This preserves prior scope reductions and makes
#' an omitted response `scope` refer to that requested set. Tokens without known
#' scopes omit the request parameter. SMART uses its own original-grant rules.
#'
#' OIDC refresh responses may omit the ID token, in which case the original is
#' kept. If a new ID token is returned, an original must be available and the
#' subject, issuer, and audience must remain consistent, as must `auth_time`
#' and nonce when applicable. Full signature and
#' claim validation runs when `id_token_validation = TRUE`. Userinfo is checked
#' against a validated ID token when both are available;
#' `userinfo_id_token_match = TRUE` requires that baseline.
#'
#' Refresh preserves the original interactive login time. The module's
#' `reauth_after_seconds` sets a separate limit on that login's age.
#' A returned ID token must have an `iat` at or after the refresh request start,
#' allowing the provider's configured clock leeway and same-second issuance.
#'
#' Within one R process, overlapping asynchronous calls for the same client and
#' refresh token share one promise and result. Token snapshots, client settings,
#' and validation options must match; conflicting calls fail before dispatch.
#' A synchronous or reentrant call while that refresh is pending raises an error.
#' Coordination covers one R process; completed results are not cached. The module
#' manages token replacement and checks that the result still belongs to the current
#' login. Direct calls return a value object without that session-level assignment.
#'
#' Refresh errors carry a non-secret `refresh_credential_outcome` field:
#' `"not_consumed"`, `"consumed"`, `"possibly_consumed"`, or `"rejected"`.
#' Only `"not_consumed"` permits retrying the input refresh credential. Other
#' outcomes, including an unavailable worker result, require new authorization.
#' The module applies this rule automatically, even with indefinite sessions;
#' unvalidated access or identity data is never accepted.
#'
#' @param client [OAuthClient] object
#' @param token [OAuthToken] object containing the refresh token
#' @param async If `TRUE`, return a promise resolving to the result, using
#'   configured mirai daemons or a future plan; mirai takes priority. A
#'   non-sequential backend moves work outside the main R process.
#'   Default `FALSE` waits and returns the result directly.
#'
#' @param introspect `NULL` (default) or a logical. After a successful refresh,
#'   introspect the new access token when either this argument is `TRUE` or the
#'   client was configured with `introspect = TRUE`. A per-call `FALSE` cannot
#'   disable a configured client requirement. When enabled, refresh fails if
#'   introspection is unsupported, inactive, or missing required
#'   `introspection_checks`. The raw introspection result is not stored
#'   separately, but a successful introspection response may backfill
#'   `token@cnf`.
#' @param shiny_session Optional captured Shiny session details for audit events,
#'   normally supplied by the module.
#'
#' @return An updated [OAuthToken] object with refreshed credentials.
#'
#'   Updated fields:
#'   - `access_token`: Always updated to the fresh token
#'   - `expires_at`: Computed from `expires_in` when provided; otherwise a
#'     fallback lifetime set by `shinyOAuth.default_expires_in` (3600 seconds by default)
#'   - `refresh_token`: Updated if the provider rotates it; otherwise preserved
#'   - `id_token`: Updated only if the provider returns one (and it validates);
#'     otherwise the latest stored ID token is preserved
#'   - `original_id_token`: Retained from login for continuity checks, even if
#'     intermediate refresh ID tokens omit `nonce` or `auth_time`
#'   - `userinfo`: Refreshed if `userinfo_required = TRUE`; otherwise preserved
#'   - `extra_fields`: Replaced by the additional parameters in the refresh
#'     response, or an empty list if none are returned. Not merged with earlier
#'     responses; explicit JSON `null` values remain named `NULL` entries.
#'   - `initial_extra_fields`: Preserved from the initial code exchange. This
#'     historical snapshot does not establish current access permissions.
#'   - `cnf`: Updated from the token response when present, and may be
#'     backfilled from refresh-time introspection when enabled. When the
#'     refresh response omits new observable `cnf`, shinyOAuth does not carry
#'     forward a prior `x5t#S256` thumbprint onto the refreshed token; mTLS
#'     sender-constrained state is kept only when the new token or its
#'     introspection response supplies fresh `cnf`
#'
#'   Refresh fails if a new ID token fails validation, or if the UserInfo subject
#'   differs from the new ID token's subject. Validation includes issuer,
#'   audience, expiry and agreement with the original login's subject.
#'   In `oauth_module_server()`, this clears the session and sets
#'   `authenticated = FALSE`, unless
#'   `indefinite_session = TRUE` keeps it with `token_stale = TRUE`.
#'
#' @example inst/examples/token_methods.R
#'
#' @param oauth_client Compatibility alias for `client`. Supply only one spelling.
#' @export

refresh_token <- function(
  client,
  token,
  async = FALSE,
  introspect = NULL,
  shiny_session = NULL,
  oauth_client = NULL
) {
  oauth_client <- resolve_argument_alias(
    client,
    oauth_client,
    missing(client),
    missing(oauth_client),
    "client",
    "oauth_client"
  )
  refresh_token_dispatch(oauth_client, token, async, introspect, shiny_session)
}

# The manager supplies an explicit, validated scope request. Legacy refresh
# calls keep their original public interface. Generic OAuth retains known scopes;
# SMART refreshes explicitly request a limit only after the grant narrows.
refresh_token_dispatch <- function(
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
  if (token_targets_configured(oauth_client) && is.null(target_request)) {
    limits <- token_target_limits(oauth_client)
    limits[[
      oauth_client@token_target_default
    ]] <- token_target_operation_scopes(
      oauth_client,
      oauth_client@token_target_default,
      token@granted_scopes
    )
    target_request <- token_target_request(
      oauth_client,
      limits = limits,
      scopes = scope_request[["scopes"]]
    )
    scope_request <- NULL
  }
  target_request <- validate_token_target_request(oauth_client, target_request)
  if (!is.null(target_request) && !is.null(scope_request)) {
    err_config("Conflicting refresh scope requests")
  }
  scope_request <- validate_refresh_scope_request(
    oauth_client,
    token,
    scope_request
  )
  if (!(is.logical(async) && length(async) == 1L && !is.na(async))) {
    err_input("`async` must be a single non-NA logical.")
  }
  if (
    !is.null(introspect) &&
      !(is.logical(introspect) &&
        length(introspect) == 1L &&
        !is.na(introspect))
  ) {
    err_input("`introspect` must be NULL or a single non-NA logical.")
  }
  if (!is_valid_string(token@refresh_token)) {
    err_input("No refresh token available")
  }
  effective_introspect <- isTRUE(oauth_client@introspect) || isTRUE(introspect)
  key <- refresh_flight_key(oauth_client, token)
  flights <- refresh_flights[["active"]]
  active <- flights[[key]]
  policy_options <- capture_async_options()
  if (!is.null(active)) {
    if (!isTRUE(async) || is.null(active[["promise"]])) {
      err_token(
        "Refresh already in progress; await the outstanding async refresh"
      )
    }
    if (
      !identical(active[["client"]], oauth_client) ||
        !identical(active[["token"]], token) ||
        !identical(active[["introspect"]], effective_introspect) ||
        !identical(active[["scope_request"]], scope_request) ||
        !identical(active[["target_request"]], target_request) ||
        !identical(active[["capture_rejected"]], .capture_rejected) ||
        !identical(active[["options"]], policy_options)
    ) {
      err_token(
        "Refresh already in progress with different token or validation settings"
      )
    }
    return(active[["promise"]])
  }

  flight <- new.env(parent = emptyenv())
  flight[["client"]] <- oauth_client
  flight[["token"]] <- token
  flight[["introspect"]] <- effective_introspect
  flight[["scope_request"]] <- scope_request
  flight[["target_request"]] <- target_request
  flight[["capture_rejected"]] <- .capture_rejected
  flight[["options"]] <- policy_options
  flights[[key]] <- flight
  release <- function() {
    # An older completion must never remove a newer operation's lock.
    if (identical(flights[[key]], flight)) {
      rm(list = key, envir = flights)
    }
  }
  deferred <- FALSE
  on.exit(if (!deferred) release(), add = TRUE)
  result <- tryCatch(
    {
      args <- list(
        oauth_client = oauth_client,
        token = token,
        async = async,
        introspect = effective_introspect,
        shiny_session = shiny_session
      )
      if (!is.null(scope_request)) {
        args[["scope_request"]] <- scope_request
      }
      if (!is.null(target_request)) {
        args[["target_request"]] <- target_request
      }
      if (isTRUE(.capture_rejected)) {
        args[[".capture_rejected"]] <- TRUE
      }
      do.call(refresh_token_impl, args)
    },
    error = function(e) stop(refresh_outcome_error(e, "not_consumed"))
  )
  if (isTRUE(async) && promises::is.promise(result)) {
    flight[["promise"]] <- promises::then(
      result,
      onFulfilled = function(value) {
        release()
        value
      },
      onRejected = function(error) {
        release()
        stop(refresh_outcome_error(error, "possibly_consumed"))
      }
    )
    deferred <- TRUE
    return(flight[["promise"]])
  }
  result
}
