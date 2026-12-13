# 1 Fetch a user profile -------------------------------------------------------

#' Fetch a user's profile (UserInfo)
#'
#' @description
#' Retrieve profile information using the user's access token. Call this when
#' fetching a profile on demand, reloading profile fields, or managing tokens
#' outside the Shiny module. It returns the provider's profile as an R list.
#' The Shiny module fetches and stores this information during login when
#' `userinfo_required = TRUE`; that result is available as `auth[["token"]]@userinfo`.
#'
#' @details
#' Pass the client and complete [OAuthToken] from login, for example
#' `get_userinfo(client, auth[["token"]])`. The provider needs a `userinfo_url`.
#' For OIDC, shinyOAuth checks that the returned profile belongs to the validated
#' login. A raw access-token string cannot provide that identity check.
#'
#' `userinfo_required = FALSE` disables automatic profile retrieval.
#' Manual retrieval applies the same `claims_validation` policy as login and
#' refresh. For example, if the client requires `email_verified = TRUE` and
#' uses `"strict"`, reloading a profile that no longer meets that requirement
#' raises a UserInfo error.
#'
#' @section Advanced response validation:
#' Normal JSON profiles and signed JWT profiles are supported; encrypted UserInfo
#' is not. `userinfo_signed_jwt_required` requires a signed response using
#' `userinfo_allowed_algs`. `userinfo_jwt_required_time_claims` can require expiry
#' and other time claims; present time claims are always checked.
#'
#' By default, OIDC providers with a UserInfo endpoint require a validated identity
#' token, including for manual retrieval. Explicit `userinfo_id_token_match = FALSE`
#' allows retrieval without one, but when both are available their `sub` values
#' must always match. Standard profile fields are checked for the expected JSON
#' types; extension fields retain their provider-defined values.
#'
#' For DPoP or mTLS-bound tokens, the client supplies the matching signing key or
#' certificate. See the
#' [advanced security vignette](https://lukakoning.github.io/shinyOAuth/articles/advanced-security.html)
#' for those configurations.
#'
#' @param client [OAuthClient] object. The client must have a
#' `userinfo_url` configured in its [OAuthProvider].
#' @param token Either an [OAuthToken] object or a raw access token string.
#' @param token_type Optional override for the access token type when `token`
#'   is provided as a raw string. Supported values are `Bearer` and `DPoP`.
#' @param shiny_session Optional captured Shiny session details for audit events,
#'   normally supplied by the module.
#'
#' @return A list containing the user information returned by the provider.
#'   For JSON responses, arrays are simplified to vectors or data frames where
#'   possible. Signed JWT responses retain arrays as lists.
#'
#' @example inst/examples/token_methods.R
#'
#' @param oauth_client Compatibility alias for `client`. Supply only one spelling.
#' @export
get_userinfo <- function(
  client,
  token,
  token_type = NULL,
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
  S7::check_is_S7(oauth_client, OAuthClient)

  baseline_token <- NULL

  if (S7::S7_inherits(token, class = OAuthToken)) {
    baseline_token <- token
    access_token <- token@access_token
  } else {
    access_token <- token
  }

  if (!is_valid_string(access_token)) {
    err_input("access_token must be a non-empty string")
  }

  if (!is_valid_string(oauth_client@provider@userinfo_url)) {
    err_config("provider userinfo_url is not configured")
  }

  token_info <- resolve_client_bearer_token(
    token = token,
    token_type = token_type
  )
  effective_token_type <- token_info[["token_type"]]

  userinfo_url <- resolve_provider_endpoint_url(
    oauth_client@provider,
    "userinfo_endpoint",
    prefer_mtls = token_requires_mtls_sender_constraint(token, oauth_client)
  )

  with_trace_id(
    NULL,
    with_otel_span(
      "shinyOAuth.userinfo",
      {
        resp <- send_userinfo_request(
          oauth_client,
          token,
          token_info,
          userinfo_url
        )

        ui <- parse_userinfo_response(oauth_client, resp, shiny_session)

        otel_set_span_attributes(
          attributes = list(
            oauth.userinfo.subject_present = isTRUE(
              is_valid_string(ui[["sub"]])
            )
          )
        )

        # OIDC Core §5.3: "The sub Claim MUST always be returned in the UserInfo
        # Response." Enforce for OIDC providers; leave generic OAuth profile
        # endpoints alone even when their RFC 8414 metadata has an issuer.
        if (provider_uses_oidc(oauth_client@provider)) {
          if (!is_valid_oidc_sub(ui[["sub"]])) {
            audit_userinfo_event(
              oauth_client,
              status = "userinfo_missing_sub",
              shiny_session = shiny_session
            )
            err_userinfo(c(
              "x" = "UserInfo response has a missing or invalid 'sub' claim",
              "i" = "OIDC sub values must contain 1 to 255 ASCII characters"
            ))
          }
        }

        enforce_userinfo_id_token_subject_match(
          oauth_client,
          userinfo = ui,
          token = baseline_token
        )

        # Emit the success audit event only after any required UserInfo / ID
        # token subject binding has passed, and normalize selector output the
        # same way the strict match path does.
        subject <- normalize_userinfo_subject_value(
          try(
            oauth_client@provider@userinfo_id_selector(ui),
            silent = TRUE
          ),
          strict = FALSE
        )
        audit_userinfo_event(
          oauth_client,
          status = "ok",
          sub = subject,
          shiny_session = shiny_session
        )

        ui
      },
      attributes = otel_client_attributes(
        client = oauth_client,
        shiny_session = shiny_session,
        phase = "userinfo",
        extra = c(
          list(
            oauth.userinfo.jwt_required = isTRUE(
              oauth_client@provider@userinfo_signed_jwt_required
            )
          ),
          otel_sender_constraint_token_attributes(
            client = oauth_client,
            token = token,
            effective_token_type = effective_token_type
          )
        )
      )
    )
  )
}

# 2 Request a profile and record the result ------------------------------------

#' Request a profile from the UserInfo endpoint
#'
#' Use the same sender binding as the access token. Disable redirects and report
#' HTTP status failures separately from transport errors.
#'
#' @param oauth_client Client configured for the UserInfo endpoint.
#' @param token Access token string or OAuth token.
#' @param token_info Resolved access token and effective token type.
#' @param userinfo_url Endpoint selected for this client and token.
#' @return A successful HTTP response ready for content validation.
#' @keywords internal
#' @noRd
send_userinfo_request <- function(
  oauth_client,
  token,
  token_info,
  userinfo_url
) {
  effective_token_type <- token_info[["token_type"]]
  req <- resource_req(
    token = token,
    url = userinfo_url,
    follow_redirect = NULL,
    client = oauth_client,
    token_type = effective_token_type
  )

  resp <- with_otel_span(
    "shinyOAuth.userinfo.http",
    {
      if (is_dpop_token_type(effective_token_type %||% NA_character_)) {
        resp <- req_with_dpop_retry(
          req,
          oauth_client,
          access_token = token_info[["access_token"]],
          idempotent = TRUE
        )
      } else {
        resp <- req_with_retry(req, idempotent = TRUE)
      }
      otel_record_http_result(resp)
      resp
    },
    attributes = otel_http_attributes(
      method = "GET",
      url = userinfo_url,
      extra = c(
        list(oauth.phase = "userinfo"),
        otel_mtls_endpoint_alias_attributes(
          provider = oauth_client@provider,
          endpoint = "userinfo_endpoint",
          url = userinfo_url
        )
      )
    ),
    options = list(kind = "client"),
    mark_ok = FALSE
  )

  reject_redirect_response(resp, context = "userinfo")
  if (httr2::resp_status(resp) != 200L) {
    err_http(
      c("x" = "Failed to get user info"),
      resp,
      context = list(phase = "userinfo")
    )
  }
  resp
}

#' Emit a UserInfo audit event
#'
#' Used by both plain JSON and signed JWT UserInfo flows.
#'
#' @param oauth_client OAuth client associated with the request.
#' @param status Status label for the UserInfo operation.
#' @param sub Optional subject value.
#' @param shiny_session Optional Shiny session context.
#' @param extra Named list of additional audit fields.
#' @return Invisibly returns `NULL`.
#' @keywords internal
#' @noRd
audit_userinfo_event <- function(
  oauth_client,
  status,
  sub = NULL,
  shiny_session = NULL,
  extra = list()
) {
  try(
    audit_event(
      "userinfo",
      context = c(
        list(
          provider = oauth_client@provider@name %||% NA_character_,
          issuer = oauth_client@provider@issuer %||% NA_character_,
          client_id_digest = string_digest(oauth_client@client_id),
          sub_digest = string_digest(sub),
          status = status
        ),
        extra
      ),
      shiny_session = shiny_session
    ),
    silent = TRUE
  )

  invisible(NULL)
}
