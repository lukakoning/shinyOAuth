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

        # Detect Content-Type to handle JWT-encoded userinfo (OIDC Core §5.3.2)
        resp_ct <- otel_http_content_type(resp = resp)
        is_jwt_response <- is_valid_string(resp_ct) &&
          identical(tolower(resp_ct), "application/jwt")

        otel_set_span_attributes(
          attributes = list(
            oauth.userinfo.jwt_response = isTRUE(is_jwt_response)
          )
        )

        require_signed <- isTRUE(
          oauth_client@provider@userinfo_signed_jwt_required
        )

        # Enforce signed JWT requirement: if the provider mandates application/jwt
        # but the response is not application/jwt, fail immediately.
        if (require_signed && !is_jwt_response) {
          audit_userinfo_event(
            oauth_client,
            status = "userinfo_not_jwt",
            shiny_session = shiny_session,
            extra = list(
              content_type = if (is_valid_string(resp_ct)) {
                resp_ct
              } else {
                NA_character_
              }
            )
          )
          err_userinfo(c(
            "x" = "UserInfo response is not application/jwt but signed JWT is required",
            "i" = paste0(
              "Content-Type: ",
              if (is_valid_string(resp_ct)) resp_ct else "<not available>"
            ),
            "i" = "The provider's userinfo_signed_jwt_required = TRUE mandates a signed JWT response",
            "i" = "Verify the provider is configured to return signed JWTs from its userinfo endpoint"
          ))
        }

        # Guard against oversized responses before parsing
        check_resp_body_size(resp, context = "userinfo")

        # Parse from response
        if (is_jwt_response) {
          ui <- try(
            decode_userinfo_jwt(
              resp,
              oauth_client,
              shiny_session = shiny_session
            ),
            silent = TRUE
          )
        } else {
          ui <- try(
            {
              if (!response_has_json_media_type(resp)) {
                err_parse("UserInfo response must use a JSON media type")
              }
              body_txt <- httr2::resp_body_string(resp)
              reject_duplicate_json_object_members(
                body_txt,
                "UserInfo response JSON"
              )
              assert_json_text_is_object(body_txt, "UserInfo response JSON")
              jsonlite::parse_json(body_txt, simplifyVector = FALSE)
            },
            silent = TRUE
          )
        }
        if (inherits(ui, "try-error")) {
          parser_error <- attr(ui, "condition", exact = TRUE)
          if (
            is_jwt_response &&
              inherits(parser_error, "shinyOAuth_userinfo_error")
          ) {
            jwt_body <- try(httr2::resp_body_string(resp), silent = TRUE)
            if (inherits(jwt_body, "try-error")) {
              jwt_body <- NULL
            }
            audit_userinfo_event(
              oauth_client,
              status = "parse_error",
              shiny_session = shiny_session,
              extra = c(
                list(parse = "jwt"),
                safe_parse_failure_context(
                  jwt_body,
                  "userinfo_jwt",
                  parser_error
                )
              )
            )
            stop(parser_error)
          }

          # Extract non-sensitive context to aid debugging without leaking tokens
          url <- try(httr2::resp_url(resp), silent = TRUE)
          if (inherits(url, "try-error")) {
            url <- NA_character_
          }
          status <- try(httr2::resp_status(resp), silent = TRUE)
          if (inherits(status, "try-error")) {
            status <- NA_integer_
          }
          ct <- resp_ct %||% NA_character_
          body_str <- try(httr2::resp_body_string(resp), silent = TRUE)
          if (inherits(body_str, "try-error")) {
            body_str <- NA_character_
          }
          parse_type <- if (is_jwt_response) "jwt" else "json"
          parse_context <- safe_parse_failure_context(
            body_str,
            paste0("userinfo_", parse_type),
            parser_error
          )

          # Emit audit event even on parse failures
          audit_userinfo_event(
            oauth_client,
            status = "parse_error",
            shiny_session = shiny_session,
            extra = c(
              list(
                http_status = status,
                url = url,
                content_type = ct,
                parse = parse_type
              ),
              parse_context
            )
          )

          err_userinfo(
            c(
              "x" = if (is_jwt_response) {
                "Failed to parse userinfo response as JWT"
              } else {
                "Failed to parse userinfo response as JSON"
              },
              "i" = if (is_valid_string(ct)) {
                paste0("Content-Type: ", ct)
              } else {
                NULL
              },
              "i" = if (!is.na(status)) paste0("Status: ", status) else NULL,
              "i" = if (allow_expose_error_body() && is_valid_string(url)) {
                paste0("URL: ", otel_http_url_full(url))
              } else {
                NULL
              }
            ),
            context = c(
              list(
                parse = parse_type,
                http_status = status,
                url = url,
                content_type = ct
              ),
              parse_context
            )
          )
        }

        if (!is_jwt_response) {
          validate_userinfo_json_claim_types(ui, oauth_client, shiny_session)
        }
        validate_essential_claims(oauth_client, ui, "userinfo")
        if (!is_jwt_response) {
          ui <- jsonlite::parse_json(body_txt, simplifyVector = TRUE)
        }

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

#' Validate protocol-sensitive JSON UserInfo claim types
#'
#' Checks the subject and standard claim types before claim-policy validation.
#' @param claims UserInfo claims parsed without simplifying JSON arrays.
#' @param oauth_client OAuth client associated with the response.
#' @param shiny_session Optional Shiny session context for audit events.
#' @return Invisibly returns `TRUE`, or raises a UserInfo error.
#' @keywords internal
#' @noRd
validate_userinfo_json_claim_types <- function(
  claims,
  oauth_client,
  shiny_session = NULL
) {
  if (!provider_uses_oidc(oauth_client@provider)) {
    return(invisible(TRUE))
  }
  if (!is_valid_oidc_sub(claims[["sub"]])) {
    audit_userinfo_event(
      oauth_client,
      status = "userinfo_missing_sub",
      shiny_session = shiny_session
    )
    err_userinfo("UserInfo response has a missing or invalid 'sub' claim")
  }
  validate_oidc_standard_claim_types(claims, err_userinfo, "UserInfo")
  invisible(TRUE)
}
