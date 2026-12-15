# 1 Parse the UserInfo response ------------------------------------------------

#' Read the profile under the provider's response policy
#'
#' Check the media type and size before decoding. Validate the original claim
#' types and requested claims before returning a simplified JSON profile.
#'
#' @param oauth_client Client whose provider supplies the response policy.
#' @param resp Successful HTTP response from UserInfo.
#' @param shiny_session Session context for audit events, if available.
#' @return UserInfo claims from a JSON document or verified signed response.
#' @keywords internal
#' @noRd
parse_userinfo_response <- function(oauth_client, resp, shiny_session) {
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

  check_resp_body_size(resp, context = "userinfo")

  ui <- tryCatch(
    {
      if (is_jwt_response) {
        decode_userinfo_jwt(resp, oauth_client, shiny_session = shiny_session)
      } else {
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
      }
    },
    error = function(e) {
      report_userinfo_parse_failure(
        oauth_client,
        resp,
        resp_ct,
        is_jwt_response,
        e,
        shiny_session
      )
    }
  )
  # Validate before JSON simplification can turn an array into a scalar.
  if (!is_jwt_response) {
    validate_userinfo_json_claim_types(ui, oauth_client, shiny_session)
  }
  validate_essential_claims(oauth_client, ui, "userinfo")
  if (is_jwt_response) {
    return(ui)
  }
  jsonlite::parse_json(body_txt, simplifyVector = TRUE)
}

#' Audit a UserInfo parsing failure and raise the public error
#'
#' Preserve typed signature failures and report other decoding failures with the
#' response metadata allowed by the diagnostic policy.
#'
#' @param oauth_client Client that requested UserInfo.
#' @param resp Response that could not be decoded.
#' @param resp_ct Response content type.
#' @param is_jwt_response Whether the response uses the signed JWT media type.
#' @param parser_error Original parsing or signature validation error.
#' @param shiny_session Session context for audit events, if available.
#' @return No return value. Raises a UserInfo error.
#' @keywords internal
#' @noRd
report_userinfo_parse_failure <- function(
  oauth_client,
  resp,
  resp_ct,
  is_jwt_response,
  parser_error,
  shiny_session
) {
  if (
    is_jwt_response &&
      inherits(parser_error, "shinyOAuth_userinfo_error")
  ) {
    jwt_body <- tryCatch(httr2::resp_body_string(resp), error = function(...) {
      NULL
    })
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

  url <- tryCatch(httr2::resp_url(resp), error = function(...) NA_character_)
  status <- tryCatch(httr2::resp_status(resp), error = function(...) {
    NA_integer_
  })
  ct <- resp_ct %||% NA_character_
  body_str <- tryCatch(httr2::resp_body_string(resp), error = function(...) {
    NA_character_
  })
  parse_type <- if (is_jwt_response) "jwt" else "json"
  parse_context <- safe_parse_failure_context(
    body_str,
    paste0("userinfo_", parse_type),
    parser_error
  )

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
