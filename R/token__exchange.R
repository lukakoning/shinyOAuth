# 1 Exchange the authorization code --------------------------------------------

#' Exchange the authorization code for tokens
#'
#' Performs the first token request after callback validation succeeds. Used by
#' `handle_callback_internal()` once state, browser, and issuer checks pass.
#'
#' @param client [OAuthClient] used for endpoint resolution and client
#'   authentication.
#' @param code Authorization code to exchange.
#' @param code_verifier PKCE verifier, when PKCE is enabled.
#' @param shiny_session Optional Shiny session context.
#' @return A parsed token response list.
#' @keywords internal
#' @noRd
swap_code_for_token_set <- function(
  client,
  code,
  code_verifier,
  shiny_session = NULL,
  target_request = NULL
) {
  S7::check_is_S7(client, class = OAuthClient)

  with_otel_span(
    "shinyOAuth.token.exchange",
    {
      params <- list(
        grant_type = "authorization_code",
        code = code,
        redirect_uri = client@redirect_uri,
        code_verifier = code_verifier
      )
      target_request <- validate_token_target_request(
        client,
        target_request %||% token_target_request(client)
      )
      params <- utils::modifyList(
        params,
        token_target_parameters(client, target_request)
      )
      if (length(client@resource) > 0) {
        params[["resource"]] <- client@resource
      }

      if (length(client@provider@extra_token_params) > 0) {
        params <- merge_token_extra_params(
          params,
          client@provider@extra_token_params
        )
      }

      auth_client <- endpoint_auth_client(client, "token")
      token_url <- resolve_provider_endpoint_url(
        client@provider,
        "token_endpoint",
        prefer_mtls = client_uses_mtls_endpoint(auth_client)
      )

      req <- httr2::request(token_url)
      prepared <- apply_direct_client_auth(
        req = req,
        params = params,
        client = auth_client,
        context = "token_exchange"
      )
      req <- prepared[["req"]]
      params <- prepared[["params"]]
      req <- req_apply_authorization_server_mtls(req, auth_client)

      # Apply defaults first; disable redirects to prevent leaking secrets
      req <- add_req_defaults(req, client = client)
      req <- req_no_redirect(req)

      # Add any extra token headers without using rlang splicing so tests can stub
      extra_headers <- as.list(auth_client@provider@extra_token_headers)
      if (length(extra_headers) > 0) {
        req <- do.call(httr2::req_headers, c(list(req), extra_headers))
      }

      # Drop NULL entries (e.g., code_verifier when PKCE disabled) before adding form body
      params <- compact_list(params)

      # Add form body without using !!! so it works with simple stubs
      req <- req_body_form_encoded(req, params)
      req <- req_refresh_jwt_client_assertion_on_retry(
        req = req,
        params = params,
        client = auth_client,
        context = "token_exchange",
        body_mode = "encoded"
      )
      req <- httr2::req_method(req, "POST")

      resp <- with_otel_span(
        "shinyOAuth.token.exchange.http",
        {
          # Token exchange consumes a single-use authorization code; do not retry.
          # When DPoP is enabled, req_with_dpop_retry() may regenerate the
          # proof once if the authorization server challenges with DPoP-Nonce.
          resp <- req_with_dpop_retry(req, client, idempotent = FALSE)
          otel_record_http_result(resp)
          resp
        },
        attributes = otel_http_attributes(
          method = "POST",
          url = token_url,
          extra = c(
            list(oauth.phase = "token.exchange"),
            otel_mtls_endpoint_alias_attributes(
              provider = client@provider,
              endpoint = "token_endpoint",
              url = token_url
            )
          )
        ),
        options = list(kind = "client"),
        mark_ok = FALSE
      )
      # Security: reject redirect responses to prevent credential leakage
      reject_redirect_response(resp, context = "token_exchange")
      if (httr2::resp_status(resp) != 200L) {
        err_http(
          "Token exchange failed: successful token responses require HTTP 200",
          resp,
          context = list(phase = "exchange_code")
        )
      }

      token_set <- parse_token_response(
        resp,
        allow_empty_scope = client_uses_smart_scopes(client) ||
          length(effective_client_scopes(client)) == 0L
      )

      # Some providers return expires_in as a character string (e.g., form-encoded
      # responses or JSON where the value is quoted). Convert digit-only strings to
      # numeric prior to validation to avoid false negatives.
      if (!is.null(token_set[["expires_in"]])) {
        token_set[["expires_in"]] <- coerce_expires_in(
          token_set[["expires_in"]]
        )
      }

      otel_set_span_attributes(
        attributes = otel_token_response_attributes(
          token_set,
          client = client
        )
      )

      # Verify 'access_token' is present in response
      if (!is_valid_string(token_set[["access_token"]])) {
        err_token("Token response missing access_token")
      }
      if (!is_valid_access_token(token_set[["access_token"]])) {
        err_token("Token response access_token contains invalid characters")
      }

      # If ID token is required, verify it's present
      if (
        (isTRUE(client@provider@id_token_required) ||
          isTRUE(client@provider@id_token_validation)) &&
          !is_valid_string(token_set[["id_token"]])
      ) {
        err_id_token("ID token required but missing from token response")
      }

      # Verify expires at is valid if present
      if (!is.null(token_set[["expires_in"]])) {
        if (
          !is.numeric(token_set[["expires_in"]]) ||
            length(token_set[["expires_in"]]) != 1L ||
            !is.finite(token_set[["expires_in"]]) ||
            token_set[["expires_in"]] < 0
        ) {
          err_token("Invalid expires_in in token response")
        }

        if (token_set[["expires_in"]] <= 0) {
          warn_about_nonpositive_expires_in(
            token_set[["expires_in"]],
            phase = "exchange_code"
          )
        }
      }

      token_set
    },
    attributes = otel_client_attributes(
      client = client,
      shiny_session = shiny_session,
      phase = "token.exchange",
      extra = list(
        oauth.used_pkce = is_valid_string(code_verifier),
        oauth.client_auth_style = otel_client_auth_style(client),
        oauth.extra_token_params_count = otel_count_items(
          client@provider@extra_token_params
        ),
        oauth.extra_token_headers_count = otel_count_items(
          client@provider@extra_token_headers
        )
      )
    )
  )
}
