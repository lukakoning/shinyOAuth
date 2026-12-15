# 1 Pushed authorization requests ----------------------------------------------

#' Send a pushed authorization request
#'
#' Posts the prepared authorization parameters to the provider's PAR endpoint
#' and validates the returned `request_uri` payload. Used by `build_auth_url()`
#' when the provider requires or supports PAR.
#'
#' @param client [OAuthClient] used to resolve endpoints and client
#'   authentication.
#' @param params Prepared authorization parameters to POST.
#' @param shiny_session Optional Shiny session context for telemetry.
#' @return A list with `request_uri` and `expires_in`.
#' @keywords internal
#' @noRd
push_authorization_request <- function(client, params, shiny_session = NULL) {
  auth_client <- endpoint_auth_client(client, "par")
  endpoint <- resolve_provider_endpoint_url(
    client@provider,
    "par_endpoint",
    prefer_mtls = client_uses_mtls_endpoint(auth_client)
  ) %||%
    NA_character_
  if (!is_valid_string(endpoint)) {
    err_config(
      "Pushed authorization requests require provider@par_url"
    )
  }

  if ("request_uri" %in% tolower(trimws(names(params) %||% character(0)))) {
    err_config(
      "Pushed authorization request parameters must not include request_uri"
    )
  }

  with_otel_span(
    "shinyOAuth.login.par",
    {
      req <- httr2::request(endpoint)
      prepared <- apply_direct_client_auth(
        req = req,
        params = params,
        client = auth_client,
        context = "pushed_authorization_request"
      )
      req <- prepared[["req"]]
      params <- prepared[["params"]]
      req <- req_apply_authorization_server_mtls(req, auth_client)

      req <- add_req_defaults(req, client = client)
      req <- req_no_redirect(req)

      extra_headers <- as.list(auth_client@provider@extra_token_headers)
      if (length(extra_headers) > 0) {
        req <- do.call(httr2::req_headers, c(list(req), extra_headers))
      }

      req <- req_body_form_encoded(req, compact_list(params))
      req <- req_refresh_jwt_client_assertion_on_retry(
        req = req,
        params = params,
        client = auth_client,
        context = "pushed_authorization_request",
        body_mode = "encoded"
      )
      req <- httr2::req_method(req, "POST")

      request_started_at <- as.numeric(Sys.time())
      resp <- with_otel_span(
        "shinyOAuth.login.par.http",
        {
          # A successful PAR allocates a fresh, normally single-use
          # request_uri, so do not replay it after transport or transient HTTP
          # failures. req_with_dpop_retry() still performs the one bounded
          # replay required to answer a DPoP nonce challenge.
          resp <- req_with_dpop_retry(
            req,
            client,
            idempotent = FALSE,
            track_start = TRUE
          )
          otel_record_http_result(resp)
          resp
        },
        attributes = otel_http_attributes(
          method = "POST",
          url = endpoint,
          extra = c(
            list(oauth.phase = "login.par"),
            otel_mtls_endpoint_alias_attributes(
              provider = client@provider,
              endpoint = "par_endpoint",
              url = endpoint
            )
          )
        ),
        options = list(kind = "client"),
        mark_ok = FALSE
      )

      reject_redirect_response(resp, context = "pushed_authorization_request")
      if (httr2::resp_is_error(resp)) {
        err_http(
          "Pushed authorization request failed",
          resp,
          context = list(phase = "pushed_authorization_request")
        )
      }

      status <- httr2::resp_status(resp)
      if (!identical(as.integer(status), 201L)) {
        err_http(
          c(
            "x" = "Pushed authorization request response must use HTTP 201 Created",
            "i" = "RFC 9126 Section 2.2 requires status code 201 for successful PAR responses."
          ),
          resp,
          context = list(phase = "pushed_authorization_request")
        )
      }

      check_resp_body_size(resp, context = "pushed authorization request")
      content_type <- tolower(httr2::resp_header(resp, "content-type") %||% "")
      if (!grepl("^application/json(?:\\s*;|$)", content_type, perl = TRUE)) {
        err_parse(
          c(
            "x" = "Pushed authorization request response was not JSON",
            "i" = paste0("Content-Type: ", content_type %||% "")
          ),
          context = list(
            phase = "pushed_authorization_request",
            content_type = content_type
          )
        )
      }
      body_text <- httr2::resp_body_string(resp)
      out <- try_parse_token_response_json(body_text, resp = resp)
      if (!isTRUE(out[["ok"]])) {
        err_parse("Failed to parse pushed authorization request response")
      }
      if (!isTRUE(out[["is_object"]])) {
        err_parse(
          "Pushed authorization request response JSON must be a JSON object"
        )
      }
      out <- out[["value"]]

      request_uri <- out[["request_uri"]] %||% NULL
      expires_in <- out[["expires_in"]] %||% NULL

      if (!is_valid_string(request_uri)) {
        err_token(
          "Pushed authorization request response missing request_uri"
        )
      }
      if (
        !is_absolute_uri(request_uri) || grepl("#", request_uri, fixed = TRUE)
      ) {
        err_token(
          "Pushed authorization request response request_uri must be an absolute URI without a fragment"
        )
      }
      if (
        !is.numeric(expires_in) ||
          length(expires_in) != 1L ||
          !is.finite(expires_in) ||
          expires_in <= 0
      ) {
        err_token(
          "Pushed authorization request response missing valid expires_in"
        )
      }
      if (!isTRUE(expires_in == floor(expires_in))) {
        err_token(
          "Pushed authorization request response expires_in must be a positive integer"
        )
      }

      started_at <- attr(
        resp,
        "shinyOAuth.request_started_at",
        exact = TRUE
      ) %||%
        request_started_at
      if (as.numeric(Sys.time()) >= started_at + expires_in) {
        err_token(
          "Pushed authorization request URI expired before it could be used"
        )
      }
      structure(
        list(request_uri = request_uri, expires_in = expires_in),
        shinyOAuth.par_started_at = started_at
      )
    },
    attributes = otel_client_attributes(
      client = client,
      shiny_session = shiny_session,
      phase = "login.par",
      extra = list(
        oauth.client_auth_style = otel_client_auth_style(auth_client),
        oauth.extra_auth_params_count = otel_count_items(
          client@provider@extra_auth_params
        ),
        oauth.extra_token_headers_count = otel_count_items(
          auth_client@provider@extra_token_headers
        )
      )
    )
  )
}

#' Attach PAR metadata to a browser authorization URL
#'
#' Preserves the PAR response lifetime alongside the returned redirect URL so
#' manual callers can regenerate stale request URIs before sending the browser.
#' Used by `build_auth_url()` after a successful pushed authorization request.
#'
#' @param auth_url Length-1 authorization URL string.
#' @param par_resp List returned by `push_authorization_request()`.
#' @param issued_at Conservative request start time in seconds since the Unix
#'   epoch. Defaults to the successful PAR attempt's recorded start time.
#' @return `auth_url`, with PAR metadata attributes attached when possible.
#' @keywords internal
#' @noRd
attach_par_auth_url_metadata <- function(
  auth_url,
  par_resp,
  issued_at = attr(par_resp, "shinyOAuth.par_started_at", exact = TRUE)
) {
  if (
    (!is_valid_string(auth_url) && !is.list(auth_url)) || !is.list(par_resp)
  ) {
    return(auth_url)
  }

  request_uri <- par_resp[["request_uri"]] %||% NULL
  expires_in <- par_resp[["expires_in"]] %||% NULL

  if (!is_valid_string(request_uri)) {
    return(auth_url)
  }
  if (
    !is.numeric(expires_in) ||
      length(expires_in) != 1L ||
      !is.finite(expires_in) ||
      expires_in <= 0
  ) {
    return(auth_url)
  }

  expires_in <- as.numeric(expires_in)
  issued_at_num <- suppressWarnings(as.numeric(issued_at))
  expires_at <- if (length(issued_at_num) == 1L && is.finite(issued_at_num)) {
    structure(
      issued_at_num + as.numeric(expires_in),
      class = c("POSIXct", "POSIXt"),
      tzone = "UTC"
    )
  } else {
    NULL
  }
  if (!is.null(expires_at) && Sys.time() >= expires_at) {
    err_token(
      "Pushed authorization request URI expired before it could be used"
    )
  }

  structure(
    auth_url,
    `shinyOAuth.par_request_uri` = request_uri,
    `shinyOAuth.par_expires_in` = expires_in,
    `shinyOAuth.par_expires_at` = expires_at
  )
}
