# This file contains the Shiny UI wrapper needed for OAuth/OIDC form_post
# callbacks. The POST request arrives before a Shiny session exists, so the
# wrapper stores the callback body under a one-time handle and redirects the
# browser back to the normal Shiny app page.

# 1 Public UI wrapper -----------------------------------------------------------

#' @title
#' Wrap a Shiny UI to enable OAuth 2.0/OIDC form_post callbacks
#'
#' @description
#' Accepts the provider's login callback as an HTTP POST for
#' `response_mode = "form_post"` or `"form_post.jwt"`. These modes keep callback
#' parameters out of the browser URL. The POST arrives before a Shiny session
#' exists; the wrapper receives it and makes the validated callback available
#' to [oauth_module_server()]. [oauth_ui()] handles query-string callbacks.
#'
#' @details
#' The wrapper and [oauth_module_server()] share the same `id` and `client`.
#' The wrapper includes browser setup and response headers. Callback paths below
#' the app root require `uiPattern = ".*"` in [shiny::shinyApp()] so Shiny routes
#' those requests to the wrapper.
#'
#' The wrapper receives the login result before the Shiny session starts,
#' then sends the browser to a clean app URL. Raw callback values stay out of
#' that URL. The server module completes the usual login checks.
#'
#' Package validation failures first redirect to an opaque, single-use error
#' URL, then return their rejection status and a bounded public diagnosis before
#' the application renders. Error records are bounded per R process, separate
#' from pending login state. Another worker, expiry or replay returns a generic
#' 400 response; existing audit diagnostics remain available. Application
#' HTTP responses keep their normal behavior.
#'
#' @section Advanced callback storage:
#' Responses are held briefly in the client's state store under single-use
#' handles. They expire after at most 120 seconds, or sooner if the state policy
#' requires it. Pending responses are not replaced to make room for new ones;
#' a full callback pool rejects additional responses until space becomes available.
#' Shared stores need atomic `take` and `set_if_absent`; see [custom_cache()].
#' Pending callbacks created by an older version must be restarted after upgrading.
#' `form_post.jwt` also verifies the signed authorization response (JARM).
#'
#' @section Deployment behind a proxy:
#' The default resolver uses the server-observed address and ignores forwarded
#' headers. For an HTTPS-terminating proxy, a custom `request_uri_resolver` can
#' reconstruct the public address from headers accepted at that proxy's trust
#' boundary. The wrapper checks the result against the configured redirect
#' origin and callback path. See the [advanced security vignette](https://lukakoning.github.io/shinyOAuth/articles/advanced-security.html).
#'
#' Callback size limits are documented in the [package options reference](https://lukakoning.github.io/shinyOAuth/articles/package-options.html).
#'
#' @param base_ui
#' Existing Shiny UI object, or a UI function accepting `req`.
#' @param id
#' Shiny module id used by [oauth_module_server()]. This must match
#' the `id` argument passed to the server module.
#' @param client
#' [OAuthClient] object used by [oauth_module_server()].
#' @param callback_path
#' Optional URL path to accept POST callbacks on. Defaults
#' to the path component of `client@redirect_uri` and must match it when supplied.
#' This is the public callback path; use `request_uri_resolver` to map a trusted
#' proxy's backend path to the registered public URI.
#' @param request_uri_resolver
#' Optional function accepting the Rook `req` environment and returning the
#' trusted, public absolute request URI without relying on query parameters.
#' Return `NULL` to reject the route. This is intended for HTTPS-terminating
#' proxies whose backend request has an HTTP Rook scheme. The function must
#' verify the proxy trust boundary before using forwarded headers; its result is
#' still required to match the configured redirect origin and `callback_path`.
#' Registered fixed query parameters must also occur unchanged in the incoming
#' request. Continuation URLs preserve only registered application parameters.
#'
#' @return
#' A Shiny UI function for [shiny::shinyApp()].
#'
#' @export
#'
#' @example inst/examples/oauth_form_post_ui.R
#' @param clients Optional client registry as in [oauth_ui()]. With a registry,
#'   omit `id`, `client`, and `callback_path`; each client's redirect URI sets
#'   its route, and both query and form-post clients are supported.
#' @param app_base_path Public application directory for relative assets on
#'   nested callback pages. See [oauth_ui()] for mounted applications.
oauth_form_post_ui <- function(
  base_ui,
  id = NULL,
  client = NULL,
  callback_path = NULL,
  request_uri_resolver = NULL,
  clients = NULL,
  app_base_path = "/"
) {
  if (!is.null(clients)) {
    if (!is.null(id) || !is.null(client) || !is.null(callback_path)) {
      err_input("With clients, omit id, client and callback_path.")
    }
    return(oauth_ui(
      base_ui,
      clients = clients,
      app_base_path = app_base_path,
      request_uri_resolver = request_uri_resolver
    ))
  }
  S7::check_is_S7(client, class = OAuthClient)

  if (!is_valid_string(id)) {
    err_input("`id` must be a single non-empty string.")
  }

  callback_path <- normalize_oauth_form_post_callback_path(
    callback_path %||% oauth_form_post_redirect_path(client)
  )
  if (!identical(callback_path, oauth_form_post_redirect_path(client))) {
    err_input(
      "`callback_path` must match the public path of client@redirect_uri."
    )
  }
  if (is.null(request_uri_resolver)) {
    request_uri_resolver <- oauth_form_post_request_uri
  } else if (!is.function(request_uri_resolver)) {
    err_input("`request_uri_resolver` must be NULL or a function.")
  }

  mark_form_post_ui_called(id, client)

  force(base_ui)
  force(id)
  force(client)
  force(callback_path)
  force(request_uri_resolver)

  request_matches <- oauth_form_post_request_matches
  callback_route <- oauth_callback_route
  handle_request <- oauth_form_post_handle_request
  ensure_dependency <- oauth_form_post_ensure_ui_dependency

  ui <- function(req) {
    if (
      request_matches(
        req,
        callback_path,
        redirect_uri = client@redirect_uri,
        callback_route = callback_route,
        request_uri_resolver = request_uri_resolver
      )
    ) {
      return(handle_request(req, id = id, client = client))
    }

    if (is.function(base_ui)) {
      out <- base_ui(req)
      if (identical(req[["REQUEST_METHOD"]], "GET")) {
        return(ensure_dependency(out))
      }

      return(out)
    }

    if (identical(req[["REQUEST_METHOD"]], "GET")) {
      return(ensure_dependency(base_ui))
    }

    NULL
  }

  supported <- attr(base_ui, "http_methods_supported", exact = TRUE)
  supported <- unique(c(supported %||% "GET", "GET", "POST"))
  attr(ui, "http_methods_supported") <- supported

  oauth_ui(
    ui,
    id = id,
    client = client,
    app_base_path = app_base_path,
    request_uri_resolver = request_uri_resolver
  )
}

#' Internal: ensure shinyOAuth UI dependency is present
#'
#' Adds [use_shinyOAuth()] to wrapped GET UIs when it is not already present.
#' Used by [oauth_form_post_ui()] so form_post setups always get the required
#' browser dependency without needing an extra top-level UI helper call.
#'
#' @param ui Wrapped UI value.
#'
#' @return UI value with the shinyOAuth dependency available.
#' @keywords internal
#' @noRd
oauth_form_post_ensure_ui_dependency <- function(ui) {
  assign(".called_js_dependency", TRUE, envir = .watchdog_environment)

  if (inherits(ui, "httpResponse")) {
    return(ui)
  }

  deps <- tryCatch(
    htmltools::resolveDependencies(htmltools::findDependencies(ui)),
    error = function(...) list()
  )
  has_dependency <- any(vapply(
    deps,
    function(dep) {
      identical(dep[["name"]] %||% NA_character_, "shinyOAuth")
    },
    logical(1)
  ))

  if (has_dependency) {
    return(ui)
  }

  htmltools::tagList(use_shinyOAuth(), ui)
}

oauth_form_post_handle_param <- "shinyOAuth_form_post"
oauth_form_post_id_param <- "shinyOAuth_form_post_id"

# 2 Request handling ------------------------------------------------------------

oauth_form_post_redirect_path <- function(client) {
  normalize_oauth_form_post_callback_path(
    url_raw_path(client@redirect_uri)
  )
}

normalize_oauth_form_post_callback_path <- function(path) {
  if (!is.character(path) || length(path) != 1L || is.na(path)) {
    err_input(
      "`callback_path` must be NULL or a single non-empty path string."
    )
  }

  path <- trimws(path)
  if (!nzchar(path)) {
    path <- "/"
  }
  if (grepl("[?#]", path)) {
    err_input("`callback_path` must not contain query or fragment parts.")
  }
  if (grepl("[[:cntrl:]]", path)) {
    err_input("`callback_path` must not contain control characters.")
  }
  if (!startsWith(path, "/")) {
    path <- paste0("/", path)
  }
  if (startsWith(path, "//")) {
    err_input(
      "`callback_path` must not start with `//`."
    )
  }

  path
}

oauth_form_post_request_path <- function(req) {
  path <- tryCatch(req[["PATH_INFO"]] %||% "/", error = function(...) "/")
  normalize_oauth_form_post_callback_path(path)
}

#' Reconstruct the absolute route of a form-post request
#'
#' Uses the server-observed Rook scheme and HTTP Host authority. Forwarded
#' headers are deliberately not trusted here; deployments behind a reverse
#' proxy should preserve the public Host and configure the Rook request scheme
#' correctly at that trust boundary.
#'
#' @param req Rook request environment.
#' @return Absolute request URI without query or fragment, or `NULL` when the
#'   route cannot be determined safely.
#' @keywords internal
#' @noRd
oauth_form_post_request_uri <- function(req) {
  component <- function(name) {
    value <- tryCatch(req[[name]], error = function(...) NULL)
    value <- as.character(value %||% "")
    if (length(value) != 1L || is.na(value)) "" else value
  }

  scheme <- component("rook.url_scheme")
  authority <- component("HTTP_HOST")
  path <- tryCatch(
    oauth_form_post_request_path(req),
    error = function(...) NA_character_
  )
  scheme <- sub(":$", "", scheme)
  if (
    !grepl("^[A-Za-z][A-Za-z0-9+.-]*$", scheme) ||
      !nzchar(authority) ||
      grepl("[/?#@[:space:][:cntrl:]]", authority) ||
      !is_valid_string(path)
  ) {
    return(NULL)
  }

  paste0(scheme, "://", authority, path)
}

#' Match a form-post request to its configured callback route
#'
#' @param req Rook request environment.
#' @param callback_path Normalized callback path.
#' @param redirect_uri Configured OAuth redirect URI.
#' @param callback_route Function that canonicalizes an absolute callback URI.
#' @param request_uri_resolver Function that resolves the trusted public request
#'   URI from the Rook request.
#' @return `TRUE` when the request method and route match the callback.
#' @keywords internal
#' @noRd
oauth_form_post_request_matches <- function(
  req,
  callback_path,
  redirect_uri,
  callback_route,
  request_uri_resolver = oauth_form_post_request_uri
) {
  if (!identical(req[["REQUEST_METHOD"]], "POST")) {
    return(FALSE)
  }

  request_uri <- tryCatch(
    request_uri_resolver(req),
    error = function(...) NULL
  )
  actual <- callback_route(request_uri)
  expected <- callback_route(redirect_uri)
  if (is.null(actual) || is.null(expected)) {
    return(FALSE)
  }
  identical(expected[["path"]], callback_path) &&
    identical(actual, expected) &&
    oauth_callback_fixed_query_matches(
      req[["QUERY_STRING"]] %||% "",
      oauth_callback_uri_query(redirect_uri)
    )
}

oauth_form_post_handle_request <- function(
  req,
  id,
  client,
  transport = "form_post",
  payload = NULL
) {
  tryCatch(
    with_otel_span(
      "shinyOAuth.form_post",
      {
        if (!oauth_callback_transport_matches(client, transport)) {
          err_form_post_http(
            "OAuth callback used an unexpected response transport.",
            status = 400L
          )
        }
        if (identical(transport, "form_post")) {
          oauth_form_post_validate_content_type(req)
        }
        limits <- oauth_callback_limits()
        validate_untrusted_query_string(
          req[["QUERY_STRING"]] %||% "",
          max_bytes = limits[["query"]]
        )
        payload <- if (!is.null(payload)) {
          oauth_form_post_validate_payload(payload, limits, client = client)
        } else if (identical(transport, "query")) {
          oauth_get_parse_query(req[["QUERY_STRING"]] %||% "", limits, client)
        } else {
          body <- oauth_form_post_read_body(req, limits[["form_post_body"]])
          oauth_form_post_parse_body(body, limits, client = client)
        }
        payload[["transport"]] <- transport
        otel_set_span_attributes(
          attributes = list(
            oauth.response_mode = if (
              identical(payload[["type"]], "response")
            ) {
              paste0(transport, ".jwt")
            } else {
              transport
            }
          )
        )
        if (identical(payload[["type"]], "response")) {
          state_payload <- NULL
          normalized <- validate_jarm_response(
            client,
            payload[["response"]],
            transport = transport,
            outer_iss = payload[["iss"]] %||% NULL,
            authenticate_state = function(state) {
              state_payload <<- state_payload_decrypt_validate(
                client,
                state,
                audit_success = FALSE
              )
              state_payload
            }
          )
          # Persist the normalized JARM callback so the module can resume from
          # this prevalidated result without depending on a second JWKS fetch.
          payload[["normalized_response"]] <- normalized
          otel_set_span_attributes(
            attributes = list(
              shinyoauth.trace_id = state_payload[[
                "trace_id",
                exact = TRUE
              ]] %||%
                NULL
            )
          )
          payload[["state_payload"]] <- state_payload
        } else {
          # Reject invalid state/issuer before persisting any pre-session
          # form_post handle. Do not consume the logical state here: the Shiny
          # session still needs to prove possession of the browser-bound token.
          state_payload <- state_payload_decrypt_validate(
            client,
            payload[["state"]],
            audit_success = FALSE
          )
          otel_set_span_attributes(
            attributes = list(
              shinyoauth.trace_id = state_payload[[
                "trace_id",
                exact = TRUE
              ]] %||%
                NULL
            )
          )
          tryCatch(
            enforce_callback_issuer(
              oauth_client = client,
              iss = payload[["iss"]] %||% NULL
            ),
            error = function(e) {
              error_context <- tryCatch(e[["context"]], error = function(...) {
                NULL
              })
              callback_error <- error_context[[
                "callback_error",
                exact = TRUE
              ]] %||%
                "callback_iss_validation_error"
              audit_name <- switch(
                callback_error,
                issuer_missing = "callback_iss_missing",
                issuer_mismatch = "callback_iss_mismatch",
                "callback_iss_validation_failed"
              )
              try(
                audit_event(
                  audit_name,
                  context = compact_list(list(
                    provider = client@provider@name %||% NA_character_,
                    expected_issuer = client@provider@issuer %||% NA_character_,
                    callback_issuer = payload[["iss"]] %||% NULL,
                    expected_issuer_digest = string_digest(
                      client@provider@issuer
                    ),
                    callback_issuer_digest = string_digest(payload[["iss"]]),
                    client_id_digest = string_digest(client@client_id),
                    error_class = paste(class(e), collapse = ", ")
                  ))
                ),
                silent = TRUE
              )
              stop(e)
            }
          )
          payload[["state_payload"]] <- state_payload
        }
        handle <- oauth_form_post_store_set(client, id, payload)
        location <- oauth_form_post_redirect_location(
          req,
          id,
          handle,
          client@redirect_uri
        )

        shiny::httpResponse(
          status = 303L,
          content_type = "text/html; charset=UTF-8",
          content = paste0(
            "<!doctype html><html><head><meta name=\"referrer\" ",
            "content=\"no-referrer\"></head><body>",
            "<a href=\"",
            htmltools::htmlEscape(location, attribute = TRUE),
            "\">Continue</a>",
            "</body></html>"
          ),
          headers = stats::setNames(
            as.list(c(
              location,
              "no-store",
              "no-cache",
              "no-referrer"
            )),
            c("Location", "Cache-Control", "Pragma", "Referrer-Policy")
          )
        )
      },
      attributes = otel_client_attributes(
        client = client,
        module_id = id,
        phase = "form_post.post"
      ),
      parent = NA
    ),
    shinyOAuth_form_post_http_error = function(e) {
      try(
        audit_event(
          "callback_validation_failed",
          context = list(
            provider = client@provider@name %||% NA_character_,
            issuer = client@provider@issuer %||% NA_character_,
            client_id_digest = string_digest(client@client_id),
            state_digest = NA_character_,
            error_class = paste(class(e), collapse = ", "),
            phase = "form_post_request_validation"
          )
        ),
        silent = TRUE
      )
      oauth_form_post_error_response(e)
    },
    shinyOAuth_state_error = function(e) {
      error_phase <- oauth_form_post_error_phase(e)
      already_audited_state_failure <-
        identical(error_phase, "payload_validation") ||
        grepl(
          "State payload decryption or validation failed",
          conditionMessage(e),
          fixed = TRUE
        )
      configured_jarm_transport <- tryCatch(
        resolve_jarm_callback_transport(client),
        error = function(...) NULL
      )
      if (
        identical(
          configured_jarm_transport[["transport"]] %||% NULL,
          "form_post"
        ) &&
          !isTRUE(already_audited_state_failure)
      ) {
        try(
          audit_event(
            "callback_validation_failed",
            context = list(
              provider = client@provider@name %||% NA_character_,
              issuer = client@provider@issuer %||% NA_character_,
              client_id_digest = string_digest(client@client_id),
              state_digest = NA_character_,
              error_class = paste(class(e), collapse = ", "),
              phase = "form_post_request_validation"
            )
          ),
          silent = TRUE
        )
      }
      oauth_form_post_error_response(e, fallback_status = 400L)
    },
    error = function(e) {
      oauth_form_post_error_response(e, fallback_status = 500L)
    }
  )
}

oauth_form_post_validate_content_type <- function(req) {
  content_type <- req[["CONTENT_TYPE"]] %||% req[["HTTP_CONTENT_TYPE"]] %||% ""
  content_type <- tolower(trimws(strsplit(
    content_type,
    ";",
    fixed = TRUE
  )[[1]][1]))

  if (!identical(content_type, "application/x-www-form-urlencoded")) {
    err_form_post_http(
      "OAuth form_post callback must use application/x-www-form-urlencoded.",
      status = 415L
    )
  }

  invisible(NULL)
}

oauth_form_post_read_body <- function(req, max_bytes) {
  max_bytes <- suppressWarnings(as.numeric(max_bytes))
  if (
    !is.numeric(max_bytes) ||
      length(max_bytes) != 1L ||
      is.na(max_bytes) ||
      !is.finite(max_bytes) ||
      max_bytes <= 0
  ) {
    err_form_post_http(
      "OAuth form_post callback body limit is invalid.",
      status = 500L
    )
  }
  read_bytes <- max_bytes + 1
  if (read_bytes > .Machine[["integer.max"]]) {
    err_form_post_http(
      "OAuth form_post callback body limit is invalid.",
      status = 500L
    )
  }

  content_length <- suppressWarnings(as.numeric(
    req[["CONTENT_LENGTH"]] %||% req[["HTTP_CONTENT_LENGTH"]] %||% NA_real_
  ))
  if (
    length(content_length) == 1L &&
      is.finite(content_length) &&
      !is.na(content_length) &&
      content_length > max_bytes
  ) {
    err_form_post_http(
      "OAuth form_post callback body exceeded maximum length.",
      status = 413L
    )
  }

  input <- req[["rook.input"]]
  if (is.null(input) || !is.function(input[["read"]])) {
    err_form_post_http("OAuth form_post callback body is unavailable.")
  }

  body_raw <- input[["read"]](as.integer(read_bytes))
  if (!is.raw(body_raw)) {
    err_form_post_http("OAuth form_post callback body was not raw bytes.")
  }
  if (length(body_raw) > max_bytes) {
    err_form_post_http(
      "OAuth form_post callback body exceeded maximum length.",
      status = 413L
    )
  }

  tryCatch(
    rawToChar(body_raw),
    error = function(e) {
      err_form_post_http("OAuth form_post callback body could not be decoded.")
    }
  )
}

oauth_form_post_parse_body <- function(
  body,
  limits = oauth_callback_limits(),
  client = NULL
) {
  if (!is.character(body) || length(body) != 1L || is.na(body)) {
    err_form_post_http("OAuth form_post callback body must be a single string.")
  }

  actual_bytes <- nchar(body, type = "bytes")
  if (!is.finite(actual_bytes) || is.na(actual_bytes)) {
    err_form_post_http("OAuth form_post callback body had invalid length.")
  }
  if (actual_bytes > limits[["form_post_body"]]) {
    err_form_post_http(
      "OAuth form_post callback body exceeded maximum length.",
      status = 413L
    )
  }

  parsed <- tryCatch(
    parse_unique_form_encoded_members(
      body,
      "OAuth form_post callback body"
    ),
    shinyOAuth_parse_error = function(e) {
      err_form_post_http(
        "OAuth form_post callback body could not be parsed.",
        parent = e
      )
    }
  )

  payload <- compact_list(list(
    response = parsed[["response"]],
    code = parsed[["code"]],
    state = parsed[["state"]],
    error = parsed[["error"]],
    error_description = parsed[["error_description"]],
    error_uri = parsed[["error_uri"]],
    iss = parsed[["iss"]]
  ))

  oauth_form_post_validate_payload(payload, limits, client = client)
}

oauth_form_post_validate_payload <- function(
  payload,
  limits = oauth_callback_limits(),
  client = NULL
) {
  if (!is.list(payload)) {
    err_form_post_http("OAuth form_post callback payload must be a list.")
  }
  if (!is.null(client)) {
    S7::check_is_S7(client, class = OAuthClient)
  }

  jarm_transport <- if (is.null(client)) {
    NULL
  } else {
    resolve_jarm_callback_transport(client)
  }
  jarm_client <- !is.null(jarm_transport)

  # Use exact indexing so helper-added fields like `state_payload` cannot
  # partially match OAuth parameter names during revalidation.
  response <- payload[["response"]]
  code <- payload[["code"]]
  state <- payload[["state"]]
  error <- payload[["error"]]
  error_description <- payload[["error_description"]]
  error_uri <- payload[["error_uri"]]
  iss <- payload[["iss"]]
  normalized_response <- payload[["normalized_response"]]
  has_cached_normalized_response <-
    !is.null(client) &&
    is.list(normalized_response) &&
    is.list(normalized_response[["claims"]] %||% NULL)

  validate_untrusted_query_param(
    "response",
    response,
    max_bytes = max(
      limits[["query"]],
      limits[["form_post_body"]]
    )
  )
  validate_untrusted_query_param(
    "code",
    code,
    limits[["code"]]
  )
  validate_untrusted_query_param(
    "state",
    state,
    limits[["state"]]
  )
  validate_untrusted_query_param(
    "error",
    error,
    limits[["error"]]
  )
  validate_untrusted_query_param(
    "error_description",
    error_description,
    max_bytes = limits[["error_description"]],
    allow_empty = TRUE
  )
  validate_untrusted_query_param(
    "error_uri",
    error_uri,
    max_bytes = limits[["error_uri"]],
    allow_empty = TRUE
  )
  validate_untrusted_query_param(
    "iss",
    iss,
    limits[["iss"]]
  )

  if (!is.null(response)) {
    if (
      !all(vapply(
        list(code, state, error, error_description, error_uri),
        is.null,
        logical(1)
      ))
    ) {
      err_form_post_http(
        paste(
          "OAuth form_post JARM callback must not contain both response and",
          "direct OAuth callback parameters."
        )
      )
    }
    payload[["type"]] <- "response"
    if (!is.null(client) && !is.null(normalized_response)) {
      payload[["normalized_response"]] <- revalidate_cached_jarm_response(
        client,
        normalized_response
      )
    }
    return(payload)
  }

  if (isTRUE(jarm_client) && isTRUE(has_cached_normalized_response)) {
    if (
      !all(vapply(
        list(code, state, error, error_description, error_uri),
        is.null,
        logical(1)
      ))
    ) {
      err_form_post_http(
        paste(
          "OAuth form_post JARM bridge payload must not contain cached",
          "normalized response data and direct OAuth callback parameters."
        )
      )
    }

    payload[["type"]] <- "response"
    payload[["normalized_response"]] <- revalidate_cached_jarm_response(
      client,
      normalized_response
    )
    return(payload)
  }

  if (isTRUE(jarm_client)) {
    err_form_post_http(
      paste(
        "OAuth form_post JARM callback must include the response",
        "parameter; direct OAuth callback parameters are not accepted."
      )
    )
  }

  payload[["type"]] <- validate_oauth_callback_shape(
    code = code,
    state = state,
    error = error,
    context = "OAuth form_post callback",
    abort = err_form_post_http
  )
  payload
}

oauth_form_post_redirect_location <- function(req, id, handle, redirect_uri) {
  registered_parts <- strsplit(
    oauth_callback_uri_query(redirect_uri),
    "&",
    fixed = TRUE
  )[[1L]]
  clean_query <- paste(
    registered_parts[
      !vapply(
        registered_parts,
        function(part) {
          oauth_module_query_has_callback_keys(part, query_jarm_client = TRUE)
        },
        logical(1)
      )
    ],
    collapse = "&"
  )
  handle_query <- httr2::url_query_build(stats::setNames(
    list(handle, id),
    c(oauth_form_post_handle_param, oauth_form_post_id_param)
  ))
  query <- paste(
    c(clean_query, handle_query)[nzchar(c(
      clean_query,
      handle_query
    ))],
    collapse = "&"
  )

  paste0("?", query)
}

# 3 One-time form_post callback storage ----------------------------------------

## 3.1 Sealed bridge payloads -------------------------------------------------

# Internal envelopes contain callback data plus decoded state/JARM claims.
# Allow worst-case JSON escaping and both base64 layers, independently of the
# smaller external state-token caps. Retain a hard ceiling for internal data.
oauth_form_post_envelope_limits <- function() {
  limits <- oauth_callback_limits()
  ct <- min(
    16 * 1024^2,
    6 *
      (2 *
        max(limits[["form_post_body"]], limits[["query"]]) +
        limits[["state"]] +
        limits[["form_post_id"]] +
        limits[["form_post_handle"]]) +
      4096
  )
  ct_b64 <- 4 * ceiling(ct / 3)
  wrapper <- ct_b64 + 256
  list(
    ct = ct,
    ct_b64 = ct_b64,
    wrapper = wrapper,
    token = 4 * ceiling(wrapper / 3)
  )
}

#' Internal: seal one form_post bridge payload before storing it
#'
#' Wraps the accepted callback payload in an authenticated encryption envelope so
#' a writable external state store cannot rewrite bridged callback values after
#' the POST boundary succeeds.
#'
#' @param client [OAuthClient] object.
#' @param id Module id.
#' @param handle One-time bridge handle.
#' @param payload Validated bridge payload.
#' @return Compact encrypted envelope string.
#' @keywords internal
#' @noRd
oauth_form_post_seal_payload <- function(client, id, handle, payload) {
  S7::check_is_S7(client, class = OAuthClient)
  if (!is_valid_string(id)) {
    err_invalid_state("Invalid form_post module id")
  }
  if (!is_valid_string(handle)) {
    err_invalid_state("Invalid form_post callback handle")
  }

  payload <- oauth_form_post_compact_stored_payload(
    oauth_form_post_validate_payload(payload, client = client)
  )
  sealed <- state_encrypt_gcm(
    payload = list(
      bridge_type = "form_post_handle",
      module_id = id,
      handle = handle,
      stored_at = as.numeric(Sys.time()),
      payload = payload
    ),
    key = client@state_key
  )
  # Verify the entire stored representation fits the consumer's budgets before
  # the POST handler can issue a redirect to its one-time handle.
  state_decrypt_gcm(
    sealed,
    client@state_key,
    size_limits = oauth_form_post_envelope_limits()
  )
  sealed
}

#' Internal: unseal one stored form_post bridge payload
#'
#' Decrypts the authenticated bridge envelope and verifies that it still
#' belongs to the expected module id and one-time handle before callback
#' processing resumes.
#'
#' @param client [OAuthClient] object.
#' @param id Module id.
#' @param handle One-time bridge handle.
#' @param sealed_payload Compact encrypted envelope string.
#' @return Validated bridge payload list with `module_id` and `stored_at`
#'   restored for downstream checks.
#' @keywords internal
#' @noRd
oauth_form_post_unseal_payload <- function(client, id, handle, sealed_payload) {
  S7::check_is_S7(client, class = OAuthClient)
  if (!is_valid_string(id)) {
    err_invalid_state(
      "Invalid form_post module id",
      context = list(phase = "form_post_store_take")
    )
  }
  if (!is_valid_string(handle)) {
    err_invalid_state(
      "Invalid form_post callback handle",
      context = list(phase = "form_post_store_take")
    )
  }
  if (!is_valid_string(sealed_payload)) {
    err_invalid_state(
      "form_post callback handle payload is malformed",
      context = list(phase = "form_post_store_take")
    )
  }

  envelope <- tryCatch(
    state_decrypt_gcm(
      sealed_payload,
      key = client@state_key,
      size_limits = oauth_form_post_envelope_limits()
    ),
    error = function(e) {
      err_invalid_state(
        paste0(
          "form_post callback handle payload could not be validated: ",
          conditionMessage(e)
        ),
        context = list(phase = "form_post_store_take")
      )
    }
  )

  if (!is.list(envelope)) {
    err_invalid_state(
      "form_post callback handle payload is malformed",
      context = list(phase = "form_post_store_take")
    )
  }
  if (!identical(envelope[["bridge_type"]] %||% NULL, "form_post_handle")) {
    err_invalid_state(
      "form_post callback handle payload type mismatch",
      context = list(phase = "form_post_store_take")
    )
  }
  if (!identical(envelope[["module_id"]] %||% NULL, id)) {
    err_invalid_state(
      "form_post callback handle module mismatch",
      context = list(phase = "form_post_store_take")
    )
  }
  if (!identical(envelope[["handle"]] %||% NULL, handle)) {
    err_invalid_state(
      "form_post callback handle mismatch",
      context = list(phase = "form_post_store_take")
    )
  }

  payload <- envelope[["payload"]] %||% NULL
  if (!is.list(payload)) {
    err_invalid_state(
      "form_post callback handle payload is malformed",
      context = list(phase = "form_post_store_take")
    )
  }

  payload[["module_id"]] <- envelope[["module_id"]] %||% NULL
  payload[["stored_at"]] <- envelope[["stored_at"]] %||% NULL
  payload
}

## 3.2 One-time handle storage ------------------------------------------------

oauth_form_post_cache_key <- function(id, handle, client) {
  if (!is_valid_string(id) || !is_valid_string(handle)) {
    err_invalid_state("Invalid form_post callback handle")
  }

  # The locator selects a bounded storage slot, never the response identity.
  # Only the full random handle authenticated inside the envelope can do that.
  if (grepl("^fp1_[0-9]{4}_[A-Za-z0-9_-]{43}$", handle)) {
    slot <- as.integer(substr(handle, 5L, 8L))
    if (slot >= 1L && slot <= 2048L) {
      return(oauth_form_post_slot_key(
        slot,
        oauth_form_post_namespace(client, id)
      ))
    }
  }

  # Pre-upgrade transaction-wide handles are deliberately not resumed.
  err_invalid_state("Invalid form_post callback handle")
}

# Only configured namespaces encountered in this process are remembered for
# best-effort cleanup. Shared-store expiry and the fixed pool enforce bounds
# independently of this registry; authorization state remains single-use.
.form_post_namespaces <- new.env(parent = emptyenv())

oauth_form_post_client_namespace <- function(client) {
  identity <- jsonlite::toJSON(
    list(
      version = 2L,
      client_id = client@client_id,
      issuer = client@provider@issuer,
      auth_url = client@provider@auth_url,
      token_url = client@provider@token_url
    ),
    auto_unbox = TRUE
  )
  paste(
    format(openssl::sha256(
      charToRaw(identity),
      key = normalize_key32(client@state_key)
    )),
    collapse = ""
  )
}

oauth_form_post_namespace <- function(client, id) {
  S7::check_is_S7(client, class = OAuthClient)
  if (!is_valid_string(id)) {
    err_invalid_state("Invalid form_post module id")
  }
  client_namespace <- oauth_form_post_client_namespace(client)
  namespace <- paste(
    format(openssl::sha256(
      charToRaw(paste0(client_namespace, ":", id)),
      key = normalize_key32(client@state_key)
    )),
    collapse = ""
  )
  known <- .form_post_namespaces[[client_namespace]] %||% character()
  .form_post_namespaces[[client_namespace]] <- unique(c(known, namespace))
  namespace
}

oauth_form_post_slot_key <- function(slot, namespace) {
  paste0("formpost", namespace, "slot", sprintf("%04d", slot))
}

oauth_form_post_candidate_slots <- function(state) {
  # Fixed keys keep both per-transaction and total storage bounded even when
  # shared-store writers race. Each state can occupy at most two of 2048 slots;
  # collisions share capacity but never permit eviction of live candidates.
  digest <- as.integer(openssl::sha256(charToRaw(state)))
  partition <- digest[[1L]] * 4L + digest[[2L]] %/% 64L
  partition * 2L + seq_len(2L)
}

oauth_form_post_candidate_envelope <- function(client, sealed) {
  if (!is_valid_string(sealed)) {
    return(NULL)
  }
  tryCatch(
    state_decrypt_gcm(
      sealed,
      client@state_key,
      size_limits = oauth_form_post_envelope_limits()
    ),
    error = function(e) NULL
  )
}

oauth_form_post_candidate_slot <- function(client, state, id) {
  slots <- oauth_form_post_candidate_slots(state)
  namespace <- oauth_form_post_namespace(client, id)
  for (slot in slots) {
    sealed <- state_store_backend_call(
      client@state_store[["get"]](
        oauth_form_post_slot_key(slot, namespace),
        missing = NULL
      ),
      "form_post_store_get"
    )
    if (is.null(sealed)) {
      return(slot)
    }
    envelope <- oauth_form_post_candidate_envelope(client, sealed)
    fresh <- tryCatch(
      oauth_form_post_validate_handle_freshness(client, envelope),
      shinyOAuth_state_error = function(e) FALSE
    )
    if (!isTRUE(fresh)) return(slot)
  }
  NULL
}

oauth_form_post_store_remove_siblings <- function(client, state, id = NULL) {
  # Called only after browser-bound single-use state consumption. Cleanup is
  # best effort: stale candidates also fail the normal live-state check, and
  # the pool bounds retention even if a backend cannot remove an entry.
  conditional <- client@state_store[["take_if_equal"]]
  if (!inherits(client@state_store, "cache_mem") && !is.function(conditional)) {
    return(invisible(NULL))
  }
  namespaces <- if (!is.null(id)) {
    oauth_form_post_namespace(client, id)
  } else {
    .form_post_namespaces[[oauth_form_post_client_namespace(client)]] %||%
      character()
  }
  for (namespace in namespaces) {
    for (slot in oauth_form_post_candidate_slots(state)) {
      tryCatch(
        {
          key <- oauth_form_post_slot_key(slot, namespace)
          sealed <- client@state_store[["get"]](key, missing = NULL)
          envelope <- oauth_form_post_candidate_envelope(client, sealed)
          candidate_state <- envelope[["payload"]][["state_payload"]][["state"]]
          if (identical(candidate_state, state)) {
            if (is.function(conditional)) {
              conditional(key, sealed, missing = NULL)
            } else {
              client@state_store[["remove"]](key)
            }
          }
        },
        error = function(e) NULL
      )
    }
  }
  invisible(NULL)
}

#' Internal: compact one stored form_post JARM payload
#'
#' After oauth_form_post_ui() validates a JARM callback, the bridge only needs
#' the original claims for time-based revalidation on resume. Dropping the raw
#' compact JWT and redundant normalized fields keeps signed and encrypted JARM
#' callbacks within the generic state-envelope size budget.
#'
#' @param payload Validated bridge payload list.
#' @return Payload list reduced to the minimal cached JARM fields when
#'   applicable.
#' @keywords internal
#' @noRd
oauth_form_post_compact_stored_payload <- function(payload) {
  if (!is.list(payload)) {
    return(payload)
  }
  if (!identical(payload[["type"]] %||% NULL, "response")) {
    return(payload)
  }

  normalized_response <- payload[["normalized_response"]] %||% NULL
  claims <- normalized_response[["claims"]] %||% NULL
  if (!is.list(claims)) {
    return(payload)
  }

  payload[["response"]] <- NULL
  payload[["normalized_response"]] <- list(claims = claims)
  payload
}

oauth_form_post_store_set <- function(client, id, payload) {
  S7::check_is_S7(client, class = OAuthClient)
  if (!is_valid_string(id)) {
    err_invalid_state("Invalid form_post module id")
  }

  payload <- oauth_form_post_compact_stored_payload(
    oauth_form_post_validate_payload(payload, client = client)
  )
  logical_state <- payload[["state_payload"]][["state"]] %||% NULL
  if (!is.null(logical_state)) {
    # Decryption alone proves authenticity, not that the transaction is live.
    # Reading preserves the rightful browser's state until browser binding.
    record <- state_store_get(client, logical_state)
    state_reference_verify_record(client, payload[["state_payload"]], record)
  }
  storage_state <- logical_state %||% payload[["state"]] %||% random_urlsafe(32)
  store <- client@state_store
  if (
    !is.function(store[["set_if_absent"]]) &&
      !inherits(store, "cache_mem") &&
      !isTRUE(getOption("shinyOAuth.allow_non_atomic_state_store"))
  ) {
    err_config(c(
      "OAuth callback store requires atomic `$set_if_absent(key, value, ttl)` method",
      "i" = paste(
        "Provide atomic insertion via `custom_cache(set_if_absent = ...)`",
        "or use `cachem::cache_mem()` for a single process."
      )
    ))
  }
  if (is.function(store[["set_if_absent"]])) {
    # Atomic insert avoids overwriting a concurrent writer. With no CAS
    # replacement API, preserve occupied slots and rely on their short TTL.
    slots <- oauth_form_post_candidate_slots(storage_state)
    for (candidate in slots) {
      handle <- paste0(
        "fp1_",
        sprintf("%04d", candidate),
        "_",
        random_urlsafe(43)
      )
      key <- oauth_form_post_cache_key(id, handle, client)
      sealed <- oauth_form_post_seal_payload(client, id, handle, payload)
      ttl <- min(
        120,
        client_state_payload_max_age(client),
        client_state_store_max_age(client)
      )
      claimed <- state_store_backend_call(
        store[["set_if_absent"]](key, sealed, ttl = ttl),
        "form_post_store_set"
      )
      if (isTRUE(claimed)) return(handle)
    }
  } else {
    slot <- oauth_form_post_candidate_slot(client, storage_state, id)
    if (!is.null(slot)) {
      handle <- paste0("fp1_", sprintf("%04d", slot), "_", random_urlsafe(43))
      key <- oauth_form_post_cache_key(id, handle, client)
      sealed_payload <- oauth_form_post_seal_payload(
        client,
        id,
        handle,
        payload
      )

      tryCatch(
        store[["set"]](key, sealed_payload),
        error = function(e) {
          err_invalid_state(
            sprintf(
              "Failed to persist form_post callback payload: %s",
              class(e)[[1L]]
            ),
            context = list(phase = "form_post_store_set")
          )
        }
      )
      return(handle)
    }
  }
  err_invalid_state(
    "form_post callback namespace partition is full",
    context = list(phase = "form_post_store_set")
  )
}

oauth_form_post_store_take <- function(client, id, handle) {
  S7::check_is_S7(client, class = OAuthClient)
  if (!is_valid_string(id)) {
    err_invalid_state("Invalid form_post module id")
  }

  limits <- oauth_callback_limits()
  validate_untrusted_query_param(
    oauth_form_post_handle_param,
    handle,
    max_bytes = limits[["form_post_handle"]]
  )

  key <- oauth_form_post_cache_key(id, handle, client)
  store <- client@state_store

  # Reject stale locators before deleting anything. Recheck the atomically
  # taken envelope below too: another worker can replace this slot between
  # the read and take. Such a race must fail, never substitute its payload.
  existing <- state_store_backend_call(
    store[["get"]](key, missing = NULL),
    "form_post_store_get"
  )
  if (is.null(existing)) {
    err_invalid_state(
      "form_post callback handle is missing or already consumed",
      context = list(phase = "form_post_store_take")
    )
  }
  decoded <- oauth_form_post_unseal_payload(client, id, handle, existing)

  has_take <- !is.null(store[["take"]]) && is.function(store[["take"]])
  payload <- NULL
  if (has_take) {
    payload <- tryCatch(
      if (is.function(store[["take_if_equal"]])) {
        store[["take_if_equal"]](key, existing, missing = NULL)
      } else {
        store[["take"]](key, missing = NULL)
      },
      error = function(e) {
        err_invalid_state(
          sprintf(
            "Failed to consume form_post callback handle: %s",
            class(e)[[1L]]
          ),
          context = list(phase = "form_post_store_take")
        )
      }
    )
  } else {
    if (!inherits(store, "cache_mem")) {
      if (!isTRUE(getOption("shinyOAuth.allow_non_atomic_state_store"))) {
        err_config(c(
          "OAuth callback store requires atomic `$take(key, missing)` method",
          "i" = paste0(
            "The POST callback handle is single-use. Provide an atomic ",
            "`$take()` via `custom_cache(take = ...)` or use ",
            "`cachem::cache_mem()` for single-process deployments."
          )
        ))
      }
    }

    payload <- tryCatch(
      store[["get"]](key, missing = NULL),
      error = function(e) {
        err_invalid_state(
          sprintf(
            "Failed to read form_post callback handle: %s",
            class(e)[[1L]]
          ),
          context = list(phase = "form_post_store_get")
        )
      }
    )
    remove_succeeded <- FALSE
    missing_sentinel <- new.env(parent = emptyenv())
    tryCatch(
      {
        store[["remove"]](key)
        post <- store[["get"]](key, missing = missing_sentinel)
        remove_succeeded <- identical(post, missing_sentinel)
      },
      error = function(e) {
        err_invalid_state(
          sprintf(
            "Failed to remove form_post callback handle: %s",
            class(e)[[1L]]
          ),
          context = list(phase = "form_post_store_remove")
        )
      }
    )
    if (!isTRUE(remove_succeeded)) {
      err_invalid_state(
        "Failed to remove form_post callback handle",
        context = list(phase = "form_post_store_remove")
      )
    }
  }

  if (is.null(payload)) {
    err_invalid_state(
      "form_post callback handle is missing or already consumed",
      context = list(phase = "form_post_store_take")
    )
  }

  if (!identical(payload, existing)) {
    # A legacy atomic take can race slot reuse. Restore only a fresh,
    # authenticated replacement to the same vacant slot. Its sealed
    # timestamp still limits lifetime even if the backend rounds the TTL.
    if (
      !is.function(store[["take_if_equal"]]) &&
        is.function(store[["set_if_absent"]])
    ) {
      envelope <- oauth_form_post_candidate_envelope(client, payload)
      if (
        identical(envelope[["bridge_type"]], "form_post_handle") &&
          identical(envelope[["module_id"]], id) &&
          identical(
            oauth_form_post_cache_key(id, envelope[["handle"]], client),
            key
          ) &&
          isTRUE(oauth_form_post_validate_handle_freshness(client, envelope))
      ) {
        remaining <- min(
          120,
          client_state_payload_max_age(client),
          client_state_store_max_age(client)
        ) -
          max(0, as.numeric(Sys.time()) - envelope[["stored_at"]])
        if (remaining > 0) {
          state_store_backend_call(
            store[["set_if_absent"]](key, payload, ttl = ceiling(remaining)),
            "form_post_store_set"
          )
        }
      }
    }
    err_invalid_state(
      "form_post callback handle mismatch",
      context = list(phase = "form_post_store_take")
    )
  }
  # The consumed bytes match the authenticated envelope read above.
  oauth_form_post_validate_handle_freshness(client, decoded)
  oauth_form_post_validate_payload(decoded, client = client)
}

oauth_form_post_validate_handle_freshness <- function(client, payload) {
  S7::check_is_S7(client, class = OAuthClient)
  if (!is.list(payload)) {
    err_invalid_state(
      "form_post callback handle payload is malformed",
      context = list(phase = "form_post_store_take")
    )
  }

  stored_at <- payload[["stored_at"]]
  if (
    !is.numeric(stored_at) ||
      length(stored_at) != 1L ||
      is.na(stored_at) ||
      !is.finite(stored_at)
  ) {
    err_invalid_state(
      "form_post callback handle is missing a valid stored_at timestamp",
      context = list(phase = "form_post_store_take")
    )
  }

  max_age <- min(
    120,
    client_state_payload_max_age(client),
    client_state_store_max_age(client)
  )
  now <- as.numeric(Sys.time())
  if (!is.finite(now) || is.na(now)) {
    err_invalid_state(
      "form_post callback handle freshness could not be evaluated",
      context = list(phase = "form_post_store_take")
    )
  }

  if (stored_at > now + (client@provider@leeway %||% 30)) {
    err_invalid_state(
      "form_post callback handle timestamp is in the future",
      context = list(phase = "form_post_store_take")
    )
  }

  if ((now - stored_at) > max_age) {
    err_invalid_state(
      "form_post callback handle expired",
      context = list(
        phase = "form_post_store_take",
        max_age = max_age
      )
    )
  }

  invisible(TRUE)
}

# 4 HTTP errors ----------------------------------------------------------------

#' Internal: extract one form_post error phase
#'
#' Used by the POST wrapper to distinguish user-facing validation failures from
#' storage/backend failures that should keep the generic error page.
#'
#' @param e Condition object.
#' @return Scalar phase string when present, otherwise `NULL`.
#' @keywords internal
#' @noRd
oauth_form_post_error_phase <- function(e) {
  tryCatch(
    e[["phase"]],
    error = function(...) NULL
  ) %||%
    tryCatch(
      e[["parent"]][["phase"]],
      error = function(...) NULL
    ) %||%
    tryCatch(
      e[["context"]][["phase"]],
      error = function(...) NULL
    ) %||%
    tryCatch(
      e[["parent"]][["context"]][["phase"]],
      error = function(...) NULL
    )
}

#' Internal: decide whether a form_post error message is safe to expose
#'
#' Validation failures caused by the callback payload itself are safe to show
#' on the POST boundary so browser-based unhappy-path tests can assert the exact
#' rejection reason. Storage/backend failures remain generic to avoid leaking
#' implementation details.
#'
#' @param e Condition object.
#' @return Logical scalar indicating whether the HTTP response should include
#'   the condition message.
#' @keywords internal
#' @noRd
oauth_form_post_should_expose_error_message <- function(e) {
  if (inherits(e, "shinyOAuth_form_post_http_error")) {
    return(TRUE)
  }
  if (!inherits(e, "shinyOAuth_state_error")) {
    return(FALSE)
  }

  phase <- oauth_form_post_error_phase(e)
  if (
    length(phase) == 1L &&
      !is.na(phase) &&
      phase %in%
        c(
          "form_post_store_set",
          "form_post_store_get",
          "form_post_store_remove",
          "form_post_store_take"
        )
  ) {
    return(FALSE)
  }

  !grepl(
    "Failed to (persist|consume|read|remove) form_post callback",
    conditionMessage(e)
  )
}

err_form_post_http <- function(message, status = 400L, parent = NULL) {
  rlang::abort(
    message,
    class = "shinyOAuth_form_post_http_error",
    status = as.integer(status),
    parent = parent
  )
}

oauth_form_post_error_response <- function(
  e,
  fallback_status = 400L,
  expose_message = oauth_form_post_should_expose_error_message(e)
) {
  status <- tryCatch(e[["status"]], error = function(...) NULL)
  if (
    !is.numeric(status) ||
      length(status) != 1L ||
      is.na(status) ||
      status < 400L
  ) {
    status <- fallback_status
  }

  content <- if (isTRUE(expose_message)) {
    conditionMessage(e)
  } else if (status >= 500L) {
    "OAuth callback failed."
  } else {
    "OAuth form_post callback could not be processed."
  }

  oauth_callback_rejection_mark(
    shiny::httpResponse(
      status = as.integer(status),
      content_type = "text/plain; charset=UTF-8",
      content = content,
      headers = stats::setNames(
        as.list(c("no-store", "no-cache", "no-referrer")),
        c("Cache-Control", "Pragma", "Referrer-Policy")
      )
    ),
    if (isTRUE(expose_message)) {
      oauth_callback_rejection_message(e, status)
    } else {
      content
    }
  )
}
