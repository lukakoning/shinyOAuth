#' Set up a Shiny UI for shinyOAuth
#'
#' @description
#' Adds browser setup for [oauth_module_server()] and handles the provider's
#' return before showing the app. The UI wrapper and server module share the
#' same `id` and `client`.
#'
#' @details
#' The wrapper accepts a complete UI object or a UI function, including one
#' accepting the Shiny request. It includes [use_shinyOAuth()] and returns a UI
#' function for [shiny::shinyApp()]. [oauth_form_post_ui()] provides the equivalent
#' handling for POST returns (`response_mode = "form_post"` or `"form_post.jwt"`).
#' Callback paths below the app root require `uiPattern = ".*"` in
#' [shiny::shinyApp()] so Shiny routes those requests to the wrapper.
#'
#' @section Several login modules:
#' A registry such as `clients = list(auth_a = client_a, auth_b = client_b)`
#' replaces the single `id` and `client` pair. Names match the server module IDs;
#' one wrapper handles all configured query and POST routes.
#'
#' @section Advanced routing and storage:
#' Each client in a registry must select a multi-server defense. Shared routes
#' require `authorization_server_mode = "multi_issuer"` and distinct trusted
#' issuers. An RFC 9207 `iss` or signed JARM issuer selects the configured client;
#' the callback is then fully verified. Encrypted JARM on a shared route needs an
#' outer `iss` identifying one configured issuer, which the inner signed response
#' must match.
#'
#' Callbacks use short-lived, single-use state-store records and a clean
#' continuation URL before application HTML or scripts load. Shared workers need
#' a shared state store with atomic consumption; see [oauth_form_post_ui()] and
#' [custom_cache()]. Continuation URLs retain only application query parameters
#' registered in `redirect_uri`. Client-hosted Request Objects also
#' use this store and are served at the app root.
#'
#' Without `id` and `client`, ordinary pages render but raw login callbacks are
#' rejected. Callback handling in a custom [use_shinyOAuth()] integration belongs
#' to its HTTP layer; the dependency alone does not process callbacks.
#'
#' The wrapper sets no-store cache headers and `Referrer-Policy: no-referrer`
#' before page resources load. A meta tag alone may be read too late to protect
#' early requests. A web server may set the same headers.
#'
#' Package validation failures first redirect to an opaque, single-use error
#' URL, then return their rejection status and a bounded public diagnosis before
#' the application renders. Error records are bounded per R process, separate
#' from pending login state. Another worker, expiry or replay returns a generic
#' 400 response; existing audit diagnostics remain available. Application
#' HTTP responses keep their normal behavior.
#'
#' @param base_ui Your app's complete UI, such as a `fluidPage()` or `tagList()`.
#'   Can also be a UI function, optionally accepting the Shiny request.
#' @param id Shiny module ID, required with `client` for GET callbacks.
#' @param client [OAuthClient] used by the server module, required with `id`.
#' @param request_uri_resolver Optional trusted public request URI resolver;
#'   see [oauth_form_post_ui()] for proxy requirements.
#' @param clients Optional named list of [OAuthClient] objects keyed by module
#'   ID, mutually exclusive with `id` and `client`.
#' @param app_base_path Public directory of the Shiny application, with leading
#'   and trailing slashes. Set this to the public mount prefix (e.g. `"/portal/"`)
#'   behind a proxy. Nested callback pages use this base for relative assets.
#' @return A UI function to use as the `ui` argument to [shiny::shinyApp()].
#' @seealso [oauth_module_server()], [oauth_form_post_ui()], [use_shinyOAuth()]
#' @export
#' @examples
#' base_ui <- shiny::fluidPage(
#'   shiny::h2("My app"),
#'   shiny::uiOutput("login")
#' )
#'
#' # After creating your OAuth client, wrap the UI once with callback handling:
#' # ui <- oauth_ui(base_ui, id = "auth", client = client)
#' # Use this UI with your app's server function:
#' # shiny::shinyApp(ui = ui, server = server)
oauth_ui <- function(
  base_ui,
  id = NULL,
  client = NULL,
  request_uri_resolver = NULL,
  clients = NULL,
  app_base_path = "/"
) {
  registry <- if (!is.null(clients)) {
    if (!is.null(id) || !is.null(client)) {
      err_input("Use clients or id/client, not both.")
    }
    oauth_callback_registry(clients)
  } else {
    NULL
  }
  if (!is.null(id) || !is.null(client)) {
    S7::check_is_S7(client, class = OAuthClient)
    if (!is_valid_string(id)) {
      err_input("`id` must be a single non-empty string.")
    }
  }
  create_callback_ui(
    base_ui,
    id = id,
    client = client,
    registry = registry,
    request_uri_resolver = request_uri_resolver,
    app_base_path = app_base_path
  )
}

#' Serve the Shiny UI and its callback routes
#'
#' Handle callbacks for a single module or a validated registry before rendering
#' the application. Only the connection manager supplies a selector for shared
#' routes.
#'
#' @param base_ui Shiny UI or request function.
#' @param id Module ID for a single client.
#' @param client Client for a single login.
#' @param registry Validated callback registry for multiple clients.
#' @param request_uri_resolver Optional function to resolve the public request
#'   URL.
#' @param app_base_path Application directory, or NULL when supplied by the
#'   manager.
#' @param select_client Optional manager function to resolve a shared callback
#'   route.
#' @param rejection_cache Optional cache for rejected callbacks.
#' @return A Shiny UI function that handles HTTP requests.
#' @keywords internal
#' @noRd
create_callback_ui <- function(
  base_ui,
  id = NULL,
  client = NULL,
  registry = NULL,
  request_uri_resolver = NULL,
  app_base_path = NULL,
  select_client = NULL,
  rejection_cache = NULL
) {
  bridge_clients <- if (is.null(client)) registry else list(client)
  # The manager supplies its own document base after owner verification.
  if (!is.null(app_base_path)) {
    if (
      !is_valid_string(app_base_path) ||
        !startsWith(app_base_path, "/") ||
        startsWith(app_base_path, "//") ||
        !endsWith(app_base_path, "/") ||
        grepl("[?#[:space:][:cntrl:]]", app_base_path)
    ) {
      err_config("app_base_path must be an absolute application directory path")
    }
    resource_binding_path(app_base_path)
  }
  nested_paths <- character()
  for (configured in bridge_clients) {
    if (
      !is.null(app_base_path) &&
        !startsWith(oauth_form_post_redirect_path(configured), app_base_path)
    ) {
      err_config("All callbacks must be inside app_base_path")
    }
    if (!is.null(app_base_path)) {
      relative <- substring(
        oauth_form_post_redirect_path(configured),
        nchar(app_base_path) + 1L
      )
      if (grepl("/", relative, fixed = TRUE)) {
        nested_paths <- c(
          nested_paths,
          oauth_form_post_redirect_path(configured)
        )
      }
    }
    store <- configured@state_store
    if (
      !inherits(store, "cache_mem") &&
        !isTRUE(getOption("shinyOAuth.allow_non_atomic_state_store")) &&
        (!is.function(store[["take"]]) ||
          !is.function(store[["set_if_absent"]]))
    ) {
      err_config(
        "OAuth callback store requires atomic take and set_if_absent methods"
      )
    }
  }
  if (is.null(request_uri_resolver)) {
    request_uri_resolver <- oauth_form_post_request_uri
  }
  if (!is.function(request_uri_resolver)) {
    err_input("`request_uri_resolver` must be NULL or a function.")
  }
  force(base_ui)
  methods <- attr(base_ui, "http_methods_supported", exact = TRUE) %||% "GET"
  render_ui <- function(req) {
    value <- if (is.function(base_ui)) {
      if (length(formals(base_ui))) base_ui(req) else base_ui()
    } else {
      base_ui
    }
    if (is.null(value)) {
      return(NULL)
    }
    oauth_form_post_ensure_ui_dependency(value)
  }
  attr(render_ui, "http_methods_supported") <- methods
  # Reuse Shiny's normal rendering through its public app constructor. This
  # preserves custom documents, dependencies, request UIs, and test mode.
  handler <- shiny::shinyApp(
    render_ui,
    server = function(...) {},
    uiPattern = ".*"
  )[["httpHandler"]]
  ui <- function(req) {
    query_error <- oauth_http_query_guard(req)
    if (!is.null(query_error)) {
      return(query_error)
    }
    if (!is.null(registry)) {
      response <- oauth_registry_http_handler(
        req,
        registry,
        request_uri_resolver,
        select_client = select_client
      )
      if (!is.null(response)) {
        return(response)
      }
    }
    object_response <- shiny_request_object_http_handler(req, client)
    if (!is.null(object_response)) {
      return(object_response)
    }
    if (
      is.null(registry) &&
        identical(req[["REQUEST_METHOD"]], "GET") &&
        oauth_get_query_is_callback(
          req[["QUERY_STRING"]] %||% "",
          client,
          request_uri_resolver(req)
        )
    ) {
      if (is.null(client)) {
        return(oauth_get_setup_error(
          "OAuth GET callback requires oauth_ui() with the module id and client."
        ))
      }
      uri <- tryCatch(request_uri_resolver(req), error = function(...) NULL)
      if (
        !is_valid_string(uri) ||
          !oauth_callback_route_matches(
            paste0(
              sub("[?#].*$", "", uri),
              "?",
              sub("^\\?", "", req[["QUERY_STRING"]] %||% "")
            ),
            client@redirect_uri
          )
      ) {
        return(oauth_get_setup_error(
          "OAuth callback route does not match the registered redirect URI."
        ))
      }
      if (!oauth_callback_transport_matches(client, "query")) {
        return(oauth_get_setup_error(
          "OAuth callback used an unexpected response transport."
        ))
      }
      return(oauth_form_post_handle_request(
        req,
        id,
        client,
        transport = "query"
      ))
    }
    response <- handler(req)
    if (
      !is.null(response) &&
        grepl("^text/html", response[["content_type"]], ignore.case = TRUE)
    ) {
      # Keep the browser on the registered route for module verification.
      # Only the configured application directory may supply the asset base.
      # The browser removes the one-time handle after sign-in. Reloading
      # the same route still needs the app's public asset directory.
      if (length(nested_paths)) {
        uri <- tryCatch(request_uri_resolver(req), error = function(...) NULL)
        if (
          (is_valid_string(uri) && url_raw_path(uri) %in% nested_paths) ||
            length(oauth_module_query_raw_values(
              req[["QUERY_STRING"]] %||% "",
              oauth_form_post_handle_param
            ))
        ) {
          response <- oauth_document_base(response, app_base_path)
        }
      }
      headers <- response[["headers"]]
      headers <- headers[
        !tolower(names(headers)) %in%
          c("referrer-policy", "cache-control", "pragma")
      ]
      headers[["Referrer-Policy"]] <- "no-referrer"
      headers[["Cache-Control"]] <- "no-store"
      headers[["Pragma"]] <- "no-cache"
      response[["headers"]] <- headers
    }
    response
  }
  attr(ui, "http_methods_supported") <- unique(c(
    methods,
    "GET",
    "HEAD",
    "POST",
    "PUT",
    "PATCH",
    "DELETE",
    "OPTIONS"
  ))
  oauth_callback_rejection_wrap(ui, rejection_cache)
}

oauth_get_query_is_callback <- function(query, client = NULL, uri = NULL) {
  keys <- setdiff(
    oauth_callback_query_keys,
    c(oauth_form_post_handle_param, oauth_form_post_id_param)
  )
  any(vapply(
    keys,
    function(key) length(oauth_module_query_raw_values(query, key)) > 0L,
    logical(1)
  )) ||
    oauth_module_query_has_raw_jarm_response(query) ||
    (!is.null(client) &&
      !is.null(resolve_jarm_callback_transport(client)) &&
      length(oauth_module_query_raw_values(query, "response")) > 0L &&
      oauth_query_response_reserved(client, uri))
}

# A compact response or other OAuth fields are always callback material.
# Reserve an ordinary response value only on the registered JARM route.
oauth_query_response_reserved <- function(client, uri) {
  route <- tryCatch(oauth_callback_route(uri), error = function(...) NULL)
  is.null(route) || identical(route, oauth_callback_route(client@redirect_uri))
}

# Apply the callback query budget to every request at the HTTP boundary: route
# detection itself parses untrusted queries, including ordinary app queries.
# Return a response so callers reject before scanning or rendering anything.
oauth_http_query_guard <- function(req) {
  tryCatch(
    {
      validate_untrusted_query_string(
        req[["QUERY_STRING"]] %||% "",
        max_bytes = oauth_callback_limits()[["query"]]
      )
      NULL
    },
    shinyOAuth_state_error = function(...) {
      response <- oauth_get_setup_error("Invalid or oversized HTTP query.")
      if (identical(req[["REQUEST_METHOD"]], "HEAD")) {
        response[["content"]] <- ""
      }
      response
    }
  )
}

oauth_get_setup_error <- function(message) {
  oauth_callback_rejection_mark(
    shiny::httpResponse(
      400L,
      "text/plain; charset=UTF-8",
      message,
      headers = list(
        "Cache-Control" = "no-store",
        "Pragma" = "no-cache",
        "Referrer-Policy" = "no-referrer"
      )
    ),
    message
  )
}

oauth_get_parse_query <- function(query, limits, client) {
  reject_duplicate_oauth_module_callback_query(
    query,
    query_jarm_client = TRUE,
    response_is_callback = !is.null(resolve_jarm_callback_transport(client))
  )
  # Shiny requests can include the leading '?'; parseQueryString accepts both
  # representations. Adding another '?' would rename the first parameter.
  parsed <- shiny::parseQueryString(query)
  keys <- c("code", "state", "error", "error_description", "error_uri", "iss")
  if (
    !is.null(resolve_jarm_callback_transport(client)) ||
      oauth_module_query_has_raw_jarm_response(query)
  ) {
    keys <- c(keys, "response")
  }
  payload <- compact_list(parsed[intersect(keys, names(parsed))])
  oauth_form_post_validate_payload(payload, limits, client = client)
}
