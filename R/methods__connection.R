#' Wrap an existing reactive token as a connection
#'
#' Combine one module's reactive token with its client and approved API addresses
#' configured on [oauth_client()]. Call `[["request"]]()` on the connection to send
#' a request with the current token. It reads the reactive token again after
#' refresh or logout and restricts requests to the configured APIs.
#' This optional wrapper expires with its Shiny session; it does not implement
#' refresh itself or retain credentials across redirects.
#' SMART clients and clients with `token_targets` must use the module's `connection()` factory,
#' which binds the reference to one login and retains its permission limits.
#' A reactive token alone cannot distinguish a fresh SMART launch from refresh.
#'
#' The module's `auth$connection()` factory also supports token acquisition and
#' refresh for external packages. This wrapper adapts an existing reactive token.
#'
#' @param client An [OAuthClient] with non-empty `resource_bases`, created by
#'   [oauth_client()].
#' @param token_reactive A Shiny reactive expression returning the current [OAuthToken]
#'   or `NULL`, usually `shiny::reactive(auth[["token"]])`. It must come from the
#'   module using `client`. This association is supplied by the caller;
#'   API address restrictions cannot verify an opaque token's audience.
#' @param session The owning Shiny session; defaults to the current session.
#' @return An [OAuthConnection] with `[["id"]]`, `[["is_usable"]]()`, `[["summary"]]()` and
#'   `[["request"]](resource_id, path = "", query = NULL, method = "GET",
#'   required_scopes = character(), configure = NULL)`. Requests return [httr2]
#'   responses. `configure` can add a body and application headers; see
#'   [OAuthConnection] for its contract.
#' @details
#' The reference is bound to its creating Shiny session and checks that session's
#' reactive context. `[["summary"]]()` excludes tokens, identity claims and extension
#' context. `[["is_usable"]]()` checks local presence, known expiry and required scopes;
#' it cannot guarantee remote authorization. Unknown token expiry is unusable.
#'
#' Paths are relative to the selected base directory. Absolute and root-relative
#' references (including pagination links) must stay within that same base.
#' Dot segments and ambiguous encodings are rejected; redirects are never followed.
#' Bearer, DPoP and mTLS use the existing transport and the configured client.
#'
#' Use request-level `required_scopes` for optional operations. They must be
#' included in the client's requested scopes and covered by the current grant.
#' The package cannot infer arbitrary API permissions from an HTTP method/path.
#' [oauth_module_server()] still manages refresh and logout. To retain credentials
#' across Shiny sessions, use [oauth_connections()] and [oauth_connections_server()].
#'
#' @examples
#' \dontrun{
#' # Configure outside server():
#' client <- oauth_client(provider, "registered-app",
#'   redirect_uri = "https://app.example/callback", scopes = "read",
#'   resource_bases = c(api = "https://api.example/v1"))
#' # Inside server():
#' auth <- oauth_module_server("auth", client)
#' connection <- oauth_connection(client, shiny::reactive(auth[["token"]]))
#' data <- shiny::reactive({
#'   shiny::req(connection[["is_usable"]]())
#'   connection[["request"]]("api", "records", required_scopes = "read")
#' })
#' }
#' @export
oauth_connection <- function(
  client,
  token_reactive,
  session = shiny::getDefaultReactiveDomain()
) {
  S7::check_is_S7(client, OAuthClient)
  if (client_uses_smart(client)) {
    err_config(
      "SMART clients require the module's connection() factory to distinguish login contexts"
    )
  }
  if (token_targets_configured(client)) {
    err_config(
      "Clients with token_targets require the module's connection() factory to retain permission limits"
    )
  }
  normalize_resource_bases(client@resource_bases)
  connection_client_fingerprint(client, full_validation = TRUE)
  if (!shiny::is.reactive(token_reactive)) {
    err_input("token_reactive must be a Shiny reactive expression")
  }
  owner <- connection_session_root(session)
  current <- connection_session_root(shiny::getDefaultReactiveDomain())
  if (
    is.null(owner) ||
      !identical(owner, current) ||
      isTRUE(owner[["isClosed"]]())
  ) {
    err_config("Connections must be created in their owning Shiny session")
  }
  binding <- new.env(parent = emptyenv())
  binding[["owner"]] <- owner
  binding[["source"]] <- token_reactive
  binding[["active"]] <- TRUE
  owner[["onSessionEnded"]](function() {
    binding[["active"]] <- FALSE
    binding[["source"]] <- NULL
    binding[["owner"]] <- NULL
  })
  # The resolver and end callback share this frame. Drop argument references so
  # clearing the binding also releases its token source and session references.
  token_reactive <- NULL
  session <- NULL
  owner <- NULL
  current <- NULL
  resolver <- function() {
    current <- connection_session_root(shiny::getDefaultReactiveDomain())
    if (
      !isTRUE(binding[["active"]]) ||
        is.null(current) ||
        !identical(current, binding[["owner"]]) ||
        isTRUE(binding[["owner"]][["isClosed"]]())
    ) {
      err_token("Connection is unavailable")
    }
    token <- binding[["source"]]()
    list(
      client = client,
      token = token,
      status = if (is.null(token)) "disconnected" else "active"
    )
  }
  OAuthConnection[["new"]](random_urlsafe(32), client, resolver)
}

connection_session_root <- function(session) {
  if (is.null(session) || !is.function(session[["rootScope"]])) {
    return(NULL)
  }
  session[["rootScope"]]()
}

connection_record_summary <- function(record, id, observe_expiry = TRUE) {
  result <- list(
    connection_id = id,
    client_label = record[["client"]]@label,
    status = if (
      !is.null(record[["target"]]) &&
        is.null(record[["token"]]) &&
        identical(record[["status"]], "active")
    ) {
      "not_acquired"
    } else {
      connection_record_status(record, observe_expiry = observe_expiry)
    },
    expires_at = if (is.null(record[["token"]])) {
      NA_real_
    } else {
      record[["token"]]@expires_at
    },
    resource_ids = names(record[["client"]]@resource_bases) %||% character()
  )
  if (!is.null(record[["replaces_connection_id"]])) {
    result[["replaces_connection_id"]] <- record[["replaces_connection_id"]]
  }
  result
}

connection_record_status <- function(record, observe_expiry = FALSE) {
  if (
    is.null(record[["target"]]) && token_targets_configured(record[["client"]])
  ) {
    record <- token_target_select(record)
  }
  if (
    !is.null(record[["status"]]) && !identical(record[["status"]], "active")
  ) {
    return(record[["status"]])
  }
  token <- record[["token"]]
  if (is.null(token)) {
    return("disconnected")
  }
  if (
    client_uses_smart_scopes(record[["client"]]) &&
      !isTRUE(token@granted_scopes_verified)
  ) {
    return("insufficient_scope")
  }
  expires <- token@expires_at
  if (is.na(expires)) {
    return("expiry_unknown")
  }
  remaining <- expires - as.numeric(Sys.time())
  if (remaining <= 0) {
    return("expired")
  }
  # A login can outlive any access token, including the primary token.
  # Only reactive status readers need this timer. It never dispatches a refresh.
  if (observe_expiry && is.finite(remaining)) {
    domain <- shiny::getDefaultReactiveDomain()
    if (!is.null(domain)) {
      shiny::invalidateLater(
        shiny_timer_delay_ms(remaining, minimum_ms = 1),
        domain
      )
    }
  }
  granted <- token@granted_scopes
  if (!is.null(record[["target"]])) {
    granted <- token_target_operation_scopes(
      record[["client"]],
      record[["target"]],
      granted,
      record[["target_scopes"]]
    )
  }
  if (
    client_scope_coverage(
      record[["client"]],
      connection_record_required_scopes(record),
      granted
    )[["status"]] !=
      "covered"
  ) {
    return("insufficient_scope")
  }
  if (
    client_scope_coverage(
      record[["client"]],
      record[["target_requested_scopes"]] %||%
        effective_client_scopes(record[["client"]]),
      granted
    )[["status"]] !=
      "covered"
  ) {
    return("limited")
  }
  "active"
}

connection_validate_request <- function(record, required_scopes) {
  if (!connection_record_status(record) %in% c("active", "limited")) {
    err_token("Connection is not usable")
  }
  validate_scopes(required_scopes)
  required_scopes <- normalize_scope_tokens(required_scopes)
  if (!connection_record_configured_scopes(record, required_scopes)) {
    err_input(
      "Operation scopes must be included in the client's requested scopes"
    )
  }
  if (
    !connection_record_scope_limit_allows(record, required_scopes) ||
      client_scope_coverage(
        record[["client"]],
        required_scopes,
        record[["token"]]@granted_scopes
      )[["status"]] !=
        "covered"
  ) {
    err_token("Current grant does not cover this operation")
  }
  required_scopes
}

connection_record_request <- function(
  record,
  resource_id,
  path,
  query,
  method,
  required_scopes,
  configure = NULL,
  prepared = NULL
) {
  url <- connection_request_url(record[["client"]], resource_id, path)
  connection_validate_request(record, required_scopes)
  tryCatch(
    {
      if (is.null(prepared)) {
        prepared <- connection_prepare_request(url, query, method, configure)
      }
      perform_resource_req(
        record[["token"]],
        prepared,
        method = prepared[["method"]],
        client = record[["client"]],
        check_url = TRUE,
        follow_redirect = FALSE,
        idempotent = if (isTRUE(record[["single_attempt"]])) FALSE else NULL
      )
    },
    error = function(e) {
      # Transport conditions can contain a resource path, query or response body.
      # Do not expose those details through the connection's public error surface.
      err_http("Connection resource request failed")
    }
  )
}

#' Resolve a connection request within its declared resource base
#'
#' Validate destinations before running application request configuration.
#' @param client OAuth client declaring resource bases.
#' @param resource_id Declared resource name.
#' @param path Relative path or an absolute URL within the declared base.
#' @return The validated resource URL.
#' @keywords internal
#' @noRd
connection_request_url <- function(client, resource_id, path) {
  if (
    !is_valid_string(resource_id) ||
      !resource_id %in% names(client@resource_bases)
  ) {
    err_input("Unknown resource ID for this connection")
  }
  resolve_bound_resource(client@resource_bases[[resource_id]], path)
}

#' Prepare a connection request before acquiring credentials
#'
#' Run application configuration once and validate the unauthenticated request.
#' @param url Validated URL from connection_request_url().
#' @param query Optional named list of query parameters.
#' @param method Single HTTP method string.
#' @param configure Optional function adding a body and application headers.
#' @return An unauthenticated httr2 request with its method and query applied.
#' @keywords internal
#' @noRd
connection_prepare_request <- function(url, query, method, configure) {
  tryCatch(
    {
      if (
        !is_valid_string(method) ||
          !grepl("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$", method)
      ) {
        err_input("method must be a single HTTP method string")
      }
      if (
        !is.null(query) &&
          (!is.list(query) ||
            (length(query) &&
              (is.null(names(query)) ||
                anyNA(names(query)) ||
                !all(nzchar(names(query))))))
      ) {
        err_input("query must be a named list")
      }
      template <- httr2::request(url)
      request <- template
      if (!is.null(configure)) {
        if (!is.function(configure)) {
          err_input("configure must be a function")
        }
        request <- configure(template)
        if (!inherits(request, "httr2_request")) {
          err_input("configure must return an httr2 request")
        }
        validate_http_request_headers(request)
        unchanged <- request
        unchanged[c("body", "headers")] <- template[c("body", "headers")]
        if (
          !identical(unchanged, template) ||
            any(
              tolower(names(request[["headers"]])) %in%
                c("authorization", "dpop", "host", "proxy-authorization")
            )
        ) {
          err_input(
            "configure may only change the body and application headers"
          )
        }
      }
      method <- resolve_client_bearer_method(method, request)
      validate_client_bearer_method(method, request)
      validate_client_bearer_url(url, check_url = TRUE)
      request <- httr2::req_method(request, method)
      request <- apply_client_bearer_query(request, query)
      validate_resource_token_transport(request)
      request
    },
    error = function(e) {
      # Configuration and query failures may include application secrets.
      err_http("Connection resource request failed")
    }
  )
}
