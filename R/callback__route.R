# 1 Match registered callback routes -------------------------------------------

#' Canonicalize an OAuth callback route
#'
#' Reduces an absolute URI to the browser-routing components that identify an
#' OAuth callback endpoint: scheme, authority, and path. Query and fragment
#' components are deliberately excluded. Scheme and host are case-normalized,
#' and explicit default ports are normalized away.
#'
#' @param uri Absolute callback URI.
#' @return A named list containing `scheme`, `hostname`, `port`, and `path`, or
#'   `NULL` when `uri` is not a usable absolute callback URI.
#' @keywords internal
#' @noRd
oauth_callback_route <- function(uri) {
  if (!is_valid_string(uri)) {
    return(NULL)
  }

  parsed <- tryCatch(httr2::url_parse(uri), error = function(...) NULL)
  if (is.null(parsed)) {
    return(NULL)
  }

  scalar_component <- function(value) {
    value <- as.character(value %||% "")
    if (length(value) != 1L || is.na(value)) "" else value
  }
  scheme <- tolower(scalar_component(parsed[["scheme"]]))
  hostname <- tolower(scalar_component(parsed[["hostname"]]))
  port <- scalar_component(parsed[["port"]])
  # Preserve escaped reserved characters: /cb%2Fa and /cb/a are distinct routes.
  path <- url_raw_path(uri)
  if (!nzchar(scheme) || !nzchar(hostname)) {
    return(NULL)
  }
  if (!nzchar(path)) {
    path <- "/"
  }
  if (
    (identical(scheme, "http") && identical(port, "80")) ||
      (identical(scheme, "https") && identical(port, "443"))
  ) {
    port <- ""
  }

  list(
    scheme = scheme,
    hostname = hostname,
    port = port,
    path = path
  )
}

#' Compare OAuth callback routes
#'
#' @param current_uri Browser-visible absolute URI receiving the callback.
#' @param redirect_uri Configured OAuth redirect URI.
#' @return `TRUE` only when canonical scheme, authority, path, and registered
#'   fixed query values match.
#' @keywords internal
#' @noRd
oauth_callback_route_matches <- function(current_uri, redirect_uri) {
  current <- oauth_callback_route(current_uri)
  expected <- oauth_callback_route(redirect_uri)
  !is.null(current) &&
    !is.null(expected) &&
    identical(current, expected) &&
    oauth_callback_fixed_query_matches(
      oauth_callback_uri_query(current_uri),
      oauth_callback_uri_query(redirect_uri)
    )
}

#' Extract the query from a callback URI
#'
#' Remove the fragment before looking for a query.
#'
#' @param uri Callback URI.
#' @return The query without its leading question mark, or an empty string.
#' @keywords internal
#' @noRd
oauth_callback_uri_query <- function(uri) {
  uri <- sub("#.*$", "", uri)
  if (!grepl("?", uri, fixed = TRUE)) {
    return("")
  }
  sub("^[^?]*\\?", "", uri)
}

#' Parse fixed callback parameters without losing repeated names
#'
#' Use identical decoding rules at client construction and during callbacks.
#' @param query Query string with an optional leading question mark.
#' @return Named list of decoded values grouped by parameter name.
#' @keywords internal
#' @noRd
oauth_callback_query_pairs <- function(query) {
  fields <- decode_form_pairs(sub("^\\?", "", query %||% ""), "redirect_uri")
  if (!length(fields)) {
    return(list())
  }
  keys <- names(fields)
  values <- unlist(fields, use.names = FALSE)
  if (!all(nzchar(keys)) || !all(validUTF8(c(keys, values)))) {
    err_input("Invalid callback query encoding or empty name")
  }
  split(values, keys)
}

#' Match fixed callback parameters
#'
#' Compare each registered name as a multiset. Allow additional names and retain
#' duplicate values.
#'
#' @param current Query received from the browser.
#' @param registered Fixed query supplied in the registered redirect URI.
#' @return Whether every registered value matches with the same multiplicity.
#' @keywords internal
#' @noRd
oauth_callback_fixed_query_matches <- function(current, registered) {
  if (!nzchar(registered)) {
    return(TRUE)
  }
  tryCatch(
    {
      expected <- oauth_callback_query_pairs(registered)
      actual <- oauth_callback_query_pairs(current)
      all(vapply(
        names(expected),
        function(name) {
          identical(sort(actual[[name]]), sort(expected[[name]]))
        },
        logical(1)
      ))
    },
    error = function(...) FALSE,
    warning = function(...) FALSE
  )
}

# OAuth/OIDC callback parameters that should be recognized and removed from the
# browser URL after callback handling. This keeps provider data out of browser
# history while preserving unrelated application query parameters. The JARM
# `response` parameter is handled separately so ordinary app queries like
# `?response=ok` are not treated as OAuth callbacks.
oauth_callback_query_keys <- c(
  "code",
  "state",
  "session_state",
  "id_token",
  "access_token",
  "token_type",
  "expires_in",
  "error",
  "error_description",
  "error_uri",
  "iss",
  "shinyOAuth_form_post",
  "shinyOAuth_form_post_id"
)
