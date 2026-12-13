# 1 Callback query helpers -----------------------------------------------------

## 1.1 Callback query detection and cleanup ------------------------------------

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

# Compare each registered name as a multiset, retaining duplicate values.
# Additional OAuth fields and application parameters do not change the fixed
# context, but an extra value for a registered name does.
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

#' Read the browser-visible callback URI from a Shiny session
#'
#' @param session Active Shiny session.
#' @return Absolute browser URI including its query, without fragment, or `NULL` when the
#'   necessary client data is unavailable.
#' @keywords internal
#' @noRd
oauth_shiny_session_callback_uri <- function(session) {
  component <- function(name) {
    tryCatch(
      as.character(session[["clientData"]][[name]] %||% NA_character_),
      error = function(...) NA_character_
    )
  }

  protocol <- component("url_protocol")
  hostname <- component("url_hostname")
  port <- component("url_port")
  pathname <- component("url_pathname")
  if (
    !is_valid_string(protocol) ||
      !grepl("^[A-Za-z][A-Za-z0-9+.-]*:$", protocol) ||
      !is_valid_string(hostname) ||
      !is_valid_string(pathname) ||
      !startsWith(pathname, "/")
  ) {
    return(NULL)
  }

  # Bracket raw IPv6 hostnames before constructing an absolute URI.
  if (grepl(":", hostname, fixed = TRUE) && !startsWith(hostname, "[")) {
    hostname <- paste0("[", hostname, "]")
  }
  port_suffix <- if (is_valid_string(port)) paste0(":", port) else ""
  search <- component("url_search")
  if (!is_valid_string(search)) {
    search <- ""
  }
  paste0(protocol, "//", hostname, port_suffix, pathname, search)
}

# OAuth/OIDC callback parameters that should be recognized and removed from the
# browser URL after callback handling. This keeps provider data out of browser
# history while preserving unrelated application query parameters. The JARM
# `response` parameter is handled separately so ordinary app queries like
# `?response=ok` are not treated as OAuth callbacks.
oauth_module_callback_query_keys <- c(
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

#' Check whether a query response value looks like compact JARM
#'
#' Used by callback-query helpers so ordinary app parameters named `response`
#' are ignored unless they look like a compact JWS/JWE.
#'
#' @param response Query parameter value.
#' @return `TRUE` when `response` looks like a compact JWS/JWE; otherwise
#'   `FALSE`.
#' @keywords internal
#' @noRd
oauth_module_query_has_jarm_response <- function(response) {
  if (!is_valid_string(response)) {
    return(FALSE)
  }

  parts <- strsplit(response, ".", fixed = TRUE)[[1]]
  if (!length(parts) %in% c(3L, 5L)) {
    return(FALSE)
  }

  all(vapply(
    parts,
    function(part) {
      is.character(part) &&
        length(part) == 1L &&
        nzchar(part) &&
        grepl("^[A-Za-z0-9_-]+$", part)
    },
    logical(1)
  ))
}

#' Collect repeated raw query parameter values
#'
#' Used by callback-query helpers that must inspect repeated parameters before
#' `shiny::parseQueryString()` can collapse them to a single value.
#'
#' @param query_string Raw query string, with or without a leading `?`.
#' @param key Parameter name to collect.
#' @return Character vector of decoded values for matching parameters.
#' @keywords internal
#' @noRd
oauth_module_query_raw_values <- function(query_string, key) {
  raw <- sub("^\\?", "", query_string %||% "")
  if (!nzchar(raw) || !is_valid_string(key)) {
    return(character())
  }

  parts <- strsplit(raw, "&", fixed = TRUE)[[1]]
  parts <- parts[nzchar(parts)]
  if (!length(parts)) {
    return(character())
  }

  values <- character(0)
  for (part in parts) {
    raw_key <- sub("=.*$", "", part)
    decoded_key <- tryCatch(
      utils::URLdecode(gsub("\\+", " ", raw_key)),
      error = function(...) raw_key,
      warning = function(...) raw_key
    )
    if (!identical(decoded_key, key)) {
      next
    }

    raw_value <- if (grepl("=", part, fixed = TRUE)) {
      sub("^[^=]*=", "", part)
    } else {
      ""
    }
    decoded_value <- tryCatch(
      utils::URLdecode(gsub("\\+", " ", raw_value)),
      error = function(...) raw_value,
      warning = function(...) raw_value
    )
    values <- c(values, decoded_value)
  }

  values
}

#' Check whether any raw response value looks like compact JARM
#'
#' Used by callback-query helpers so repeated `response` parameters are treated
#' as callback data whenever any individual value looks like compact JWS/JWE.
#'
#' @param query_string Raw query string, with or without a leading `?`.
#' @return `TRUE` when any raw `response` value looks like compact JARM.
#' @keywords internal
#' @noRd
oauth_module_query_has_raw_jarm_response <- function(query_string) {
  response_values <- oauth_module_query_raw_values(query_string, "response")
  if (!length(response_values)) {
    return(FALSE)
  }

  any(vapply(
    response_values,
    oauth_module_query_has_jarm_response,
    logical(1)
  ))
}

#' Check whether a query string contains OAuth callback keys
#'
#' Used by [oauth_module_server()] to decide whether URL cleanup is needed when
#' a callback-like query reaches a session that is already authenticated.
#'
#' @param query_string Raw query string, with or without a leading `?`.
#' @param query_jarm_client Logical. Whether a compact-looking `response`
#'   parameter should be treated as a query JARM callback.
#' @param response_is_callback Logical. Whether the caller has already decided
#'   that `response` is reserved callback data for the current route.
#' @return `TRUE` when OAuth callback keys are present; otherwise `FALSE`.
#' @keywords internal
#' @noRd
oauth_module_query_has_callback_keys <- function(
  query_string,
  query_jarm_client = FALSE,
  response_is_callback = FALSE
) {
  raw <- sub("^\\?", "", query_string %||% "")
  if (!nzchar(raw)) {
    return(FALSE)
  }

  parts <- strsplit(raw, "&", fixed = TRUE)[[1]]
  parts <- parts[nzchar(parts)]
  if (!length(parts)) {
    return(FALSE)
  }

  raw_names <- vapply(parts, function(part) sub("=.*$", "", part), "")
  decoded_names <- vapply(
    raw_names,
    function(name) {
      tryCatch(
        utils::URLdecode(gsub("\\+", " ", name)),
        error = function(...) name,
        warning = function(...) name
      )
    },
    ""
  )

  any(decoded_names %in% oauth_module_callback_query_keys) ||
    isTRUE(response_is_callback) ||
    (isTRUE(query_jarm_client) &&
      isTRUE(oauth_module_query_has_raw_jarm_response(query_string)))
}

#' Reject duplicate OAuth callback query parameters
#'
#' Used before parsing callback query strings so repeated OAuth parameters
#' cannot be smuggled through parser-specific first/last-value behavior.
#'
#' @param query_string Raw query string, with or without a leading `?`.
#' @param query_jarm_client Logical. Whether a compact-looking `response`
#'   parameter should be treated as a query JARM callback.
#' @param response_is_callback Logical. Whether the caller has already decided
#'   that `response` is reserved callback data for the current route.
#' @return Invisibly returns `NULL` on success.
#' @keywords internal
#' @noRd
reject_duplicate_oauth_module_callback_query <- function(
  query_string,
  query_jarm_client = FALSE,
  response_is_callback = FALSE
) {
  raw <- sub("^\\?", "", query_string %||% "")
  if (!nzchar(raw)) {
    return(invisible(NULL))
  }

  parts <- strsplit(raw, "&", fixed = TRUE)[[1]]
  parts <- parts[nzchar(parts)]
  if (!length(parts)) {
    return(invisible(NULL))
  }

  seen <- character(0)
  response_is_callback_key <-
    isTRUE(response_is_callback) ||
    (isTRUE(query_jarm_client) &&
      isTRUE(oauth_module_query_has_raw_jarm_response(query_string)))
  for (part in parts) {
    key <- sub("=.*$", "", part)
    if (grepl("(?i)%00|%(?![0-9a-f]{2})", key, perl = TRUE)) {
      err_invalid_state(
        "Callback query contains malformed percent-encoded parameter name",
        context = list(component = "query_string")
      )
    }
    key <- tryCatch(
      utils::URLdecode(key),
      warning = function(e) {
        err_invalid_state(
          "Callback query contains malformed percent-encoded parameter name",
          context = list(component = "query_string")
        )
      },
      error = function(e) {
        err_invalid_state(
          "Callback query contains malformed percent-encoded parameter name",
          context = list(component = "query_string")
        )
      }
    )

    is_callback_key <- key %in% oauth_module_callback_query_keys
    if (identical(key, "response")) {
      is_callback_key <- isTRUE(response_is_callback_key)
    }

    if (isTRUE(is_callback_key)) {
      if (key %in% seen) {
        err_invalid_state(
          paste0("Callback query contains duplicate OAuth parameter: ", key),
          context = list(
            component = "query_string",
            parameter = key
          )
        )
      }
      seen <- c(seen, key)
    }
  }

  invisible(NULL)
}

#' Strip OAuth callback parameters from a query string
#'
#' Used by [oauth_module_server()] and tests after callback processing. The
#' helper removes provider callback data from the query string while preserving
#' unrelated application parameters.
#'
#' @param query_string Raw query string, with or without a leading `?`.
#' @param query_jarm_client Logical. Whether a compact-looking `response`
#'   parameter should be treated as a query JARM callback.
#' @return Cleaned query string beginning with `?`, or `""` when no non-OAuth
#'   parameters remain.
#' @keywords internal
#' @noRd
strip_oauth_module_callback_query <- function(
  query_string,
  query_jarm_client = FALSE
) {
  raw <- sub("^\\?", "", query_string %||% "")
  if (!nzchar(raw)) {
    return("")
  }

  # `shiny::parseQueryString()` returns character vectors, preserving repeated
  # keys as vectors. Rebuild through httr2 so kept parameters are encoded.
  parsed <- tryCatch(
    shiny::parseQueryString(paste0("?", raw)),
    error = function(...) list()
  )
  if (!length(parsed)) {
    return("")
  }

  drop_names <- oauth_module_callback_query_keys
  if (
    isTRUE(query_jarm_client) &&
      isTRUE(oauth_module_query_has_raw_jarm_response(query_string))
  ) {
    drop_names <- c(drop_names, "response")
  }

  keep <- parsed[setdiff(names(parsed), drop_names)]
  if (!length(keep)) {
    return("")
  }

  q <- tryCatch(httr2::url_query_build(keep), error = function(...) "")
  if (!nzchar(q)) {
    return("")
  }

  paste0("?", q)
}


# 2 Parse callback fields ------------------------------------------------------

#' Parse fields on a matched callback route
#'
#' Check duplicate names before decoding the query. The caller has already
#' checked the raw query size and selected the receiving module.
#'
#' @param query_string The size-checked query string.
#' @param query_jarm_client Whether this client receives signed query
#'   responses.
#' @param response_is_callback Whether the response parameter is reserved on
#'   this route.
#' @param limits Byte limits returned by oauth_callback_limits().
#' @return The parsed query with validated callback fields.
#' @keywords internal
#' @noRd
parse_module_callback_fields <- function(
  query_string,
  query_jarm_client,
  response_is_callback,
  limits
) {
  reject_duplicate_oauth_module_callback_query(
    query_string,
    query_jarm_client = query_jarm_client,
    response_is_callback = response_is_callback
  )
  query <- shiny::parseQueryString(query_string)
  validate_untrusted_query_param("code", query[["code"]], limits[["code"]])
  validate_untrusted_query_param(
    "response",
    query[["response"]],
    limits[["query"]]
  )
  for (field in c("state", "error", "error_description", "error_uri", "iss")) {
    validate_untrusted_query_param(
      field,
      query[[field]],
      limits[[field]],
      allow_empty = field %in% c("error_description", "error_uri")
    )
  }
  validate_untrusted_query_param(
    oauth_form_post_handle_param,
    query[[oauth_form_post_handle_param]],
    limits[["form_post_handle"]]
  )
  validate_untrusted_query_param(
    oauth_form_post_id_param,
    query[[oauth_form_post_id_param]],
    limits[["form_post_id"]]
  )
  query
}
