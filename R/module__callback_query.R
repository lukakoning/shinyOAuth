# 1 Callback query helpers -----------------------------------------------------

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

#' Match a Shiny callback to the registered redirect
#'
#' Live sessions check the complete URI. Direct module tests can supply a path
#' or just the query string.
#'
#' @param redirect_uri Registered redirect URI.
#' @param current_uri Browser URI supplied by the session observer.
#' @param current_path Optional path for direct calls to the test hook.
#' @return Whether this module should process the callback.
#' @keywords internal
#' @noRd
module_accepts_callback_location <- function(
  redirect_uri,
  current_uri,
  current_path
) {
  if (!is.null(current_uri)) {
    if (!is_valid_string(current_uri)) {
      return(FALSE)
    }
    return(isTRUE(oauth_callback_route_matches(
      current_uri,
      redirect_uri
    )))
  }

  callback_path <- tryCatch(
    normalize_oauth_form_post_callback_path(
      httr2::url_parse(redirect_uri)[["path"]] %||% "/"
    ),
    error = function(...) "/"
  )
  if (!is.null(current_path)) {
    normalized_path <- tryCatch(
      normalize_oauth_form_post_callback_path(as.character(current_path)),
      error = function(...) NA_character_
    )
    return(identical(normalized_path, callback_path))
  }

  # Direct calls to the internal test hook historically supplied only the
  # query string. Treat those as the configured route. The live observer
  # never takes this fallback because it supplies `current_uri`.
  TRUE
}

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

  any(decoded_names %in% oauth_callback_query_keys) ||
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

    is_callback_key <- key %in% oauth_callback_query_keys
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

  drop_names <- oauth_callback_query_keys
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


# 3 Choose a callback handler --------------------------------------------------

#' Choose how to handle a parsed query
#'
#' Only query JARM clients reserve the response parameter. Other apps can use it
#' for their own data. A bridge handle needs its own module ownership check
#' before the stored response can be read.
#'
#' @param query Validated fields from parse_module_callback_fields().
#' @param jarm Configured JARM transport, or NULL for plain callbacks.
#' @param response_reserved Whether the raw query contains a response field
#'   reserved for query JARM.
#' @param form_post Whether the client requires a plain form_post response.
#' @return A list with the route type and, for rejected queries, the error and
#'   cleanup details.
#' @keywords internal
#' @noRd
classify_callback_query <- function(query, jarm, response_reserved, form_post) {
  if (!is.null(query[[oauth_form_post_handle_param]])) {
    return(list(type = "bridge"))
  }

  reject <- function(
    description,
    reason,
    drop_response = FALSE,
    error_code = "invalid_callback_query"
  ) {
    list(
      type = "reject",
      description = description,
      reason = reason,
      drop_response = drop_response,
      error_code = error_code
    )
  }

  direct <- any(
    c("code", "state", "error", "error_description", "error_uri") %in%
      names(query)
  )
  if (response_reserved) {
    if (!oauth_module_query_has_jarm_response(query[["response"]])) {
      return(reject(
        description = paste(
          "Query-based JARM callbacks must carry a compact JWT in the",
          "response parameter."
        ),
        reason = "invalid_query_jarm_response",
        drop_response = TRUE
      ))
    }
    if (direct) {
      return(reject(
        description = paste(
          "JARM response must not be combined with direct OAuth callback",
          "parameters"
        ),
        reason = "mixed_jarm_and_direct_callback_params",
        drop_response = TRUE
      ))
    }
    return(list(type = "jarm"))
  }

  if (
    identical(jarm[["transport"]], "form_post") &&
      oauth_module_query_has_jarm_response(query[["response"]])
  ) {
    return(reject(
      description = paste(
        "JARM clients configured for",
        jarm[["mode"]],
        "must not receive compact query response parameters; resume from",
        "the validated form_post callback handle instead."
      ),
      reason = "wrong_jarm_callback_transport",
      drop_response = TRUE
    ))
  }

  if (!direct) {
    return(list(type = "none"))
  }
  if (!is.null(jarm)) {
    return(reject(
      description = if (identical(jarm[["transport"]], "query")) {
        paste(
          "JARM clients must receive the callback in the response",
          "parameter; direct OAuth callback parameters are not accepted."
        )
      } else {
        paste(
          "JARM clients must resume from the validated form_post",
          "callback handle; direct OAuth callback parameters are not",
          "accepted."
        )
      },
      reason = "direct_callback_params_for_jarm_client"
    ))
  }
  if (form_post) {
    return(reject(
      description = paste(
        "form_post clients must resume from the validated callback handle;",
        "direct OAuth query parameters are not accepted."
      ),
      reason = "wrong_callback_transport"
    ))
  }

  type <- tryCatch(
    validate_oauth_callback_shape(
      code = query[["code"]],
      state = query[["state"]],
      error = query[["error"]],
      context = "OAuth query callback"
    ),
    error = identity
  )
  if (!inherits(type, "error")) {
    return(list(type = type))
  }

  if (
    xor(!is.null(query[["code"]]), !is.null(query[["error"]])) &&
      !is_valid_string(query[["state"]])
  ) {
    return(reject(
      conditionMessage(type),
      "missing_direct_callback_state",
      error_code = "invalid_state"
    ))
  }
  reject(conditionMessage(type), "invalid_direct_callback_shape")
}
