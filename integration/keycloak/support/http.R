# 1 Callback queries, cookies and redirects ------------------------------------

parse_query_param <- function(url, name, decode = FALSE) {
  q <- sub("^[^?]*\\?", "", url)
  if (identical(q, url) || !nzchar(q)) {
    return(NA_character_)
  }
  parts <- strsplit(q, "&", fixed = TRUE)[[1]]
  kv <- strsplit(parts, "=", fixed = TRUE)
  if (decode) {
    vals <- vapply(
      kv,
      function(p) if (length(p) > 1) utils::URLdecode(p[2]) else "",
      ""
    )
    names(vals) <- vapply(kv, function(p) utils::URLdecode(p[1]), "")
  } else {
    vals <- vapply(
      kv,
      function(p) if (length(p) > 1) p[2] else "",
      ""
    )
    names(vals) <- vapply(kv, function(p) p[1], "")
  }
  if (name %in% names(vals)) {
    vals[[name]]
  } else {
    NA_character_
  }
}

callback_query <- function(
  login_result,
  code = login_result[["code"]] %||% NA_character_,
  state = login_result[["state_payload"]] %||% NA_character_,
  iss = parse_query_param(
    login_result[["callback_url"]] %||% NA_character_,
    "iss",
    decode = TRUE
  )
) {
  callback_url <- login_result[["callback_url"]] %||%
    NA_character_
  response <- login_result[["response"]] %||% NA_character_

  if (
    !keycloak_nonempty_string(response) &&
      is.list(login_result[["form_post_fields"]])
  ) {
    response <- login_result[["form_post_fields"]][[
      "response",
      exact = TRUE
    ]] %||%
      NA_character_
  }
  if (
    !is.character(callback_url) ||
      length(callback_url) != 1L ||
      is.na(callback_url) ||
      !nzchar(callback_url) ||
      !grepl("?", callback_url, fixed = TRUE)
  ) {
    stop(
      "login_result$callback_url must be a non-empty callback URL",
      call. = FALSE
    )
  }

  if (keycloak_nonempty_string(response)) {
    return(paste0(
      "?response=",
      utils::URLencode(response, reserved = TRUE)
    ))
  }

  parts <- shiny::parseQueryString(
    sub("^\\?", "", sub("^[^?]*", "", callback_url)),
    nested = FALSE
  )
  parts[["code"]] <- code
  parts[["state"]] <- state
  parts[["iss"]] <- iss

  keep <- vapply(
    parts,
    function(value) {
      is.character(value) &&
        length(value) == 1L &&
        !is.na(value)
    },
    logical(1)
  )
  parts <- parts[keep]

  paste0(
    "?",
    paste(
      vapply(
        names(parts),
        function(name) {
          paste0(
            utils::URLencode(name, reserved = TRUE),
            "=",
            utils::URLencode(parts[[name]], reserved = TRUE)
          )
        },
        ""
      ),
      collapse = "&"
    )
  )
}

get_cookies <- function(resp) {
  sc <- httr2::resp_headers(resp)[
    tolower(names(httr2::resp_headers(resp))) == "set-cookie"
  ]
  if (length(sc) == 0) {
    return("")
  }
  kv <- vapply(sc, function(x) sub(";.*$", "", x), "")
  paste(kv, collapse = "; ")
}

merge_cookies <- function(cookie_hdr, resp) {
  jar <- character()

  add_cookie_pairs <- function(header_value) {
    if (!is.character(header_value) || length(header_value) != 1L) {
      return(invisible(NULL))
    }
    if (is.na(header_value) || !nzchar(header_value)) {
      return(invisible(NULL))
    }

    pairs <- strsplit(header_value, "; ", fixed = TRUE)[[1]]
    for (pair in pairs) {
      if (!nzchar(pair) || !grepl("=", pair, fixed = TRUE)) {
        next
      }
      nm <- sub("=.*$", "", pair)
      jar[[nm]] <<- pair
    }

    invisible(NULL)
  }

  add_cookie_pairs(cookie_hdr)
  add_cookie_pairs(get_cookies(resp))

  if (!length(jar)) {
    return("")
  }

  paste(unname(jar), collapse = "; ")
}

parse_callback_redirect <- function(loc, redirect_uri) {
  loc_code <- parse_query_param(loc, "code", decode = TRUE)
  loc_state <- parse_query_param(loc, "state", decode = TRUE)

  is_callback <-
    (!is.na(redirect_uri) &&
      nzchar(redirect_uri) &&
      startsWith(loc, redirect_uri)) ||
    (is.na(redirect_uri) &&
      is.character(loc_code) &&
      nzchar(loc_code) &&
      is.character(loc_state) &&
      nzchar(loc_state))

  list(
    is_callback = isTRUE(is_callback),
    code = loc_code,
    state = loc_state
  )
}

parse_form_post_authorization_response <- function(
  resp,
  redirect_uri = NA_character_
) {
  html <- tryCatch(httr2::resp_body_string(resp), error = function(...) "")
  if (!is.character(html) || length(html) != 1L || !nzchar(html)) {
    return(NULL)
  }
  if (!grepl("<form", html, ignore.case = TRUE, fixed = FALSE)) {
    return(NULL)
  }

  doc <- tryCatch(xml2::read_html(html), error = function(...) NULL)
  if (is.null(doc)) {
    return(NULL)
  }

  forms <- rvest::html_elements(doc, "form")
  if (length(forms) == 0L) {
    return(NULL)
  }

  for (form in forms) {
    method <- rvest::html_attr(form, "method") %||% ""
    if (!identical(tolower(method), "post")) {
      next
    }

    action <- rvest::html_attr(form, "action") %||% ""
    if (!keycloak_nonempty_string(action)) {
      next
    }

    base_url <- resp[["url"]] %||% redirect_uri
    action_url <- to_abs(base_url, action)
    if (
      keycloak_nonempty_string(redirect_uri) &&
        !startsWith(action_url, redirect_uri)
    ) {
      next
    }

    inputs <- rvest::html_elements(form, "input")
    names <- rvest::html_attr(inputs, "name")
    vals <- rvest::html_attr(inputs, "value")
    keep <- !is.na(names) & nzchar(names)
    if (!any(keep)) {
      next
    }

    vals[is.na(vals)] <- ""
    fields <- as.list(stats::setNames(vals[keep], names[keep]))
    code <- fields[["code"]] %||% NA_character_
    state <- fields[["state"]] %||% NA_character_
    response <- fields[["response"]] %||% NA_character_

    if (keycloak_nonempty_string(response)) {
      return(list(
        code = code,
        state_payload = state,
        callback_url = action_url,
        form_post_fields = fields,
        response = response,
        response_mode = "form_post.jwt"
      ))
    }

    if (keycloak_nonempty_string(code) && keycloak_nonempty_string(state)) {
      return(list(
        code = code,
        state_payload = state,
        callback_url = action_url,
        form_post_fields = fields,
        response_mode = "form_post"
      ))
    }
  }

  NULL
}

follow_once <- function(resp, cookie_hdr) {
  loc <- httr2::resp_header(resp, "location")
  if (is.null(loc) || !nzchar(loc)) {
    return(list(done = TRUE, url = NA_character_, resp = resp))
  }
  next_url <- to_abs(resp[["url"]] %||% loc, loc)
  r <- httr2::request(next_url) |>
    req_apply_keycloak_ca() |>
    httr2::req_error(is_error = function(resp) FALSE) |>
    httr2::req_headers(Accept = "text/html", Cookie = cookie_hdr) |>
    httr2::req_options(followlocation = FALSE) |>
    httr2::req_perform()
  list(
    done = (httr2::resp_status(r) < 300 || httr2::resp_status(r) >= 400),
    url = next_url,
    resp = r
  )
}

to_abs <- function(base, path) {
  if (grepl("^https?://", path)) {
    return(path)
  }
  u <- httr2::url_parse(base)
  paste0(
    u[["scheme"]],
    "://",
    u[["hostname"]],
    if (!is.na(u[["port"]])) {
      paste0(":", u[["port"]])
    } else {
      ""
    },
    path
  )
}
