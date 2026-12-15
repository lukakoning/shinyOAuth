# 1 HTTP login and authorization results ---------------------------------------

#' Drive the Keycloak login form headlessly
#'
#' Given an authorization URL, fetches the HTML login page from Keycloak,
#' fills in credentials, submits the form, and follows redirects until the
#' authorization code is captured at the redirect_uri. This drives the flow
#' over HTTP without a real browser, so it is appropriate for protocol coverage
#' but does not prove cookie-boundary, SameSite, or live redirect behavior.
#'
#' @param auth_url Full authorization URL including state, PKCE, etc.
#' @param username Keycloak username (default "alice")
#' @param password Keycloak password (default "alice")
#' @param redirect_uri Optional redirect URI used to detect the final callback
#'   hop. When omitted, this is parsed from `auth_url` if present.
#' @return A list with `code` (authorization code), `state_payload`
#'   (the state returned on the callback), and `callback_url`
#'   (the final redirect URL back to the client).
perform_login_form_as <- function(
  auth_url,
  username = "alice",
  password = "alice",
  redirect_uri = NA_character_
) {
  code <- NA_character_
  callback_url <- NA_character_
  state_payload <- parse_query_param(auth_url, "state", decode = TRUE)

  if (!is.character(redirect_uri) || length(redirect_uri) != 1L) {
    redirect_uri <- NA_character_
  }
  if (is.na(redirect_uri) || !nzchar(redirect_uri)) {
    redirect_uri <- parse_query_param(auth_url, "redirect_uri", decode = TRUE)
  }

  resp1 <- httr2::request(auth_url) |>
    req_apply_keycloak_ca() |>
    httr2::req_error(is_error = function(resp) FALSE) |>
    httr2::req_headers(Accept = "text/html") |>
    httr2::req_options(followlocation = FALSE) |>
    httr2::req_perform()
  stopifnot(!httr2::resp_is_error(resp1))
  cookie_hdr <- merge_cookies("", resp1)
  current_url <- auth_url
  cur_resp <- resp1

  for (i in seq_len(5)) {
    status <- httr2::resp_status(cur_resp)
    if (status < 300 || status >= 400) {
      break
    }

    loc <- httr2::resp_header(cur_resp, "location")
    stopifnot(nzchar(loc))

    callback <- parse_callback_redirect(loc, redirect_uri)
    if (isTRUE(callback[["is_callback"]])) {
      callback_url <- loc
      code <- callback[["code"]]
      if (
        is.character(callback[["state"]]) &&
          nzchar(callback[["state"]])
      ) {
        state_payload <- callback[["state"]]
      }
      return(list(
        code = code,
        state_payload = state_payload,
        callback_url = callback_url
      ))
    }

    step <- follow_once(cur_resp, cookie_hdr)
    cur_resp <- step[["resp"]]
    current_url <- step[["url"]] %||% current_url
    cookie_hdr <- merge_cookies(cookie_hdr, cur_resp)
  }

  form_post <- parse_form_post_authorization_response(
    cur_resp,
    redirect_uri = redirect_uri
  )
  if (!is.null(form_post)) {
    return(form_post)
  }

  html <- httr2::resp_body_string(cur_resp)
  doc <- xml2::read_html(html)
  form <- rvest::html_element(doc, "form")
  stopifnot(!is.na(rvest::html_name(form)))
  action <- rvest::html_attr(form, "action")
  stopifnot(is.character(action) && nzchar(action))
  inputs <- rvest::html_elements(form, "input")
  names <- rvest::html_attr(inputs, "name")
  vals <- rvest::html_attr(inputs, "value")
  data <- as.list(stats::setNames(vals, names))
  data <- data[!is.na(names) & nzchar(names)]
  data[["username"]] <- username
  data[["password"]] <- password
  post_url <- to_abs(current_url, action)
  req_post <- httr2::request(post_url) |>
    req_apply_keycloak_ca() |>
    httr2::req_error(is_error = function(resp) FALSE) |>
    httr2::req_headers(Accept = "text/html", Cookie = cookie_hdr) |>
    httr2::req_options(followlocation = FALSE)
  req_post <- do.call(httr2::req_body_form, c(list(req_post), data))
  post_resp <- httr2::req_perform(req_post)
  cookie_hdr <- merge_cookies(cookie_hdr, post_resp)
  cur_resp <- post_resp
  for (i in seq_len(5)) {
    status <- httr2::resp_status(cur_resp)
    if (status >= 300 && status < 400) {
      loc <- httr2::resp_header(cur_resp, "location")
      stopifnot(nzchar(loc))
      callback <- parse_callback_redirect(loc, redirect_uri)
      if (isTRUE(callback[["is_callback"]])) {
        callback_url <- loc
        code <- callback[["code"]]
        if (
          is.character(callback[["state"]]) &&
            nzchar(callback[["state"]])
        ) {
          state_payload <- callback[["state"]]
        }
        break
      }
      step <- follow_once(cur_resp, cookie_hdr)
      cur_resp <- step[["resp"]]
      current_url <- step[["url"]] %||% current_url
      cookie_hdr <- merge_cookies(cookie_hdr, cur_resp)
    } else {
      break
    }
  }
  form_post <- parse_form_post_authorization_response(
    cur_resp,
    redirect_uri = redirect_uri
  )
  if (!is.null(form_post)) {
    return(form_post)
  }

  stopifnot(is.character(code) && nzchar(code))
  list(
    code = code,
    state_payload = state_payload,
    callback_url = callback_url
  )
}

#' Convenience wrapper: login as alice (default)
perform_login_form <- function(auth_url, redirect_uri = NA_character_) {
  perform_login_form_as(
    auth_url,
    "alice",
    "alice",
    redirect_uri = redirect_uri
  )
}

# Negative authorization assertions require an observed protocol rejection.
# Network, parser, and login-driver errors deliberately propagate to the test.
expect_no_authorization_code <- function(auth_url, redirect_uri) {
  result <- perform_login_form(auth_url, redirect_uri = redirect_uri)
  callback <- result[["callback_url"]]
  if (
    !keycloak_nonempty_string(callback) ||
      !identical(sub("[?#].*$", "", callback), sub("[?#].*$", "", redirect_uri))
  ) {
    testthat::fail(
      "No rejection callback observed at the configured redirect URI"
    )
    return(invisible(FALSE))
  }
  query <- shiny::parseQueryString(sub("^[^?]*\\??", "", callback))
  expected_state <- parse_query_param(auth_url, "state", decode = TRUE)
  if (
    keycloak_nonempty_string(result[["code"]]) ||
      !is.null(query[["code"]]) ||
      !identical(query[["error"]], "invalid_request") ||
      !identical(query[["state"]], expected_state) ||
      !keycloak_nonempty_string(query[["error_description"]]) ||
      !grepl(
        "PKCE|code[ _]challenge",
        query[["error_description"]],
        ignore.case = TRUE
      )
  ) {
    testthat::fail(
      "Expected a state-matched invalid_request callback identifying PKCE"
    )
    return(invisible(FALSE))
  }
  testthat::succeed()
  invisible(TRUE)
}
