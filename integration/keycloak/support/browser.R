# 1 Browser sessions and binding cookies ---------------------------------------

keycloak_browser_port_in_use <- function(port) {
  con <- suppressWarnings(try(
    socketConnection(
      host = "127.0.0.1",
      port = as.integer(port),
      server = FALSE,
      blocking = TRUE,
      open = "r+",
      timeout = 1
    ),
    silent = TRUE
  ))
  if (!inherits(con, "try-error")) {
    try(close(con), silent = TRUE)
    return(TRUE)
  }
  FALSE
}

# shinytest2 <= 0.5.1 can leave `shiny_worker_id` as a zero-length value when
# more than one live AppDriver is active. Its logging code assumes that value
# has length one, so both ordinary driver methods and `[["stop"]]()` can fail before
# the child Shiny process is terminated. Normalize the field before stopping
# and retain a direct process kill as a last-resort cleanup so one failed E2E
# test cannot occupy a shared port and cause later tests to skip.
keycloak_stop_app_driver <- function(drv) {
  private <- try(drv[[".__enclos_env__"]][["private"]], silent = TRUE)
  process <- NULL

  if (!inherits(private, "try-error") && is.environment(private)) {
    process <- private[["shiny_process"]]
    worker_id <- private[["shiny_worker_id"]]
    if (length(worker_id) != 1L) {
      private[["shiny_worker_id"]] <- NA_character_
    }
  }

  try(drv[["stop"]](), silent = TRUE)

  if (!inherits(private, "try-error") && is.environment(private)) {
    if (
      !is.null(process) &&
        isTRUE(tryCatch(
          process[["is_alive"]](),
          error = function(...) FALSE
        ))
    ) {
      try(process[["kill"]](), silent = TRUE)
    }
    if (!is.null(process) && is.function(process[["wait"]])) {
      try(process[["wait"]](timeout = 5000), silent = TRUE)
    }
  }

  invisible(NULL)
}

keycloak_wait_for_login_or_auth_result <- function(
  drv,
  auth_selector = "#auth_state",
  timeout = 10000,
  interval = 0.25
) {
  deadline <- Sys.time() + (timeout / 1000)
  auth_selector_json <- jsonlite::toJSON(auth_selector, auto_unbox = TRUE)

  while (Sys.time() < deadline) {
    state <- drv[["get_js"]](
      paste0(
        "(function () {",
        "  if (document.querySelector('#kc-login')) { return 'login'; }",
        "  var el = document.querySelector(",
        auth_selector_json,
        ");",
        "  if (!el) { return ''; }",
        "  var text = el.innerText || '';",
        "  if (text.includes('authenticated: TRUE')) { return 'done'; }",
        "  if ((text.includes('error_description:') && ",
        "      !text.includes('error_description: <none>')) || ",
        "      (text.includes('error_desc:') && ",
        "      !text.includes('error_desc: <none>'))) {",
        "    return 'done';",
        "  }",
        "  return '';",
        "})()"
      )
    )

    if (identical(state, "login") || identical(state, "done")) {
      return(state)
    }

    Sys.sleep(interval)
  }

  stop(
    "Timed out waiting for a Keycloak login form or auth result",
    call. = FALSE
  )
}

keycloak_submit_browser_login <- function(
  drv,
  username = "alice",
  password = username,
  auth_selector = "#auth_state",
  timeout = 20000,
  interval = 0.25
) {
  login_state <- keycloak_wait_for_login_or_auth_result(
    drv,
    auth_selector = auth_selector,
    timeout = timeout,
    interval = interval
  )
  if (identical(login_state, "done")) {
    return(invisible("already-authenticated"))
  }

  auth_selector_json <- jsonlite::toJSON(auth_selector, auto_unbox = TRUE)
  username_json <- jsonlite::toJSON(username, auto_unbox = TRUE)
  password_json <- jsonlite::toJSON(password, auto_unbox = TRUE)

  drv[["run_js"]](
    paste0(
      "(function () {",
      "  var authState = document.querySelector(",
      auth_selector_json,
      ");",
      "  var authText = authState ? (authState.innerText || '') : '';",
      "  if (authText.indexOf('authenticated: TRUE') !== -1) {",
      "    return 'already-authenticated';",
      "  }",
      "  var login = document.querySelector('#kc-login');",
      "  var form = login && login.form ? login.form : document.querySelector('form');",
      "  var usernameInput = document.querySelector('#username');",
      "  var passwordInput = document.querySelector('#password');",
      "  if (!(form && login && usernameInput && passwordInput)) {",
      "    return 'login-form-missing';",
      "  }",
      "  function setValue(input, value) {",
      "    input.focus();",
      "    input.value = value;",
      "    input.dispatchEvent(new Event('input', { bubbles: true }));",
      "    input.dispatchEvent(new Event('change', { bubbles: true }));",
      "  }",
      "  setValue(usernameInput, ",
      username_json,
      ");",
      "  setValue(passwordInput, ",
      password_json,
      ");",
      "  HTMLFormElement.prototype.submit.call(form);",
      "  return 'submitted';",
      "})()"
    )
  )
}

keycloak_get_auth_state_robust <- function(
  drv,
  auth_selector = "#auth_state",
  max_attempts = 10,
  delay = 0.5
) {
  auth_selector_json <- jsonlite::toJSON(auth_selector, auto_unbox = TRUE)

  for (i in seq_len(max_attempts)) {
    auth_state <- drv[["get_js"]](
      paste0(
        "(function () {",
        "  var el = document.querySelector(",
        auth_selector_json,
        ");",
        "  return el ? (el.innerText || '') : '';",
        "})()"
      )
    )

    if (
      nchar(auth_state) > 0 &&
        (grepl("authenticated: TRUE", auth_state, fixed = TRUE) ||
          !grepl("error_description: <none>", auth_state, fixed = TRUE))
    ) {
      return(trimws(auth_state))
    }

    Sys.sleep(delay)
  }

  ""
}

browser_cookie_name <- function(id, redirect_uri, prefix = "shinyOAuth_sid") {
  instance <- shinyOAuth:::build_oauth_module_browser_token_instance(
    list(ns = function(x) paste0(id, "-", x)),
    id,
    redirect_uri
  )
  paste0(prefix, "-", instance)
}

browser_cookie_candidates <- function(id, redirect_uri) {
  c(
    browser_cookie_name(id, redirect_uri),
    browser_cookie_name(id, redirect_uri, prefix = "__Host-shinyOAuth_sid")
  )
}

get_browser_cookie <- function(drv, name) {
  cookies <- drv[["get_chromote_session"]]()[["Network"]][["getAllCookies"]]()[[
    "cookies",
    exact = TRUE
  ]]
  matches <- Filter(
    function(cookie) identical(cookie[["name"]], name),
    cookies
  )
  if (length(matches) == 0L) {
    return(NULL)
  }

  testthat::expect_length(matches, 1L)
  matches[[1]]
}

# Snapshot the initiating tab for positive-control recovery. The cookie name
# ends in a transaction ID; sessionStorage uses the application name alone.
snapshot_browser_binding <- function(drv, cookie) {
  stopifnot(!is.null(cookie))
  key <- paste0(sub("-[a-f0-9]{32}$", "", cookie[["name"]]), ":binding")
  record <- drv[["get_js"]](paste0(
    "window.sessionStorage.getItem(",
    jsonlite::toJSON(key, auto_unbox = TRUE),
    ")"
  ))
  stopifnot(keycloak_nonempty_string(record))
  list(cookie = cookie, key = key, record = record)
}

restore_browser_binding <- function(drv, snapshot) {
  cookie <- snapshot[["cookie"]]
  cookie_text <- paste0(
    cookie[["name"]],
    "=",
    cookie[["value"]],
    "; Path=",
    cookie[["path"]],
    "; SameSite=",
    cookie[["sameSite"]] %||% "Strict",
    if (isTRUE(cookie[["secure"]])) "; Secure" else ""
  )
  drv[["run_js"]](paste0(
    "window.sessionStorage.setItem(",
    jsonlite::toJSON(snapshot[["key"]], auto_unbox = TRUE),
    ",",
    jsonlite::toJSON(snapshot[["record"]], auto_unbox = TRUE),
    ");",
    "document.cookie = ",
    jsonlite::toJSON(cookie_text, auto_unbox = TRUE),
    ";"
  ))
  invisible(NULL)
}

wait_for_browser_cookie <- function(
  drv,
  name,
  timeout = 8,
  idle_ms = 200
) {
  deadline <- Sys.time() + timeout

  repeat {
    cookie <- get_browser_cookie(drv, name)
    if (!is.null(cookie)) {
      return(cookie)
    }
    if (Sys.time() > deadline) {
      return(NULL)
    }
    drv[["wait_for_idle"]](idle_ms)
  }
}

find_browser_token_cookie <- function(
  drv,
  id,
  redirect_uri,
  timeout = 8,
  idle_ms = 200
) {
  deadline <- Sys.time() + timeout
  names <- browser_cookie_candidates(id, redirect_uri)

  repeat {
    for (name in names) {
      # Older transaction cookies may still exist. Resolve the active marker
      # from this application's record in the current tab, never by prefix.
      binding_id <- drv[["get_js"]](paste0(
        "JSON.parse(window.sessionStorage.getItem(",
        jsonlite::toJSON(paste0(name, ":binding"), auto_unbox = TRUE),
        "))?.id || null"
      ))
      if (is.null(binding_id)) {
        next
      }
      cookie <- get_browser_cookie(drv, paste0(name, "-", binding_id))
      if (!is.null(cookie)) {
        return(cookie)
      }
    }
    if (Sys.time() > deadline) {
      return(NULL)
    }
    drv[["wait_for_idle"]](idle_ms)
  }
}


# 2 Authorization page navigation ----------------------------------------------

#' Wait for the app to publish a login URL
#'
#' Wait for the common output before reading scenario-specific fields.
#'
#' @param drv Running Shiny app driver.
#' @param read_state Function that reads the outputs used by this scenario.
#' @param timeout Time to wait in milliseconds.
#' @return The browser state returned by the reader.
#' @keywords internal
#' @noRd
keycloak_wait_for_auth_url <- function(drv, read_state, timeout = 15000) {
  drv[["wait_for_js"]](
    "
    (function () {
      var el = document.querySelector('#auth_url');
      return !!(el && el.innerText && el.innerText !== '<none>');
    })();
    ",
    timeout = timeout
  )
  read_state(drv)
}

#' Read the shared login outputs
#'
#' Read readiness, authentication status, login URL and user information
#' together.
#'
#' @param drv Running Shiny app driver.
#' @return A snapshot of the four rendered values.
#' @keywords internal
#' @noRd
keycloak_browser_state <- function(drv) {
  jsonlite::parse_json(
    drv[["get_js"]](
      "
    JSON.stringify((function () {
      var ready = document.querySelector('#ready_state');
      var auth = document.querySelector('#auth_state');
      var authUrl = document.querySelector('#auth_url');
      var userInfo = document.querySelector('#user_info');
      return {
        ready_state: ready ? (ready.innerText || '') : '',
        auth_state: auth ? (auth.innerText || '') : '',
        auth_url: authUrl ? (authUrl.innerText || '') : '',
        user_info: userInfo ? (userInfo.innerText || '') : '{}'
      };
    })())
  "
    ),
    simplifyVector = FALSE
  )
}

#' Navigate a Keycloak test browser
#'
#' Encode the destination as a JavaScript string before changing the current
#' location.
#'
#' @param drv Running Shiny app driver.
#' @param url Destination URL.
#' @return The result of the browser script.
#' @keywords internal
#' @noRd
keycloak_navigate <- function(drv, url) {
  url_json <- jsonlite::toJSON(url, auto_unbox = TRUE)
  drv[["run_js"]](paste0("window.location.href = ", url_json, ";"))
}
