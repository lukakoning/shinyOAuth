integration_authorization_helpers <- function() {
  path <- test_path("..", "..", "integration", "keycloak", "helper-keycloak.R")
  skip_if_not(file.exists(path), "Integration helpers unavailable")
  env <- new.env(parent = environment())
  sys.source(path, envir = env, chdir = TRUE)
  env
}

test_that("negative authorization assertions propagate infrastructure errors", {
  integration <- integration_authorization_helpers()
  for (message in c(
    "Connection unavailable",
    "Login form missing",
    "Parser failed"
  )) {
    error <- simpleError(message)
    integration[["perform_login_form"]] <- function(...) stop(error)
    observed <- tryCatch(
      integration[["expect_no_authorization_code"]](
        "https://example.test/auth?state=test-state",
        "https://example.test/callback"
      ),
      error = identity
    )
    expect_identical(observed, error)
  }
})

test_that("negative authorization assertions require specific protocol evidence", {
  integration <- integration_authorization_helpers()
  auth <- "https://example.test/auth?state=test-state"
  redirect <- "https://example.test/callback"
  callback <- paste0(
    redirect,
    "?error=invalid_request&state=test-state&",
    "error_description=Missing%20parameter%3A%20code_challenge"
  )
  response <- list(code = NA_character_, callback_url = callback)
  integration[["perform_login_form"]] <- function(...) response
  expect_success(integration[["expect_no_authorization_code"]](auth, redirect))
  response[["callback_url"]] <- paste0(
    redirect,
    "?error=invalid_request&state=test-state&",
    "error_description=Invalid+parameter%3A+code+challenge+method+is+not+matching+the+configured+one"
  )
  expect_success(integration[["expect_no_authorization_code"]](auth, redirect))
  for (url in c(
    redirect,
    sub("invalid_request", "server_error", callback),
    sub("test-state", "unrelated-state", callback),
    sub("code_challenge", "redirect_uri", callback),
    paste0(callback, "&code=unexpected"),
    sub("/callback", "/elsewhere", callback)
  )) {
    response[["callback_url"]] <- url
    expect_failure(integration[["expect_no_authorization_code"]](
      auth,
      redirect
    ))
  }
})

test_that("Keycloak browser scenarios wait before reading their own outputs", {
  integration <- integration_authorization_helpers()
  events <- character()
  drv <- list(
    wait_for_js = function(script, timeout) {
      expect_match(script, "#auth_url", fixed = TRUE)
      events <<- c(events, paste("wait", timeout))
    },
    get_js = function(script) {
      events <<- c(events, "read")
      '{"auth_url":"https://example.test/authorize"}'
    },
    run_js = function(script) script
  )
  state <- integration[["keycloak_wait_for_auth_url"]](
    drv,
    integration[["keycloak_browser_state"]],
    timeout = 30000
  )
  expect_identical(events, c("wait 30000", "read"))
  expect_identical(state[["auth_url"]], "https://example.test/authorize")
  destination <- 'https://example.test/?q="quoted"'
  script <- integration[["keycloak_navigate"]](drv, destination)
  expect_match(
    script,
    as.character(jsonlite::toJSON(destination, auto_unbox = TRUE)),
    fixed = TRUE
  )
})
