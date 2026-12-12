test_that("expired token marks token_stale in indefinite_session", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE,
      indefinite_session = TRUE,
      refresh_check_interval = 100
    ),
    expr = {
      # Seed an already expired token
      t <- OAuthToken(
        access_token = "x",
        refresh_token = NA_character_,
        expires_at = as.numeric(Sys.time()) - 5,
        id_token = NA_character_
      )
      values[["token"]] <- t
      session[["flushReact"]]()
      # In indefinite_session mode we keep token but mark stale
      expect_true(isTRUE(values[["authenticated"]]))
      expect_true(
        is.logical(values[["token_stale"]]) && isTRUE(values[["token_stale"]])
      )

      # A fresh successful login should reset the flag
      values[["token"]] <- OAuthToken(
        access_token = "fresh",
        refresh_token = NA_character_,
        expires_at = as.numeric(Sys.time()) + 3600,
        id_token = NA_character_
      )
      session[["flushReact"]]()
      expect_false(isTRUE(values[["token_stale"]]))
    }
  )
})

test_that("indefinite sessions mark a future deadline stale before fallback polling", {
  local_options(shinyOAuth.skip_browser_token = TRUE)
  now <- Sys.time()
  local_mocked_bindings(Sys.time = function() now, .package = "base")
  shiny::testServer(
    oauth_module_server,
    args = list(id = "auth", client = make_test_client(), auto_redirect = FALSE,
                indefinite_session = TRUE),
    {
      values[["token"]] <- OAuthToken(access_token = "example", expires_at = as.numeric(now) + 0.5)
      session[["flushReact"]]()
      expect_false(values[["token_stale"]])
      now <<- now + 0.75
      session[["elapse"]](750)
      expect_true(values[["authenticated"]])
      expect_true(values[["token_stale"]])
    }
  )
})

test_that("proactive jitter leaves time to refresh with a fractional lead", {
  local_options(shinyOAuth.skip_browser_token = TRUE)
  now <- Sys.time()
  local_mocked_bindings(Sys.time = function() now, .package = "base")
  args <- list(id = "auth", client = make_test_client(), auto_redirect = FALSE,
               refresh_proactively = TRUE, refresh_lead_seconds = 0)
  expect_error(shiny::testServer(oauth_module_server, args = args, {}),
               "positive refresh_lead_seconds")
  args[["refresh_lead_seconds"]] <- 0.1
  calls <- 0L
  local_mocked_bindings(refresh_token_dispatch = function(...) {
    calls <<- calls + 1L
    manager_test_token("fresh")
  })
  shiny::testServer(oauth_module_server, args = args, {
    token <- manager_test_token()
    token@expires_at <- as.numeric(now) + 1
    .accept_login_token(token, NULL)
    session[["flushReact"]]()
    expect_identical(calls, 0L)
    now <<- now + 0.975
    session[["elapse"]](975)
    expect_identical(calls, 1L)
    expect_identical(values[["token"]]@access_token, "fresh")
  })
})
