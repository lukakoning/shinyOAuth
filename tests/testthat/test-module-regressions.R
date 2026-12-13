test_that("auto_redirected isn't set when auth URL build fails", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = TRUE,
      indefinite_session = TRUE
    ),
    expr = {
      # Force authorization preparation to fail and check the module error.
      with_mocked_bindings(
        start_authorization = function(...) {
          stop(structure(
            list(message = "boom"),
            class = c("error", "condition")
          ))
        },
        .package = "shinyOAuth",
        {
          # Simulate initial load with no code/error in query
          values[[".process_query"]]("")
          session[["flushReact"]]()
          # auto_redirected should remain FALSE because redirect didn't happen
          expect_false(isTRUE(values[["auto_redirected"]]))
          # Should also set an error code for visibility
          expect_identical(values[["error"]], "auth_url_error")
        }
      )
    }
  )
})

test_that("invalid shinyOAuth_sid input is rejected and regeneration attempted", {
  # Do NOT skip cookie handling to exercise validator path
  withr::local_options(list(shinyOAuth.skip_browser_token = FALSE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE,
      indefinite_session = TRUE
    ),
    expr = {
      # Inject an obviously invalid token (too short, uppercase)
      session[["setInputs"]](shinyOAuth_sid = "ABC")
      session[["flushReact"]]()
      # Server should not accept this as a browser_token
      expect_null(values[["browser_token"]])
      # Module did not set a fatal error; this is auto-repaired
      expect_false(identical(
        values[["error"]],
        "browser_cookie_error"
      ))
    }
  )
})

test_that("pending login ignores partial matches in query params", {
  withr::local_options(list(shinyOAuth.skip_browser_token = FALSE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)
  sess <- shiny::MockShinySession[["new"]]()
  sess[["clientData"]][["url_search"]] <- "?code_challenge=challenge"

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE,
      indefinite_session = TRUE
    ),
    session = sess,
    expr = {
      session[["flushReact"]]()

      values[["browser_token"]] <- NULL
      expect_identical(values[["request_login"]](), TRUE)
      expect_true(isTRUE(values[["pending_login"]]))
      expect_false(isTRUE(values[["auto_redirected"]]))

      values[["browser_token"]] <- valid_browser_token()
      session[["flushReact"]]()

      # A mirrored value alone cannot resume a newly requested login.
      expect_false(isTRUE(values[["auto_redirected"]]))
      session[["setInputs"]](
        shinyOAuth_sid = browser_ack[["token"]],
        shinyOAuth_cookie_ack = list(
          requestId = browser_ack[["id"]]
        )
      )
      for (i in seq_len(5)) {
        later::run_now()
        session[["flushReact"]]()
      }

      expect_false(isTRUE(values[["pending_login"]]))
      expect_true(isTRUE(values[["auto_redirected"]]))
      expect_null(values[["error"]])
    }
  )
})
