test_that("a retained login invalidates cached primary status at expiry", {
  local_options(shinyOAuth.skip_browser_token = TRUE)
  now <- Sys.time()
  local_mocked_bindings(Sys.time = function() now, .package = "base")
  calls <- 0L
  local_mocked_bindings(req_with_retry = function(...) {
    calls <<- calls + 1L
  })
  shiny::testServer(
    oauth_module_server,
    args = list(
      id = "auth",
      client = make_test_client(),
      auto_redirect = FALSE,
      indefinite_session = TRUE
    ),
    {
      token <- manager_test_token()
      token@expires_at <- as.numeric(now) + 100
      .accept_login_token(token, NULL)
      current <- values[["connection"]]()
      status <- shiny::reactive(current[["summary"]]()[["status"]])
      usable <- shiny::reactive(current[["is_usable"]]())
      expect_identical(status(), "active")
      expect_true(usable())
      now <<- now + 101
      session[["elapse"]](101000)
      expect_identical(status(), "expired")
      expect_false(usable())
      expect_identical(calls, 0L)
    }
  )
})

test_that("target status reads track each token without acquiring or refreshing", {
  local_options(shinyOAuth.skip_browser_token = TRUE)
  provider <- make_test_provider()
  provider@token_target_mode <- "rfc8707"
  client <- oauth_client(
    provider,
    "app",
    "secret",
    redirect_uri = "https://app.example/callback",
    scopes = c("read", "write", "extra"),
    token_targets = list(
      primary = list(resource = "urn:primary", scopes = c("read", "write")),
      secondary = list(resource = "urn:secondary", scopes = "extra")
    ),
    token_target_default = "primary"
  )
  acquisitions <- 0L
  local_mocked_bindings(
    refresh_token_dispatch = function(...) {
      acquisitions <<- acquisitions + 1L
      token <- manager_test_token(access = "secondary-access")
      token@granted_scopes <- "extra"
      token
    },
    revoke_token = function(...) invisible(NULL)
  )
  shiny::testServer(
    oauth_module_server,
    args = list(id = "auth", client = client, auto_redirect = FALSE),
    {
      operation <- .begin_auth_operation("login", NULL, new_epoch = TRUE)
      .accept_login_token(manager_test_token(), NULL)
      .finish_auth_operation(operation, "login")
      current <- values[["connection"]]()
      expect_true(current[["is_usable"]]())
      expect_identical(current[["summary"]](), current[["summary"]]("primary"))
      expect_false(current[["is_usable"]]("secondary"))
      pending <- current[["summary"]]("secondary")
      expect_identical(pending[["status"]], "not_acquired")
      expect_identical(pending[["expires_at"]], NA_real_)
      expect_identical(acquisitions, 0L)

      expect_identical(
        current[["access_token"]](target = "secondary"),
        "secondary-access"
      )
      expect_true(current[["is_usable"]](target = "secondary"))
      expect_identical(current[["summary"]]("secondary")[["status"]], "active")
      bundle <- values[["targets"]]
      token <- bundle[["tokens"]][["secondary"]]
      token@expires_at <- as.numeric(Sys.time()) - 1
      bundle[["tokens"]][["secondary"]] <- token
      values[["targets"]] <- bundle
      expect_false(current[["is_usable"]]("secondary"))
      expired <- current[["summary"]](target = "secondary")
      expect_identical(expired[["status"]], "expired")
      expect_identical(expired[["expires_at"]], token@expires_at)
      expect_true(current[["is_usable"]]())
      expect_identical(acquisitions, 1L)

      for (method in c("is_usable", "summary")) {
        error <- tryCatch(current[[method]]("missing"), error = identity)
        expect_identical(error[["context"]][["reason"]], "unknown_target")
      }
      values[["logout"]]()
      expect_false(current[["is_usable"]]("secondary"))
      expect_error(
        current[["summary"]]("secondary"),
        class = "shinyOAuth_access_error"
      )
      expect_identical(acquisitions, 1L)
    }
  )
})

test_that("time alone invalidates cached secondary status for both connection factories", {
  local_options(shinyOAuth.skip_browser_token = TRUE)
  now <- Sys.time()
  local_mocked_bindings(Sys.time = function() now, .package = "base")
  provider <- make_test_provider()
  provider@token_target_mode <- "rfc8707"
  client <- oauth_client(
    provider,
    "app",
    "secret",
    redirect_uri = "https://app.example/callback",
    scopes = c("read", "write", "extra"),
    token_targets = list(
      primary = list(resource = "urn:primary", scopes = c("read", "write")),
      secondary = list(resource = "urn:secondary", scopes = "extra")
    ),
    token_target_default = c(label = "primary")
  )
  calls <- 0L
  local_mocked_bindings(req_with_retry = function(req, ...) {
    calls <<- calls + 1L
    httr2::response(
      req[["url"]],
      status = 200L,
      headers = list("content-type" = "application/json"),
      body = charToRaw(jsonlite::toJSON(
        list(
          access_token = paste0("secondary-", calls),
          token_type = "Bearer",
          expires_in = 100,
          scope = "extra"
        ),
        auto_unbox = TRUE
      ))
    )
  })
  check <- function(current, session) {
    force(current)
    before <- calls
    named <- c(display = "primary")
    expect_identical(
      current[["summary"]](named),
      current[["summary"]]("primary")
    )
    expect_true(current[["is_usable"]](named))
    expect_identical(
      current[["access_token"]](target = named),
      "synthetic-access"
    )
    expect_identical(current[["access_token"]](), "synthetic-access")
    expect_identical(calls, before)
    expect_true(current[["refresh"]](target = "secondary"))
    summary <- shiny::reactive(current[["summary"]]("secondary")[["status"]])
    usable <- shiny::reactive(current[["is_usable"]]("secondary"))
    targets <- shiny::reactive(current[["targets"]]()[["secondary"]][[
      "status"
    ]])
    expect_identical(summary(), "active")
    expect_true(usable())
    expect_identical(targets(), "active")
    now <<- now + 101
    session[["elapse"]](101000)
    expect_identical(summary(), "expired")
    expect_false(usable())
    expect_identical(targets(), "expired")
    expect_identical(calls, before + 1L)
    expect_true(current[["refresh"]](target = "secondary"))
    expect_identical(summary(), "active")
    expect_true(usable())
    expect_identical(targets(), "active")
  }
  shiny::testServer(
    oauth_module_server,
    args = list(id = "auth", client = client, auto_redirect = FALSE),
    {
      .accept_login_token(manager_test_token(), NULL)
      check(values[["connection"]](), session)
    }
  )
  fixture <- ordinary_manager_fixture(client)
  shiny::testServer(
    oauth_connections_server,
    args = list(id = "health", manager = fixture[["manager"]]),
    session = manager_test_session(manager_test_cookie(fixture)),
    {
      id <- manager_test_accept(controller)
      check(connection(id), session)
      record <- controller[["read"]](id)
      expect_identical(record[["status"]], "active")
      expect_null(record[["targets"]][["tokens"]][["primary"]])
    }
  )
})
