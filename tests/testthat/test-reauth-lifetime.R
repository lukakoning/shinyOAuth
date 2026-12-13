test_that("SMART OIDC rejects unsupported reauthentication ages at startup", {
  for (identity in c("openid", "fhirUser")) {
    client <- smart_client(
      smart_client_fixture(oidc = TRUE),
      "example",
      "https://app.example/callback",
      scopes = character(),
      identity = identity
    )

    expect_error(
      oauth_module_server(
        "auth",
        client,
        auto_redirect = FALSE,
        reauth_after_seconds = 60
      ),
      "SMART clients with OIDC identity do not support remote freshness",
      class = "shinyOAuth_config_error"
    )

    for (indefinite in c(FALSE, TRUE)) {
      shiny::testServer(
        app = oauth_module_server,
        args = list(
          id = "auth",
          client = client,
          auto_redirect = FALSE,
          indefinite_session = indefinite,
          reauth_after_seconds = if (indefinite) 60 else NULL
        ),
        expr = {
          expect_null(values[["token"]])
        }
      )
    }
  }
})

test_that("SMART without identity can reauthorize after its local lifetime", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))
  client <- smart_client(
    smart_client_fixture(),
    "example",
    "https://app.example/callback",
    scopes = c("launch/patient", "patient/Patient.r")
  )

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = client,
      auto_redirect = FALSE,
      reauth_after_seconds = 1
    ),
    expr = {
      values[["auth_started_at"]] <- as.numeric(Sys.time()) - 10
      values[["token"]] <- OAuthToken(
        access_token = "old",
        expires_at = as.numeric(Sys.time()) + 3600
      )
      session[["flushReact"]]()

      expect_identical(values[["error"]], "reauth_required")
      url <- values[["build_auth_url"]]()
      expect_true(is_valid_string(url))
      expect_true(is.na(parse_query_param(url, "max_age")))
      expect_identical(values[["error"]], "reauth_required")
    }
  )
})

test_that("token refresh does not extend reauthentication lifetime", {
  skip_if_not_installed("promises")
  skip_if_not_installed("later")
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  for (async_mode in c(FALSE, TRUE)) {
    cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)
    auth_started_at <- as.numeric(Sys.time()) - 5

    shiny::testServer(
      app = oauth_module_server,
      args = list(
        id = "auth",
        client = cli,
        auto_redirect = FALSE,
        async = async_mode,
        reauth_after_seconds = 60,
        refresh_proactively = TRUE,
        refresh_lead_seconds = 4000,
        refresh_check_interval = 100
      ),
      expr = {
        refreshed <- OAuthToken(
          access_token = "refreshed",
          refresh_token = "refresh-2",
          expires_at = as.numeric(Sys.time()) + 10000
        )

        with_mocked_bindings(
          refresh_token_dispatch = function(...) {
            if (isTRUE(async_mode)) {
              promises::promise_resolve(refreshed)
            } else {
              refreshed
            }
          },
          .package = "shinyOAuth",
          {
            values[["auth_started_at"]] <- auth_started_at
            values[["token"]] <- OAuthToken(
              access_token = "initial",
              refresh_token = "refresh-1",
              expires_at = as.numeric(Sys.time()) + 3600
            )
            poll_for_async(
              function() values[["refresh_success_generation"]] == 1L,
              session
            )
          }
        )

        expect_identical(
          values[["auth_started_at"]],
          auth_started_at,
          info = paste("async =", async_mode)
        )
        expect_identical(values[["token"]]@access_token, "refreshed")
      }
    )
  }
})

test_that("OIDC reauthentication sends and binds max_age zero", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = TRUE)

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE,
      reauth_after_seconds = 1
    ),
    expr = {
      values[["auth_started_at"]] <- as.numeric(Sys.time()) - 10
      values[["token"]] <- OAuthToken(
        access_token = "old",
        expires_at = as.numeric(Sys.time()) + 3600
      )
      session[["flushReact"]]()

      expect_identical(values[["error"]], "reauth_required")
      url <- values[["build_auth_url"]]()
      state <- parse_query_param(url, "state")
      payload <- shinyOAuth:::state_payload_decrypt_validate(cli, state)

      expect_identical(
        parse_query_param(url, "max_age", decode = TRUE),
        "0"
      )
      expect_equal(payload[["max_age"]], 0)
    }
  )
})

test_that("OAuth-only reauthentication remains a local lifetime", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE,
      reauth_after_seconds = 1
    ),
    expr = {
      values[["auth_started_at"]] <- as.numeric(Sys.time()) - 10
      values[["token"]] <- OAuthToken(
        access_token = "old",
        expires_at = as.numeric(Sys.time()) + 3600
      )
      session[["flushReact"]]()

      expect_identical(values[["error"]], "reauth_required")
      url <- values[["build_auth_url"]]()
      expect_true(is.na(parse_query_param(
        url,
        "max_age",
        decode = TRUE
      )))
    }
  )
})

test_that("large reauthentication lifetimes format safely", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))
  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)
  lifetime <- as.double(.Machine[["integer.max"]]) + 1

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE,
      reauth_after_seconds = lifetime
    ),
    expr = {
      values[["auth_started_at"]] <- as.numeric(Sys.time()) - lifetime - 10
      values[["token"]] <- OAuthToken(
        access_token = "old",
        expires_at = as.numeric(Sys.time()) + 3600
      )

      expect_no_warning(session[["flushReact"]]())
      expect_identical(values[["error"]], "reauth_required")
      expect_identical(
        values[["error_description"]],
        "Reauthentication required after 2147483648 seconds"
      )
    }
  )
})

test_that("validated auth_time starts the reauthentication lifetime", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)
  auth_time <- floor(as.numeric(Sys.time())) - 30
  token <- OAuthToken(
    access_token = "with-auth-time",
    id_token = build_dummy_jwt(list(sub = "user-1", auth_time = auth_time)),
    id_token_validated = TRUE,
    expires_at = as.numeric(Sys.time()) + 3600
  )

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE
    ),
    expr = {
      url <- values[["build_auth_url"]]()
      state <- parse_query_param(url, "state")

      with_mocked_bindings(
        complete_authorization = function(...) token,
        .package = "shinyOAuth",
        {
          values[[".process_query"]](paste0("?code=ok&state=", state))
        }
      )

      expect_identical(values[["auth_started_at"]], auth_time)
      expect_identical(
        values[["token"]]@access_token,
        "with-auth-time"
      )
    }
  )
})

test_that("transaction max_age requires a validated ID token", {
  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)

  expect_error(
    shinyOAuth:::verify_token_set(
      cli,
      token_set = list(
        access_token = "access-only",
        token_type = "Bearer",
        scope = "openid"
      ),
      nonce = NULL,
      requested_max_age = 0
    ),
    "ID token required"
  )
})

test_that("a verified denial preserves forced login in a new session", {
  withr::local_options(list(shinyOAuth.skip_browser_token = FALSE))
  cli <- make_test_client(use_nonce = TRUE)
  args <- list(
    id = "auth",
    client = cli,
    auto_redirect = FALSE,
    reauth_after_seconds = 60
  )
  state <- browser <- NULL
  shiny::testServer(oauth_module_server, args = args, {
    values[["auth_started_at"]] <- as.numeric(Sys.time()) - 70
    values[["token"]] <- OAuthToken(
      access_token = "old",
      expires_at = as.numeric(Sys.time()) + 600
    )
    session[["flushReact"]]()
    url <- NULL
    promises::then(values[["build_auth_url"]](), function(x) {
      url <<- x
    })
    browser <<- browser_ack[["token"]]
    session[["setInputs"]](
      shinyOAuth_sid = browser,
      shinyOAuth_cookie_ack = list(requestId = browser_ack[["id"]])
    )
    poll_for_async(function() !is.null(url), session)
    expect_identical(parse_query_param(url, "max_age"), "0")
    state <<- parse_query_param(url, "state")
  })
  shiny::testServer(oauth_module_server, args = args, {
    session[["flushReact"]]()
    session[["setInputs"]](shinyOAuth_sid = browser)
    values[[".process_query"]](paste0("?error=access_denied&state=", state))
    expect_identical(values[["error"]], "access_denied")
    url <- NULL
    promises::then(values[["build_auth_url"]](), function(x) {
      url <<- x
    })
    session[["setInputs"]](
      shinyOAuth_sid = browser_ack[["token"]],
      shinyOAuth_cookie_ack = list(requestId = browser_ack[["id"]])
    )
    poll_for_async(function() !is.null(url), session)
    expect_identical(parse_query_param(url, "max_age"), "0")
  })
})

test_that("refresh failure across the login deadline still forces OIDC login", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))
  cli <- make_test_client(use_nonce = TRUE)
  shiny::testServer(
    oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE,
      reauth_after_seconds = 60
    ),
    {
      .accept_login_token(
        OAuthToken(
          access_token = "old",
          refresh_token = "rt",
          expires_at = as.numeric(Sys.time()) + 600
        ),
        NULL
      )
      session[["flushReact"]]()
      current <- values[["connection"]]()
      with_mocked_bindings(
        expect_error(current[["refresh"]]()),
        refresh_token_dispatch = function(...) {
          values[["auth_started_at"]] <- as.numeric(Sys.time()) - 70
          stop("provider unavailable")
        },
        .package = "shinyOAuth"
      )
      expect_null(values[["token"]])
      expect_identical(
        parse_query_param(values[["build_auth_url"]](), "max_age"),
        "0"
      )
    }
  )
})

test_that("session deadlines distinguish login age, token expiry and refresh grace", {
  token <- OAuthToken(access_token = "test", expires_at = 110)
  ordinary <- module_session_deadlines(token, 100, FALSE, 20, FALSE)
  expect_equal(ordinary, list(token = 110, reauth = 120, authenticated = 110))
  expect_equal(module_refresh_deadline(ordinary[["token"]], 2), 117)
  targeted <- module_session_deadlines(token, 100, FALSE, 20, TRUE)
  expect_equal(targeted, list(token = 110, reauth = 120, authenticated = 120))
  indefinite <- module_session_deadlines(token, 100, TRUE, 20, FALSE)
  expect_equal(indefinite, list(token = 110, reauth = Inf, authenticated = Inf))
  expect_equal(module_reauth_deadline(NA_real_, FALSE, 20), Inf)
  expect_equal(module_reauth_deadline(100, FALSE, NULL), Inf)
  token@expires_at <- NA_real_
  expect_equal(
    module_session_deadlines(token, 100, FALSE, 20, FALSE)[["authenticated"]],
    120
  )
})
