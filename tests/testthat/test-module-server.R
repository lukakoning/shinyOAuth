test_that("manual login flow yields authenticated TRUE on success", {
  # Ensure module skips browser cookie dependency in tests
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE, # we'll drive the flow manually
      indefinite_session = TRUE # avoid expiry-related flakes
    ),
    expr = {
      # We should have a synthetic browser token available in tests
      expect_true(values[["has_browser_token"]]())

      # Build auth URL and capture state
      url <- values[["build_auth_url"]]()
      expect_true(is.character(url) && nzchar(url))
      enc <- parse_query_param(url, "state")
      expect_true(is.character(enc) && nzchar(enc))

      # Mock token exchange to avoid real HTTP
      token <- with_mocked_bindings(
        swap_code_for_token_set = function(client, code, code_verifier) {
          list(access_token = "t", token_type = "Bearer", expires_in = 3600)
        },
        .package = "shinyOAuth",
        {
          # Simulate provider callback
          values[[".process_query"]](paste0("?code=ok&state=", enc))
          session[["flushReact"]]()
          # Return the token for assertions
          values[["token"]]
        }
      )

      expect_false(is.null(token))
      session[["flushReact"]]()
      expect_true(
        is.logical(values[["authenticated"]]) &&
          isTRUE(values[["authenticated"]])
      )
      expect_null(values[["error"]])
      expect_null(values[["error_description"]])
    }
  )
})

test_that("manual build_auth_url keeps PAR lifetime metadata", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)
  cli@provider@par_url <- "https://example.com/par"

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE,
      indefinite_session = TRUE
    ),
    expr = {
      expect_true(values[["has_browser_token"]]())

      url <- with_mocked_bindings(
        req_with_retry = function(req, ...) {
          httr2::response(
            url = as.character(req[["url"]]),
            status = 201,
            headers = list("content-type" = "application/json"),
            body = charToRaw(
              '{"request_uri":"urn:ietf:params:oauth:request_uri:test","expires_in":90}'
            )
          )
        },
        .package = "shinyOAuth",
        {
          values[["build_auth_url"]]()
        }
      )

      expect_true(is.character(url) && nzchar(url))
      expect_match(url, "[?&]request_uri=")
      expect_identical(
        attr(url, "shinyOAuth.par_request_uri", exact = TRUE),
        "urn:ietf:params:oauth:request_uri:test"
      )
      expect_identical(
        attr(url, "shinyOAuth.par_expires_in", exact = TRUE),
        90
      )
      expect_s3_class(
        attr(url, "shinyOAuth.par_expires_at", exact = TRUE),
        "POSIXct"
      )
      expect_true(
        attr(url, "shinyOAuth.par_expires_at", exact = TRUE) > Sys.time()
      )
    }
  )
})

test_that("manual build_auth_url wires request_uri mode through the module publisher", {
  withr::local_options(list(
    shinyOAuth.skip_browser_token = TRUE,
    shinyOAuth.allowed_hosts = c(
      "example.com",
      "app.example.com",
      "client.example.com",
      "localhost"
    )
  ))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)
  cli@client_secret <- paste(rep("s", 32), collapse = "")
  cli@request_object_audience <- "https://issuer.example.com"
  cli@request_object_mode <- "request_uri"

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE,
      indefinite_session = TRUE
    ),
    expr = {
      expect_true(values[["has_browser_token"]]())

      url <- with_mocked_bindings(
        publish_shiny_request_object = function(
          session,
          request_object,
          request_handle_id,
          expires_at,
          base_url,
          oauth_client
        ) {
          expect_true(
            is.character(request_object) && nzchar(request_object)
          )
          expect_true(
            is.character(request_handle_id) && nzchar(request_handle_id)
          )
          expect_true(inherits(expires_at, c("POSIXct", "POSIXt")))
          expect_null(base_url)
          expect_identical(oauth_client@state_store, cli@state_store)
          "https://client.example.com/request-object"
        },
        .package = "shinyOAuth",
        {
          values[["build_auth_url"]]()
        }
      )

      expect_true(is.character(url) && nzchar(url))
      query_names <- names(shiny::parseQueryString(sub("^[^?]*\\?", "", url)))
      expect_setequal(
        query_names,
        c("client_id", "request_uri")
      )
      expect_identical(
        parse_query_param(url, "request_uri", decode = TRUE),
        "https://client.example.com/request-object"
      )
    }
  )
})

test_that("manual build_auth_url keeps OIDC outer params in request_uri mode", {
  withr::local_options(list(
    shinyOAuth.skip_browser_token = TRUE,
    shinyOAuth.allowed_hosts = c(
      "example.com",
      "app.example.com",
      "client.example.com",
      "localhost"
    )
  ))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE, scopes = "openid")
  cli@provider@issuer <- "https://example.com"
  cli@client_secret <- paste(rep("s", 32), collapse = "")
  cli@request_object_mode <- "request_uri"

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE,
      indefinite_session = TRUE
    ),
    expr = {
      url <- with_mocked_bindings(
        publish_shiny_request_object = function(...) {
          "https://client.example.com/request-object"
        },
        .package = "shinyOAuth",
        {
          values[["build_auth_url"]]()
        }
      )

      query_names <- names(shiny::parseQueryString(sub("^[^?]*\\?", "", url)))
      expect_setequal(
        query_names,
        c("client_id", "response_type", "scope", "request_uri")
      )
      expect_identical(
        parse_query_param(url, "request_uri", decode = TRUE),
        "https://client.example.com/request-object"
      )
    }
  )
})

test_that("request_uri mode requires a pinned public origin policy", {
  withr::local_options(list(
    shinyOAuth.skip_browser_token = TRUE,
    shinyOAuth.allowed_hosts = NULL
  ))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)
  cli@client_secret <- paste(rep("s", 32), collapse = "")
  cli@request_object_audience <- "https://issuer.example.com"
  cli@request_object_mode <- "request_uri"

  expect_error(
    shiny::testServer(
      app = oauth_module_server,
      args = list(
        id = "auth",
        client = cli,
        auto_redirect = FALSE,
        indefinite_session = TRUE
      ),
      expr = {}
    ),
    regexp = "request_uri_base_url|allowed_hosts"
  )
})

test_that("manual build_auth_url forwards request_uri_base_url through the module publisher", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)
  cli@client_secret <- paste(rep("s", 32), collapse = "")
  cli@request_object_audience <- "https://issuer.example.com"
  cli@request_object_mode <- "request_uri"

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE,
      indefinite_session = TRUE,
      request_uri_base_url = "https://public.example.com/app/"
    ),
    expr = {
      expect_true(values[["has_browser_token"]]())

      url <- with_mocked_bindings(
        publish_shiny_request_object = function(
          session,
          request_object,
          request_handle_id,
          expires_at,
          base_url,
          oauth_client
        ) {
          expect_true(
            is.character(request_object) && nzchar(request_object)
          )
          expect_true(
            is.character(request_handle_id) && nzchar(request_handle_id)
          )
          expect_true(inherits(expires_at, c("POSIXct", "POSIXt")))
          expect_identical(base_url, "https://public.example.com/app")
          expect_identical(oauth_client@state_store, cli@state_store)
          "https://public.example.com/app/request-object"
        },
        .package = "shinyOAuth",
        {
          values[["build_auth_url"]]()
        }
      )

      expect_true(is.character(url) && nzchar(url))
      query_names <- names(shiny::parseQueryString(sub("^[^?]*\\?", "", url)))
      expect_setequal(
        query_names,
        c("client_id", "request_uri")
      )
      expect_identical(
        parse_query_param(url, "request_uri", decode = TRUE),
        "https://public.example.com/app/request-object"
      )
    }
  )
})

test_that("manual sync login succeeds with browser-token protection enabled", {
  withr::local_options(list(shinyOAuth.skip_browser_token = FALSE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)
  btok <- valid_browser_token()

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE,
      async = FALSE,
      indefinite_session = TRUE
    ),
    expr = {
      expect_false(values[["has_browser_token"]]())

      session[["setInputs"]](shinyOAuth_sid = btok)
      session[["flushReact"]]()

      expect_true(values[["has_browser_token"]]())
      expect_identical(values[["browser_token"]], btok)

      url <- NULL
      promises::then(values[["build_auth_url"]](), function(value) {
        url <<- value
      })
      session[["setInputs"]](
        shinyOAuth_sid = browser_ack[["token"]],
        shinyOAuth_cookie_ack = list(
          requestId = browser_ack[["id"]]
        )
      )
      for (i in seq_len(8)) {
        later::run_now()
        session[["flushReact"]]()
      }
      expect_true(is.character(url) && nzchar(url))
      enc <- parse_query_param(url, "state")
      expect_true(is.character(enc) && nzchar(enc))

      token <- with_mocked_bindings(
        swap_code_for_token_set = function(client, code, code_verifier) {
          list(
            access_token = "t-sync-cookie",
            token_type = "Bearer",
            expires_in = 3600
          )
        },
        .package = "shinyOAuth",
        {
          values[[".process_query"]](paste0("?code=ok&state=", enc))
          session[["flushReact"]]()
          values[["token"]]
        }
      )

      expect_false(is.null(token))
      expect_true(isTRUE(values[["authenticated"]]))
      expect_null(values[["error"]])
      expect_null(values[["error_description"]])
    }
  )
})

test_that("login fails when introspection validation fails", {
  withr::local_options(list(shinyOAuth.expose_error_body = TRUE))
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)
  cli@provider@introspection_url <- "https://example.com/introspect"
  cli@introspect <- TRUE
  cli@introspect_elements <- character(0)

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE,
      indefinite_session = TRUE
    ),
    expr = {
      expect_true(values[["has_browser_token"]]())

      url <- values[["build_auth_url"]]()
      enc <- parse_query_param(url, "state")

      with_mocked_bindings(
        swap_code_for_token_set = function(client, code, code_verifier) {
          list(access_token = "t", token_type = "Bearer", expires_in = 3600)
        },
        req_with_retry = function(req, ...) {
          httr2::response(
            url = as.character(req[["url"]]),
            status = 200,
            headers = list("content-type" = "application/json"),
            body = charToRaw('{"active":false}')
          )
        },
        .package = "shinyOAuth",
        {
          values[[".process_query"]](paste0("?code=ok&state=", enc))
          session[["flushReact"]]()
        }
      )

      expect_false(isTRUE(values[["authenticated"]]))
      expect_null(values[["token"]])
      expect_identical(values[["error"]], "token_exchange_error")
      expect_true(
        is.character(values[["error_description"]]) &&
          grepl("not active", values[["error_description"]], ignore.case = TRUE)
      )
    }
  )
})

test_that("sync callback state failures surface invalid_state", {
  withr::local_options(list(shinyOAuth.expose_error_body = TRUE))
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE,
      async = FALSE,
      indefinite_session = TRUE
    ),
    expr = {
      expect_true(values[["has_browser_token"]]())

      url <- values[["build_auth_url"]]()
      enc <- parse_query_param(url, "state")

      values[["browser_token"]] <- paste(rep("cd", 64), collapse = "")

      with_mocked_bindings(
        swap_code_for_token_set = function(client, code, code_verifier) {
          fail("token exchange should not run after invalid_state")
        },
        .package = "shinyOAuth",
        {
          values[[".process_query"]](paste0("?code=bad&state=", enc))
          session[["flushReact"]]()
        }
      )

      expect_identical(values[["error"]], "invalid_state")
      expect_true(
        is.character(values[["error_description"]]) &&
          grepl(
            "browser token mismatch",
            values[["error_description"]],
            ignore.case = TRUE
          )
      )
      expect_null(values[["token"]])
    }
  )
})

test_that("async callback state failures surface invalid_state", {
  withr::local_options(list(shinyOAuth.expose_error_body = TRUE))
  skip_if_not_installed("later")
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)

  async_state_error <- tryCatch(
    shinyOAuth:::err_invalid_state("Async browser token mismatch"),
    error = function(e) e
  )

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE,
      async = TRUE,
      indefinite_session = TRUE
    ),
    expr = {
      expect_true(values[["has_browser_token"]]())

      url <- values[["build_auth_url"]]()
      enc <- parse_query_param(url, "state")

      with_mocked_bindings(
        prepare_client_for_worker = function(client) client,
        async_dispatch = function(...) {
          promises::promise_reject(async_state_error)
        },
        .package = "shinyOAuth",
        {
          values[[".process_query"]](paste0("?code=bad&state=", enc))

          deadline <- Sys.time() + 2
          while (is.null(values[["error"]]) && Sys.time() < deadline) {
            later::run_now(0.05)
            session[["flushReact"]]()
            Sys.sleep(0.01)
          }
        }
      )

      expect_identical(values[["error"]], "invalid_state")
      expect_true(
        is.character(values[["error_description"]]) &&
          grepl(
            "async browser token mismatch",
            values[["error_description"]],
            ignore.case = TRUE
          )
      )
      expect_null(values[["token"]])
    }
  )
})

test_that("auto_redirect triggers when unauthenticated and cookie present", {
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
      # Simulate the initial empty query string load
      values[[".process_query"]]("")
      session[["flushReact"]]()
      expect_true(isTRUE(values[["auto_redirected"]]))
    }
  )
})

test_that("authenticated becomes FALSE for expired token (default mode)", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE,
      indefinite_session = FALSE
    ),
    expr = {
      # Seed a token that is already expired
      t <- OAuthToken(
        access_token = "x",
        refresh_token = NA_character_,
        expires_at = as.numeric(Sys.time()) - 10,
        id_token = NA_character_
      )
      values[["token"]] <- t
      # Observer recalculates authenticated when token changes
      session[["flushReact"]]()
      expect_false(values[["authenticated"]])
    }
  )
})

test_that("reauth_after_seconds makes authenticated FALSE when max age exceeded", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE,
      reauth_after_seconds = 1,
      indefinite_session = FALSE
    ),
    expr = {
      # Valid token not expired, but make session "old"
      t <- OAuthToken(
        access_token = "x",
        refresh_token = NA_character_,
        expires_at = as.numeric(Sys.time()) + 3600,
        id_token = NA_character_
      )
      values[["token"]] <- t
      values[["auth_started_at"]] <- as.numeric(Sys.time()) - 5
      # Trigger recompute: poke token (no-op) to invalidate observer deps
      values[["token"]] <- values[["token"]]
      session[["flushReact"]]()
      expect_false(values[["authenticated"]])
    }
  )
})

test_that("authenticated TRUE for token with NA expires_at (no expiry)", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE,
      indefinite_session = FALSE
    ),
    expr = {
      # Token with NA expires_at should be treated as non-expiring
      t <- OAuthToken(
        access_token = "x",
        refresh_token = NA_character_,
        expires_at = NA_real_,
        id_token = NA_character_
      )
      values[["token"]] <- t
      session[["flushReact"]]()

      expect_true(values[["authenticated"]])
    }
  )
})

test_that("authenticated TRUE for token with Inf expires_at", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE,
      indefinite_session = FALSE
    ),
    expr = {
      # Token with Inf expires_at should be treated as non-expiring
      t <- OAuthToken(
        access_token = "x",
        refresh_token = NA_character_,
        expires_at = Inf,
        id_token = NA_character_
      )
      values[["token"]] <- t
      session[["flushReact"]]()

      expect_true(values[["authenticated"]])
    }
  )
})

test_that("authenticated FALSE when error is set (default mode)", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE,
      indefinite_session = FALSE
    ),
    expr = {
      # Valid token
      t <- OAuthToken(
        access_token = "x",
        refresh_token = NA_character_,
        expires_at = as.numeric(Sys.time()) + 3600,
        id_token = NA_character_
      )
      values[["token"]] <- t
      session[["flushReact"]]()
      expect_true(values[["authenticated"]])

      # Setting error should flip authenticated to FALSE
      values[["error"]] <- "some_error"
      session[["flushReact"]]()
      expect_false(values[["authenticated"]])

      # Clearing error should restore authenticated
      values[["error"]] <- NULL
      session[["flushReact"]]()
      expect_true(values[["authenticated"]])
    }
  )
})

test_that("authenticated FALSE when token is cleared", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE,
      indefinite_session = FALSE
    ),
    expr = {
      # Start with valid token
      t <- OAuthToken(
        access_token = "x",
        refresh_token = NA_character_,
        expires_at = as.numeric(Sys.time()) + 3600,
        id_token = NA_character_
      )
      values[["token"]] <- t
      session[["flushReact"]]()
      expect_true(values[["authenticated"]])

      # Clearing token should flip authenticated to FALSE
      values[["token"]] <- NULL
      session[["flushReact"]]()
      expect_false(values[["authenticated"]])
    }
  )
})

test_that("authenticated correct at exact expiry boundary", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE,
      indefinite_session = FALSE
    ),
    expr = {
      # Token expiring exactly now (edge case: now >= exp is FALSE)
      now <- as.numeric(Sys.time())
      t <- OAuthToken(
        access_token = "x",
        refresh_token = NA_character_,
        expires_at = now,
        id_token = NA_character_
      )
      values[["token"]] <- t
      session[["flushReact"]]()

      # At exact boundary, now >= exp should be TRUE, so authenticated = FALSE
      expect_false(values[["authenticated"]])
    }
  )
})

test_that("indefinite_session keeps authenticated TRUE even when expired or error", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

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
      # Expired token
      t <- OAuthToken(
        access_token = "x",
        refresh_token = NA_character_,
        expires_at = as.numeric(Sys.time()) - 10,
        id_token = NA_character_
      )
      values[["token"]] <- t
      # Even with an error, authenticated should remain TRUE in indefinite mode
      values[["error"]] <- "some_error"
      values[["error_description"]] <- "desc"
      # Poke token to trigger compute observer
      values[["token"]] <- values[["token"]]
      session[["flushReact"]]()
      expect_true(values[["authenticated"]])
    }
  )
})

test_that("provider error with valid state sets provider error and authenticated FALSE", {
  withr::local_options(list(shinyOAuth.expose_error_body = TRUE))
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)

  seen <- character(0)
  sess <- shiny::MockShinySession[["new"]]()
  orig <- sess[["sendCustomMessage"]]
  sess[["sendCustomMessage"]] <- function(type, message) {
    seen <<- c(seen, type)
    orig(type, message)
  }

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE
    ),
    session = sess,
    expr = {
      # Flush any pending reactive events from module initialization
      session[["flushReact"]]()

      url <- values[["build_auth_url"]]()
      enc <- parse_query_param(url, "state")
      values[[".process_query"]](paste0(
        "?error=access_denied&error_description=Nope&state=",
        enc
      ))
      session[["flushReact"]]()
      expect_identical(values[["error"]], "access_denied")
      expect_match(values[["error_description"]], "Nope")
      expect_false(values[["authenticated"]])

      expect_true(
        any(seen == "shinyOAuth:clearQueryAndFixTitle"),
        info = "Expected clearQueryAndFixTitle on provider error response"
      )
    }
  )
})

test_that("query callback rejects code and error before consuming state", {
  withr::local_options(list(shinyOAuth.expose_error_body = TRUE))
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))
  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE
    ),
    expr = {
      session[["flushReact"]]()

      url <- values[["build_auth_url"]]()
      enc <- parse_query_param(url, "state")
      payload <- shinyOAuth:::state_decrypt_gcm(enc, key = cli@state_key)
      cache_key <- shinyOAuth:::state_cache_key(payload[["state"]])
      expect_false(is.null(
        cli@state_store[["get"]](cache_key, missing = NULL)
      ))

      values[[".process_query"]](paste0(
        "?code=ok&error=access_denied&state=",
        enc
      ))
      session[["flushReact"]]()

      expect_identical(values[["error"]], "invalid_callback_query")
      expect_match(
        values[["error_description"]],
        "must not contain both code and error",
        fixed = TRUE
      )
      expect_false(is.null(
        cli@state_store[["get"]](cache_key, missing = NULL)
      ))
    }
  )
})

test_that("code callback without state is rejected as invalid state", {
  withr::local_options(list(shinyOAuth.expose_error_body = TRUE))
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))
  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE
    ),
    expr = {
      session[["flushReact"]]()

      values[[".process_query"]]("?code=ok")
      session[["flushReact"]]()

      expect_identical(values[["error"]], "invalid_state")
      expect_match(values[["error_description"]], "state")
      expect_false(isTRUE(values[["authenticated"]]))
      expect_null(values[["token"]])
    }
  )
})

test_that("error_uri from provider error callback is surfaced on a provider host", {
  withr::local_options(list(shinyOAuth.expose_error_body = TRUE))
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE
    ),
    expr = {
      session[["flushReact"]]()

      url <- values[["build_auth_url"]]()
      enc <- parse_query_param(url, "state")

      # Provider returns error + error_description + error_uri
      values[[".process_query"]](paste0(
        "?error=access_denied",
        "&error_description=Nope",
        "&error_uri=https%3A%2F%2Fexample.com%2Fhelp%2Faccess_denied",
        "&state=",
        enc
      ))
      session[["flushReact"]]()

      expect_identical(values[["error"]], "access_denied")
      expect_match(values[["error_description"]], "Nope")
      expect_identical(
        values[["error_uri"]],
        "https://example.com/help/access_denied"
      )
      expect_false(values[["authenticated"]])
    }
  )
})

test_that("https error_uri from an unrelated host is dropped", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE
    ),
    expr = {
      session[["flushReact"]]()

      url <- values[["build_auth_url"]]()
      enc <- parse_query_param(url, "state")

      values[[".process_query"]](paste0(
        "?error=access_denied",
        "&error_uri=https%3A%2F%2Fprovider.example%2Fhelp%2Faccess_denied",
        "&state=",
        enc
      ))
      session[["flushReact"]]()

      expect_identical(values[["error"]], "access_denied")
      expect_null(values[["error_uri"]])
      expect_false(values[["authenticated"]])
    }
  )
})

test_that("error_uri can use an explicitly allowlisted host", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)
  withr::local_options(list(
    shinyOAuth.allowed_hosts = c("provider.example")
  ))

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE
    ),
    expr = {
      session[["flushReact"]]()

      url <- values[["build_auth_url"]]()
      enc <- parse_query_param(url, "state")

      values[[".process_query"]](paste0(
        "?error=access_denied",
        "&error_uri=https%3A%2F%2Fprovider.example%2Fhelp%2Faccess_denied",
        "&state=",
        enc
      ))
      session[["flushReact"]]()

      expect_identical(values[["error"]], "access_denied")
      expect_identical(
        values[["error_uri"]],
        "https://provider.example/help/access_denied"
      )
      expect_false(values[["authenticated"]])
    }
  )
})

test_that("non-https error_uri from provider error callback is dropped", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE
    ),
    expr = {
      session[["flushReact"]]()

      url <- values[["build_auth_url"]]()
      enc <- parse_query_param(url, "state")

      values[[".process_query"]](paste0(
        "?error=access_denied",
        "&error_uri=javascript%3Aalert(1)",
        "&state=",
        enc
      ))
      session[["flushReact"]]()

      expect_identical(values[["error"]], "access_denied")
      expect_null(values[["error_uri"]])
      expect_false(values[["authenticated"]])
    }
  )
})

test_that("http error_uri from provider error callback is dropped", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE
    ),
    expr = {
      session[["flushReact"]]()

      url <- values[["build_auth_url"]]()
      enc <- parse_query_param(url, "state")

      values[[".process_query"]](paste0(
        "?error=access_denied",
        "&error_uri=http%3A%2F%2Fprovider.example%2Fhelp%2Faccess_denied",
        "&state=",
        enc
      ))
      session[["flushReact"]]()

      expect_identical(values[["error"]], "access_denied")
      expect_null(values[["error_uri"]])
      expect_false(values[["authenticated"]])
    }
  )
})

test_that("error_uri is NULL when provider omits it", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE
    ),
    expr = {
      session[["flushReact"]]()

      url <- values[["build_auth_url"]]()
      enc <- parse_query_param(url, "state")

      # Provider returns error without error_uri
      values[[".process_query"]](paste0(
        "?error=server_error&state=",
        enc
      ))
      session[["flushReact"]]()

      expect_identical(values[["error"]], "server_error")
      expect_null(values[["error_uri"]])
    }
  )
})

test_that("oversized error_uri in callback is rejected", {
  withr::local_options(list(shinyOAuth.expose_error_body = TRUE))
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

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
      url <- values[["build_auth_url"]]()
      enc <- parse_query_param(url, "state")

      values[[".process_query"]](
        paste0(
          "?error=access_denied&error_uri=",
          strrep("x", 3000),
          "&state=",
          enc
        )
      )
      session[["flushReact"]]()

      expect_identical(values[["error"]], "invalid_callback_query")
      expect_match(
        values[["error_description"]] %||% "",
        "error_uri"
      )
    }
  )
})

test_that("oversized callback query params are rejected", {
  withr::local_options(list(shinyOAuth.expose_error_body = TRUE))
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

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
      # Build a real state payload
      url <- values[["build_auth_url"]]()
      enc <- parse_query_param(url, "state")

      # Oversized code should short-circuit before token exchange
      called <- FALSE
      with_mocked_bindings(
        swap_code_for_token_set = function(client, code, code_verifier) {
          called <<- TRUE
          list(access_token = "t", expires_in = 3600)
        },
        .package = "shinyOAuth",
        {
          values[[".process_query"]](paste0(
            "?code=",
            strrep("a", 8193),
            "&state=",
            enc
          ))
          session[["flushReact"]]()
        }
      )

      expect_false(called)
      expect_identical(values[["error"]], "invalid_callback_query")
      expect_match(
        values[["error_description"]] %||% "",
        "exceeded maximum length"
      )

      # Oversized error_description should also be rejected
      values[["error"]] <- NULL
      values[["error_description"]] <- NULL
      values[[".process_query"]](
        paste0(
          "?error=access_denied&error_description=",
          strrep("x", 5000),
          "&state=",
          enc
        )
      )
      session[["flushReact"]]()
      expect_identical(values[["error"]], "invalid_callback_query")
      expect_match(
        values[["error_description"]] %||% "",
        "error_description"
      )
    }
  )
})

test_that("oversized raw callback query string is rejected", {
  withr::local_options(list(shinyOAuth.expose_error_body = TRUE))
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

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
      # Build a real state payload
      url <- values[["build_auth_url"]]()
      enc <- parse_query_param(url, "state")

      # Construct a very large query string that would otherwise proceed to
      # token exchange (code+state are valid), but should be rejected before
      # parsing due to total size.
      big_query <- paste0(
        "?code=ok&state=",
        enc,
        "&pad=",
        strrep("x", 50000)
      )

      called <- FALSE
      with_mocked_bindings(
        swap_code_for_token_set = function(client, code, code_verifier) {
          called <<- TRUE
          list(access_token = "t", expires_in = 3600)
        },
        .package = "shinyOAuth",
        {
          values[[".process_query"]](big_query)
          session[["flushReact"]]()
        }
      )

      expect_false(called)
      expect_identical(values[["error"]], "invalid_callback_query")
      expect_match(
        values[["error_description"]] %||% "",
        "query string"
      )
      expect_null(values[["token"]])
    }
  )
})

test_that("callback_max_query_bytes option is enforced", {
  withr::local_options(list(shinyOAuth.expose_error_body = TRUE))
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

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
      url <- values[["build_auth_url"]]()
      enc <- parse_query_param(url, "state")

      query <- paste0("?code=ok&state=", enc)
      query_bytes <- nchar(query, type = "bytes")

      # Too-small cap rejects the query before parsing continues
      withr::with_options(
        list(shinyOAuth.callback_max_query_bytes = query_bytes - 1),
        {
          values[[".process_query"]](query)
          session[["flushReact"]]()
        }
      )
      expect_identical(values[["error"]], "invalid_callback_query")
      expect_match(
        values[["error_description"]] %||% "",
        "query string"
      )
      expect_null(values[["token"]])

      # Large enough cap allows the normal flow to proceed
      values[["error"]] <- NULL
      values[["error_description"]] <- NULL
      called <- FALSE
      withr::with_options(
        list(shinyOAuth.callback_max_query_bytes = query_bytes + 1),
        {
          with_mocked_bindings(
            swap_code_for_token_set = function(client, code, code_verifier) {
              called <<- TRUE
              list(access_token = "t", token_type = "Bearer", expires_in = 3600)
            },
            .package = "shinyOAuth",
            {
              values[[".process_query"]](query)
              session[["flushReact"]]()
            }
          )
        }
      )
      expect_true(called)
      expect_false(is.null(values[["token"]]))
      expect_null(values[["error"]])
    }
  )
})

test_that("callback code/state clears query even when token exchange fails", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)

  seen <- character(0)
  sess <- shiny::MockShinySession[["new"]]()
  orig <- sess[["sendCustomMessage"]]
  sess[["sendCustomMessage"]] <- function(type, message) {
    seen <<- c(seen, type)
    orig(type, message)
  }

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
      # Flush any pending reactive events from module initialization
      # (e.g., the url_search observer with MockShinySession's default ?mocksearch=1)
      session[["flushReact"]]()

      # Ensure browser token is properly initialized before building auth URL.
      # If this fails, the option didn't propagate correctly to the module.
      expect_true(
        values[["has_browser_token"]](),
        info = "Browser token should be available in test mode"
      )

      url <- values[["build_auth_url"]]()
      expect_true(
        is.character(url) && nchar(url) > 0 && !is.na(url),
        info = "build_auth_url() should return a valid URL"
      )
      enc <- parse_query_param(url, "state")
      expect_true(
        is.character(enc) && nchar(enc) > 0 && !is.na(enc),
        info = "State parameter should be extractable from URL"
      )

      with_mocked_bindings(
        swap_code_for_token_set = function(client, code, code_verifier) {
          rlang::abort("exchange_failed")
        },
        .package = "shinyOAuth",
        {
          values[[".process_query"]](paste0("?code=bad&state=", enc))
          session[["flushReact"]]()
        }
      )

      expect_identical(
        values[["error"]],
        "token_exchange_error",
        info = paste0(
          "error=",
          values[["error"]],
          "; ",
          "desc=",
          values[["error_description"]] %||% "(none)"
        )
      )
      expect_true(
        any(seen == "shinyOAuth:clearQueryAndFixTitle"),
        info = "Expected clearQueryAndFixTitle on token-exchange error"
      )
    }
  )
})

test_that("callback params are cleared when token already exists", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)

  seen <- character(0)
  sess <- shiny::MockShinySession[["new"]]()
  orig <- sess[["sendCustomMessage"]]
  sess[["sendCustomMessage"]] <- function(type, message) {
    seen <<- c(seen, type)
    orig(type, message)
  }

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE
    ),
    session = sess,
    expr = {
      # Drain startup events and isolate this test's message capture.
      session[["flushReact"]]()
      seen <<- character(0)

      url <- values[["build_auth_url"]]()
      enc <- parse_query_param(url, "state")
      payload <- shinyOAuth:::state_payload_decrypt_validate(cli, enc)
      key <- shinyOAuth:::state_cache_key(payload[["state"]])
      before <- cli@state_store[["get"]](key, missing = NULL)
      expect_false(is.null(before))

      t <- OAuthToken(
        access_token = "existing",
        refresh_token = NA_character_,
        expires_at = as.numeric(Sys.time()) + 3600,
        id_token = NA_character_
      )
      values[["token"]] <- t

      values[[".process_query"]](paste0("?code=abc&state=", enc, "&foo=1"))
      session[["flushReact"]]()

      after <- cli@state_store[["get"]](key, missing = NULL)

      expect_true(
        any(seen == "shinyOAuth:clearQueryAndFixTitle"),
        info = "Expected clearQueryAndFixTitle when callback params appear with existing token"
      )
      expect_identical(values[["token"]]@access_token, "existing")
      expect_identical(after, before)
    }
  )
})

test_that("request_login is ignored while already authenticated", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE
    ),
    expr = {
      t <- OAuthToken(
        access_token = "existing",
        refresh_token = NA_character_,
        expires_at = as.numeric(Sys.time()) + 3600,
        id_token = NA_character_
      )
      values[["token"]] <- t
      session[["flushReact"]]()

      keys_before <- sort(cli@state_store[["keys"]]())
      result <- NULL
      expect_warning(
        {
          result <- values[["request_login"]]()
        },
        "already authenticated"
      )
      session[["flushReact"]]()
      keys_after <- sort(cli@state_store[["keys"]]())

      expect_identical(result, FALSE)
      expect_identical(keys_after, keys_before)
      expect_false(isTRUE(values[["auto_redirected"]]))
      expect_false(isTRUE(values[["pending_login"]]))
    }
  )
})

test_that("request_login can start reauth before authenticated observer flushes", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE,
      indefinite_session = FALSE
    ),
    expr = {
      t <- OAuthToken(
        access_token = "existing",
        refresh_token = NA_character_,
        expires_at = as.numeric(Sys.time()) + 3600,
        id_token = NA_character_
      )
      values[["token"]] <- t
      # Successful logins clear the browser token; mimic that state so
      # reauth has to issue a fresh token and mark pending_login.
      values[["browser_token"]] <- NULL
      session[["flushReact"]]()

      values[["token"]] <- NULL
      result <- values[["request_login"]]()

      expect_identical(result, TRUE)
      expect_true(isTRUE(values[["pending_login"]]))
      expect_false(isTRUE(values[["auto_redirected"]]))

      session[["flushReact"]]()
      expect_false(isTRUE(values[["authenticated"]]))
    }
  )
})

test_that("query size cap enforced even when token already exists", {
  withr::local_options(list(shinyOAuth.expose_error_body = TRUE))
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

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
      # Seed an existing token so we enter the "already authenticated" branch.
      t <- OAuthToken(
        access_token = "existing",
        refresh_token = NA_character_,
        expires_at = as.numeric(Sys.time()) + 3600,
        id_token = NA_character_
      )
      values[["token"]] <- t

      # Build an oversized query that contains OAuth callback keys.
      # The default derived cap is ~20480 bytes; use 30 000 to exceed it.
      big_query <- paste0(
        "?code=abc&state=s1&pad=",
        strrep("x", 30000)
      )

      values[[".process_query"]](big_query)
      session[["flushReact"]]()

      # The oversized query should be rejected before parsing.
      expect_identical(values[["error"]], "invalid_callback_query")
      expect_match(
        values[["error_description"]] %||% "",
        "query string"
      )
      # Token must remain untouched.
      expect_identical(values[["token"]]@access_token, "existing")
    }
  )
})

test_that("callback query helpers only treat response as callback for query JARM", {
  expect_false(shinyOAuth:::oauth_module_query_has_callback_keys(
    "?response=ok&foo=1"
  ))
  expect_false(shinyOAuth:::oauth_module_query_has_callback_keys(
    "?response=header.payload.signature&foo=1"
  ))
  expect_false(shinyOAuth:::oauth_module_query_has_callback_keys(
    "?response=ok&response=header.payload.signature&foo=1"
  ))
  expect_false(shinyOAuth:::oauth_module_query_has_callback_keys(
    "?response=header.payload.signature&response=ok&foo=1"
  ))
  expect_true(shinyOAuth:::oauth_module_query_has_callback_keys(
    "?response=header.payload.signature&foo=1",
    query_jarm_client = TRUE
  ))
  expect_true(shinyOAuth:::oauth_module_query_has_callback_keys(
    "?response=ok&response=header.payload.signature&foo=1",
    query_jarm_client = TRUE
  ))
  expect_true(shinyOAuth:::oauth_module_query_has_callback_keys(
    "?response=header.payload.signature&response=ok&foo=1",
    query_jarm_client = TRUE
  ))
  expect_true(shinyOAuth:::oauth_module_query_has_callback_keys(
    "?response=ok&foo=1",
    query_jarm_client = TRUE,
    response_is_callback = TRUE
  ))

  expect_silent(shinyOAuth:::reject_duplicate_oauth_module_callback_query(
    "?response=ok&response=still-ok"
  ))
  expect_silent(shinyOAuth:::reject_duplicate_oauth_module_callback_query(
    "?response=ok&response=one.two.three"
  ))
  expect_silent(shinyOAuth:::reject_duplicate_oauth_module_callback_query(
    "?response=one.two.three&response=ok"
  ))
  expect_silent(shinyOAuth:::reject_duplicate_oauth_module_callback_query(
    "?response=header.payload.signature&response=one.two.three"
  ))
  expect_error(
    shinyOAuth:::reject_duplicate_oauth_module_callback_query(
      "?response=ok&response=one.two.three",
      query_jarm_client = TRUE
    ),
    class = "shinyOAuth_state_error",
    regexp = "duplicate OAuth parameter: response"
  )
  expect_error(
    shinyOAuth:::reject_duplicate_oauth_module_callback_query(
      "?response=one.two.three&response=ok",
      query_jarm_client = TRUE
    ),
    class = "shinyOAuth_state_error",
    regexp = "duplicate OAuth parameter: response"
  )
  expect_error(
    shinyOAuth:::reject_duplicate_oauth_module_callback_query(
      "?response=header.payload.signature&response=one.two.three",
      query_jarm_client = TRUE
    ),
    class = "shinyOAuth_state_error",
    regexp = "duplicate OAuth parameter: response"
  )
  expect_error(
    shinyOAuth:::reject_duplicate_oauth_module_callback_query(
      "?response=ok&response=still-ok",
      query_jarm_client = TRUE,
      response_is_callback = TRUE
    ),
    class = "shinyOAuth_state_error",
    regexp = "duplicate OAuth parameter: response"
  )

  expect_identical(
    shinyOAuth:::strip_oauth_module_callback_query("?response=ok&foo=1"),
    "?response=ok&foo=1"
  )
  expect_identical(
    shinyOAuth:::strip_oauth_module_callback_query(
      "?response=header.payload.signature&foo=1"
    ),
    "?response=header.payload.signature&foo=1"
  )
  expect_identical(
    shinyOAuth:::strip_oauth_module_callback_query(
      "?response=ok&response=header.payload.signature&foo=1"
    ),
    "?response=ok&foo=1"
  )
  expect_identical(
    shinyOAuth:::strip_oauth_module_callback_query(
      "?response=header.payload.signature&foo=1",
      query_jarm_client = TRUE
    ),
    "?foo=1"
  )
  expect_identical(
    shinyOAuth:::strip_oauth_module_callback_query(
      "?response=ok&response=header.payload.signature&foo=1",
      query_jarm_client = TRUE
    ),
    "?foo=1"
  )
})

test_that("non-JARM clients ignore compact-looking response app params", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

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
      values[[".process_query"]]("?response=header.payload.signature")
      session[["flushReact"]]()

      expect_null(values[["error"]])
      expect_null(values[["error_description"]])
      expect_false(isTRUE(values[["authenticated"]]))
    }
  )
})

test_that("strip_oauth_query removes only OAuth params", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE
    ),
    expr = {
      q <- "?code=abc&state=s1&foo=1&bar=2"
      out <- values[[".strip_oauth_query"]](q)
      expect_true(identical(out, "?foo=1&bar=2"))

      q2 <- "?foo=1&bar=2"
      out2 <- values[[".strip_oauth_query"]](q2)
      expect_identical(out2, "?foo=1&bar=2")

      q3 <- "?code=abc&state=s1"
      out3 <- values[[".strip_oauth_query"]](q3)
      expect_identical(out3, "")
    }
  )
})

test_that("oauth_module_server clears token and sets error when proactive refresh fails", {
  skip_if_not_installed("later")

  # Integration test: trigger the module's proactive refresh observer and
  # assert that the module (not the test) clears token and sets error.
  withr::local_options(list(
    shinyOAuth.skip_browser_token = TRUE,
    shinyOAuth.skip_id_sig = TRUE
  ))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE,
      async = FALSE,
      indefinite_session = FALSE,
      refresh_proactively = TRUE,
      # Make the lead window larger than remaining so refresh is attempted
      # immediately, but keep expiry far enough in the future to avoid the
      # separate expiry watcher racing this test.
      refresh_lead_seconds = 4000,
      refresh_check_interval = 100
    ),
    expr = {
      # Seed a token that is "valid" but will be proactively refreshed
      t <- OAuthToken(
        access_token = "old_at",
        refresh_token = "rt",
        expires_at = as.numeric(Sys.time()) + 3600,
        id_token = NA_character_
      )
      values[["token"]] <- t
      values[["auth_started_at"]] <- as.numeric(Sys.time())
      # Ensure we start from a clean error state
      values[["error"]] <- NULL
      values[["error_description"]] <- NULL
      session[["flushReact"]]()

      # Force refresh_token() to error as if ID token validation failed.
      with_mocked_bindings(
        refresh_token_dispatch = function(
          oauth_client,
          token,
          async = FALSE,
          introspect = FALSE,
          shiny_session = NULL,
          ...
        ) {
          shinyOAuth:::err_id_token("Invalid ID token")
        },
        .package = "shinyOAuth",
        {
          # Pump the event loop until the observer runs or timeout
          deadline <- Sys.time() + 2
          while (is.null(values[["error"]]) && Sys.time() < deadline) {
            later::run_now(0.05)
            session[["flushReact"]]()
            Sys.sleep(0.01)
          }
        }
      )

      expect_identical(values[["error"]], "token_refresh_error")
      expect_false(is.null(values[["error_description"]]))
      expect_true(is.null(values[["token"]]))
      expect_false(values[["authenticated"]])
      expect_false(isTRUE(values[["refresh_in_progress"]]))
    }
  )
})

test_that("oauth_module_server refresh failure with auto_redirect queues reauth", {
  skip_if_not_installed("later")

  withr::local_options(list(
    shinyOAuth.skip_browser_token = TRUE,
    shinyOAuth.skip_id_sig = TRUE
  ))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = TRUE,
      async = FALSE,
      indefinite_session = FALSE,
      refresh_proactively = TRUE,
      refresh_lead_seconds = 4000,
      refresh_check_interval = 100
    ),
    expr = {
      t <- OAuthToken(
        access_token = "old_at",
        refresh_token = "rt",
        expires_at = as.numeric(Sys.time()) + 3600,
        id_token = NA_character_
      )
      values[["token"]] <- t
      values[["auth_started_at"]] <- as.numeric(Sys.time())
      values[["error"]] <- NULL
      values[["error_description"]] <- NULL
      # Successful login clears the browser token, so refresh-failure reauth
      # must first queue a replacement token before redirecting.
      values[["browser_token"]] <- NULL
      session[["flushReact"]]()

      with_mocked_bindings(
        refresh_token_dispatch = function(
          oauth_client,
          token,
          async = FALSE,
          introspect = FALSE,
          shiny_session = NULL,
          ...
        ) {
          shinyOAuth:::err_id_token("Invalid ID token")
        },
        .package = "shinyOAuth",
        {
          deadline <- Sys.time() + 2
          while (!isTRUE(values[["pending_login"]]) && Sys.time() < deadline) {
            later::run_now(0.05)
            session[["flushReact"]]()
            Sys.sleep(0.01)
          }
        }
      )

      expect_identical(values[["error"]], "token_refresh_error")
      expect_false(isTRUE(values[["authenticated"]]))
      expect_true(is.null(values[["token"]]))
      expect_true(isTRUE(values[["reauth_triggered"]]))
      expect_true(isTRUE(values[["pending_login"]]))
      expect_false(isTRUE(values[["auto_redirected"]]))
      expect_false(isTRUE(values[["refresh_in_progress"]]))

      values[["browser_token"]] <- valid_browser_token()

      deadline <- Sys.time() + 2
      while (!isTRUE(values[["auto_redirected"]]) && Sys.time() < deadline) {
        later::run_now(0.05)
        session[["flushReact"]]()
        Sys.sleep(0.01)
      }

      expect_false(isTRUE(values[["pending_login"]]))
      expect_true(isTRUE(values[["auto_redirected"]]))
    }
  )
})

test_that("oauth_module_server proactive refresh forwards introspection policy", {
  skip_if_not_installed("later")

  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  prov <- make_test_provider(use_pkce = TRUE, use_nonce = FALSE)
  prov@introspection_url <- "https://example.com/introspect"

  cli <- oauth_client(
    provider = prov,
    client_id = "abc",
    client_secret = "",
    redirect_uri = "http://localhost:8100",
    scopes = character(0),
    introspect = TRUE,
    introspection_checks = c("sub", "client_id"),
    state_store = cachem::cache_mem(max_age = 600),
    state_key = paste0(
      "0123456789abcdefghijklmnopqrstuvwxyz",
      "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    )
  )

  calls <- new.env(parent = emptyenv())
  calls[["token"]] <- 0L
  calls[["introspection"]] <- 0L

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE,
      async = FALSE,
      indefinite_session = FALSE,
      refresh_proactively = TRUE,
      refresh_lead_seconds = 4000,
      refresh_check_interval = 100
    ),
    expr = {
      with_mocked_bindings(
        req_with_retry = function(req, ...) {
          url <- as.character(req[["url"]])
          if (grepl("/token", url, fixed = TRUE)) {
            calls[["token"]] <- calls[["token"]] + 1L
            return(httr2::response(
              url = url,
              status = 200,
              headers = list("content-type" = "application/json"),
              body = charToRaw(
                '{"access_token":"new_at","token_type":"Bearer","expires_in":7200}'
              )
            ))
          }

          if (grepl("/introspect", url, fixed = TRUE)) {
            calls[["introspection"]] <- calls[["introspection"]] + 1L
            return(httr2::response(
              url = url,
              status = 200,
              headers = list("content-type" = "application/json"),
              body = charToRaw(
                '{"active":true,"client_id":"abc","sub":"user-1"}'
              )
            ))
          }

          httr2::response(url = url, status = 200)
        },
        .package = "shinyOAuth",
        {
          t <- OAuthToken(
            access_token = "old_at",
            refresh_token = "rt",
            expires_at = as.numeric(Sys.time()) + 3600,
            id_token = NA_character_
          )
          t@userinfo <- list(sub = "user-1")
          values[["token"]] <- t
          values[["auth_started_at"]] <- as.numeric(Sys.time())
          values[["error"]] <- NULL
          values[["error_description"]] <- NULL
          session[["flushReact"]]()

          deadline <- Sys.time() + 2
          while (calls[["introspection"]] < 1L && Sys.time() < deadline) {
            later::run_now(0.05)
            session[["flushReact"]]()
            Sys.sleep(0.01)
          }
        }
      )

      expect_gte(calls[["token"]], 1L)
      expect_gte(calls[["introspection"]], 1L)
      expect_identical(values[["token"]]@access_token, "new_at")
      expect_false(isTRUE(values[["refresh_in_progress"]]))
    }
  )
})
