test_that("no-scope introspection preserves an explicit empty grant through refresh", {
  provider <- make_test_provider()
  provider@introspection_url <- "https://example.com/introspect"
  client <- oauth_client(
    provider = provider,
    client_id = "fixture",
    redirect_uri = "http://localhost:8100",
    scopes = character(),
    introspect = TRUE,
    introspection_checks = "scope"
  )
  body <- '{"active":true,"scope":""}'
  local_mocked_bindings(
    req_perform = function(req, ...) {
      httr2::response(
        status = 200,
        headers = list("content-type" = "application/json"),
        body = charToRaw(
          if (identical(req[["url"]], provider@introspection_url)) {
            body
          } else {
            '{"access_token":"new","token_type":"Bearer","scope":"","expires_in":3600}'
          }
        )
      )
    },
    .package = "httr2"
  )
  token <- OAuthToken(access_token = "old", refresh_token = "refresh")
  result <- introspect_token(client, token)
  expect_identical(result[["active"]], TRUE)
  expect_identical(result[["raw"]][["scope"]], "")
  token@granted_scopes <- "prior"
  checked <- enforce_token_introspection_policy(client, token, result)
  expect_identical(checked@granted_scopes, character())
  expect_identical(checked@granted_scopes_verified, TRUE)
  refreshed <- refresh_token(client, checked)
  expect_identical(refreshed@access_token, "new")
  expect_identical(refreshed@granted_scopes, character())
  expect_identical(refreshed@granted_scopes_verified, TRUE)

  for (scope in list(
    NULL, list(), c("read", "write"), " ", "read\twrite",
    "read\n", "read\r\n", "read\n\n", "\n"
  )) {
    body <- jsonlite::toJSON(
      list(active = TRUE, scope = scope),
      auto_unbox = TRUE
    )
    expect_identical(
      introspect_token(client, token)[["status"]],
      "invalid_json"
    )
  }
  body <- '{"active":true,"scope":""}'
  client@scopes <- "read"
  expect_identical(introspect_token(client, token)[["status"]], "invalid_json")
})

test_that("introspect_token handles unsupported and missing tokens", {
  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)

  # 1) Unsupported: no introspection_url -> supported = FALSE
  cli@provider@introspection_url <- NA_character_
  t <- OAuthToken(
    access_token = "at",
    refresh_token = "rt",
    expires_at = as.numeric(Sys.time()) + 60,
    id_token = NA_character_
  )
  res <- introspect_token(cli, t, token_kind = "access", async = FALSE)
  expect_type(res, "list")
  expect_false(isTRUE(res[["supported"]]))
  expect_true(is.na(res[["active"]]))
  expect_identical(res[["status"]], "introspection_unsupported")

  # 2) Supported but missing refresh token -> active = NA, status = "missing_token"
  cli@provider@introspection_url <- "https://example.com/introspect"
  t_missing_refresh <- OAuthToken(
    access_token = "at",
    refresh_token = NA_character_,
    expires_at = as.numeric(Sys.time()) + 60,
    id_token = NA_character_
  )
  res3 <- introspect_token(
    cli,
    t_missing_refresh,
    token_kind = "refresh",
    async = FALSE
  )
  expect_true(isTRUE(res3[["supported"]]))
  expect_true(is.na(res3[["active"]]))
  expect_identical(res3[["status"]], "missing_token")
})

test_that("introspect_token requires Boolean active values", {
  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)
  cli@provider@introspection_url <- "https://example.com/introspect"
  t <- OAuthToken(
    access_token = "at",
    refresh_token = "rt",
    expires_at = as.numeric(Sys.time()) + 60,
    id_token = NA_character_
  )

  # HTTP error -> active = NA, supported = TRUE, status = "http_<code>"
  local_mocked_bindings(
    req_with_retry = function(req, ...) {
      httr2::response(
        url = as.character(req[["url"]]),
        status = 404,
        headers = list("content-type" = "application/json"),
        body = charToRaw('{"error":"not_found"}')
      )
    },
    .package = "shinyOAuth"
  )
  res_err <- introspect_token(cli, t, token_kind = "access", async = FALSE)
  expect_true(isTRUE(res_err[["supported"]]))
  expect_true(is.na(res_err[["active"]]))
  expect_match(res_err[["status"]], "^http_404$")

  # Swap mock to return different JSON bodies for each call
  bodies <- list(
    '{"active":true}',
    '{"active":false}',
    '{"active":"true"}',
    '{"active":"false"}',
    '{"active":1}',
    '{"active":0}',
    '{"note":"no active field"}',
    'not-json'
  )
  i <- 0
  local_mocked_bindings(
    req_with_retry = function(req, ...) {
      i <<- i + 1
      body <- bodies[[i]]
      httr2::response(
        url = as.character(req[["url"]]),
        status = 200,
        headers = list("content-type" = "application/json"),
        body = charToRaw(body)
      )
    },
    .package = "shinyOAuth"
  )
  # true
  r1 <- introspect_token(cli, t, token_kind = "access", async = FALSE)
  expect_true(isTRUE(r1[["active"]]))
  # false
  r2 <- introspect_token(cli, t, token_kind = "access", async = FALSE)
  expect_false(isTRUE(r2[["active"]]))
  # Non-Boolean values fail closed.
  r3 <- introspect_token(cli, t, token_kind = "access", async = FALSE)
  expect_true(is.na(r3[["active"]]))
  expect_identical(r3[["status"]], "invalid_active")
  r4 <- introspect_token(cli, t, token_kind = "access", async = FALSE)
  expect_true(is.na(r4[["active"]]))
  expect_identical(r4[["status"]], "invalid_active")
  r5 <- introspect_token(cli, t, token_kind = "access", async = FALSE)
  expect_true(is.na(r5[["active"]]))
  expect_identical(r5[["status"]], "invalid_active")
  r6 <- introspect_token(cli, t, token_kind = "access", async = FALSE)
  expect_true(is.na(r6[["active"]]))
  expect_identical(r6[["status"]], "invalid_active")
  # missing field -> NA
  r7 <- introspect_token(cli, t, token_kind = "access", async = FALSE)
  expect_true(is.na(r7[["active"]]))
  expect_identical(r7[["status"]], "missing_active")

  # invalid JSON -> NA + descriptive status
  r8 <- introspect_token(cli, t, token_kind = "access", async = FALSE)
  expect_true(is.na(r8[["active"]]))
  expect_identical(r8[["status"]], "invalid_json")
})

test_that("introspect_token rejects legacy active values", {
  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)
  cli@provider@introspection_url <- "https://example.com/introspect"
  t <- OAuthToken(
    access_token = "at",
    refresh_token = "rt",
    expires_at = as.numeric(Sys.time()) + 60,
    id_token = NA_character_
  )
  bodies <- c(
    '{"active":"yes"}',
    '{"active":"false"}',
    '{"active":2}',
    '{"active":0}'
  )
  i <- 0L
  local_mocked_bindings(
    req_with_retry = function(req, ...) {
      i <<- i + 1L
      httr2::response(
        url = as.character(req[["url"]]),
        status = 200,
        headers = list("content-type" = "application/json"),
        body = charToRaw(bodies[[i]])
      )
    },
    .package = "shinyOAuth"
  )

  for (body in bodies) {
    result <- introspect_token(cli, t, async = FALSE)
    expect_identical(result[["active"]], NA, info = body)
    expect_identical(
      result[["status"]],
      "invalid_active",
      info = body
    )
  }
})

test_that("introspect_token treats duplicate active members as invalid_json", {
  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)
  cli@provider@introspection_url <- "https://example.com/introspect"
  t <- OAuthToken(
    access_token = "at",
    refresh_token = "rt",
    expires_at = as.numeric(Sys.time()) + 60,
    id_token = NA_character_
  )

  local_mocked_bindings(
    req_with_retry = function(req, ...) {
      httr2::response(
        url = as.character(req[["url"]]),
        status = 200,
        headers = list("content-type" = "application/json"),
        body = charToRaw('{"active":true,"active":false}')
      )
    },
    .package = "shinyOAuth"
  )

  res <- introspect_token(cli, t, token_kind = "access", async = FALSE)
  expect_true(is.na(res[["active"]]))
  expect_identical(res[["status"]], "invalid_json")
})

test_that("introspect_token rejects malformed JSON shapes", {
  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)
  cli@provider@introspection_url <- "https://example.com/introspect"
  t <- OAuthToken(
    access_token = "at",
    refresh_token = "rt",
    expires_at = as.numeric(Sys.time()) + 60,
    id_token = NA_character_
  )

  bodies <- list(
    '[{"active":true}]',
    'true',
    '{"active":[true]}',
    '{"active":{"value":true}}',
    '{"active":["true","false"]}'
  )
  i <- 0

  local_mocked_bindings(
    req_with_retry = function(req, ...) {
      i <<- i + 1
      httr2::response(
        url = as.character(req[["url"]]),
        status = 200,
        headers = list("content-type" = "application/json"),
        body = charToRaw(bodies[[i]])
      )
    },
    .package = "shinyOAuth"
  )

  top_level_array <- introspect_token(
    cli,
    t,
    token_kind = "access",
    async = FALSE
  )
  expect_true(is.na(top_level_array[["active"]]))
  expect_identical(top_level_array[["status"]], "invalid_json")

  top_level_scalar <- introspect_token(
    cli,
    t,
    token_kind = "access",
    async = FALSE
  )
  expect_true(is.na(top_level_scalar[["active"]]))
  expect_identical(top_level_scalar[["status"]], "invalid_json")

  active_array <- introspect_token(cli, t, token_kind = "access", async = FALSE)
  expect_true(is.na(active_array[["active"]]))
  expect_identical(active_array[["status"]], "invalid_active")

  active_object <- introspect_token(
    cli,
    t,
    token_kind = "access",
    async = FALSE
  )
  expect_true(is.na(active_object[["active"]]))
  expect_identical(active_object[["status"]], "invalid_active")

  active_multi_string <- introspect_token(
    cli,
    t,
    token_kind = "access",
    async = FALSE
  )
  expect_true(is.na(active_multi_string[["active"]]))
  expect_identical(active_multi_string[["status"]], "invalid_active")
})

test_that("introspect_token async returns a resolved promise", {
  skip_on_cran()
  skip_if_not_installed("promises")
  skip_if_not_installed("mirai")
  skip_if_not_installed("later")

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)
  cli@provider@introspection_url <- "https://example.com/introspect"
  t <- OAuthToken(
    access_token = "at",
    refresh_token = "rt",
    expires_at = as.numeric(Sys.time()) + 60,
    id_token = NA_character_
  )

  local_mocked_bindings(
    req_with_retry = function(req, ...) {
      httr2::response(
        url = as.character(req[["url"]]),
        status = 200,
        headers = list("content-type" = "application/json"),
        body = charToRaw('{"active":true}')
      )
    },
    .package = "shinyOAuth"
  )

  # Use mirai synchronous mode to keep mocked bindings in-process
  mirai::daemons(sync = TRUE)
  withr::defer(mirai::daemons(0))

  p <- introspect_token(cli, t, token_kind = "access", async = TRUE)
  # mirai objects implement as.promise() so convert explicitly
  p <- promises::as.promise(p)
  expect_s3_class(p, "promise")
  val <- NULL
  p[["then"]](function(x) {
    val <<- x
  })
  deadline <- Sys.time() + 5
  while (is.null(val) && Sys.time() < deadline) {
    later::run_now(0.05)
    Sys.sleep(0.02)
  }
  expect_type(val, "list")
  expect_false(isTRUE(val[[".shinyOAuth_async_wrapped"]]))
  expect_true(isTRUE(val[["active"]]))
})

test_that("introspection normalizes failures from bounded response reading", {
  local_options(
    shinyOAuth.max_body_bytes = 1024L,
    shinyOAuth.retry_max_tries = 1L
  )
  cli <- make_test_client(use_nonce = FALSE)
  cli@provider@introspection_url <- "https://example.com/introspect"
  token <- OAuthToken(access_token = "test-token")
  events <- list()
  local_options(shinyOAuth.audit_hook = function(event) {
    events[[length(events) + 1L]] <<- event
  })
  # Exercise the file and gzip readers used by actual bounded downloads.
  # Only the network write is replaced; these are small synthetic bodies.
  for (mode in c("decoded", "encoded", "unsupported")) {
    local_mocked_bindings(
      req_perform = function(req, path, ...) {
        encoding <- "identity"
        if (mode == "decoded") {
          con <- gzfile(path, "wb")
          writeBin(charToRaw(strrep("a", 1025L)), con)
          close(con)
          encoding <- "gzip"
        } else if (mode == "encoded") {
          writeBin(charToRaw(strrep("a", 1025L)), path)
        } else {
          writeBin(charToRaw("{}"), path)
          encoding <- "br"
        }
        resp <- httr2::response(
          status_code = 200L,
          headers = list(`content-encoding` = encoding)
        )
        resp[["body"]] <- path
        resp
      },
      .package = "httr2"
    )
    result <- introspect_token(cli, token)
    expected <- if (mode == "unsupported") {
      "unsupported_encoding"
    } else {
      "body_too_large"
    }
    expect_identical(result[["status"]], expected)
    expect_true(is.na(result[["active"]]))
    expect_null(result[["raw"]])
    outcome <- tail(
      Filter(
        function(e) identical(e[["type"]], "audit_token_introspection"),
        events
      ),
      1L
    )
    expect_length(outcome, 1L)
    expect_identical(outcome[[1L]][["status"]], expected)
  }
  local_mocked_bindings(
    req_perform = function(...) stop("Connection unavailable"),
    .package = "httr2"
  )
  expect_error(
    introspect_token(cli, token),
    class = "shinyOAuth_transport_error"
  )
})
