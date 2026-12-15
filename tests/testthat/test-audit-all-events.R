test_that("package audit calls use the authoritative registry", {
  registry <- shinyOAuth:::audit_event_registry()
  r_dir <- test_path("..", "..", "R")
  skip_if_not(dir.exists(r_dir), "Package R sources are unavailable")

  source_text <- paste(
    vapply(
      list.files(r_dir, pattern = "\\.R$", full.names = TRUE),
      function(path) paste(readLines(path, warn = FALSE), collapse = "\n"),
      ""
    ),
    collapse = "\n"
  )
  matches <- regmatches(
    source_text,
    gregexpr(
      'audit_event\\s*\\(\\s*"[a-z0-9_]+"',
      source_text,
      perl = TRUE
    )
  )[[1L]]
  literal_types <- unique(sub(
    '^.*"([a-z0-9_]+)"$',
    "\\1",
    matches
  ))

  expect_true(all(literal_types %in% registry))
  expect_error(
    shinyOAuth:::audit_event("unregistered_production_event"),
    class = "shinyOAuth_config_error",
    regexp = "Unregistered"
  )
})

test_that("representative real producers emit required audit events", {
  withr::local_options(list(
    shinyOAuth.skip_browser_token = TRUE,
    shinyOAuth.otel_logging_enabled = FALSE
  ))

  # Capture all audit events emitted during this test
  events <- list()
  old <- options(shinyOAuth.audit_hook = function(e) {
    events[[length(events) + 1]] <<- e
  })
  on.exit(options(old), add = TRUE)

  # Helper: extract unique audit types from captured events
  audit_types <- function(ev) {
    unique(vapply(
      ev,
      function(x) as.character(x[["type"]]),
      character(1)
    ))
  }

  # Build a baseline client we can reuse across flows
  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)

  # 1) prepare_call -> audit_redirect_issued ---------------------------------
  {
    btok <- valid_browser_token()
    url <- prepare_call(cli, browser_token = btok)
    expect_true(is.character(url) && nzchar(url))
  }

  # 2) handle_callback: browser token mismatch -> audit_callback_validation_failed
  {
    btok <- valid_browser_token()
    enc <- parse_query_param(prepare_call(cli, browser_token = btok), "state")
    bad_btok <- sub("^..", "ff", btok) # keep valid shape; mismatch ensures state error path
    expect_error(
      handle_callback(
        cli,
        code = "c1",
        state = enc,
        browser_token = bad_btok
      ),
      class = "shinyOAuth_state_error"
    )

    seen_after_failure <- audit_types(events)
    expect_true(
      "audit_callback_validation_failed" %in% seen_after_failure
    )
    expect_false(
      "audit_callback_validation_success" %in% seen_after_failure
    )
  }

  # 3) handle_callback: success path -> callback_received/validation_success/token_exchange/login_success
  {
    btok <- valid_browser_token()
    enc <- parse_query_param(prepare_call(cli, browser_token = btok), "state")
    tok <- with_mocked_bindings(
      swap_code_for_token_set = mock_bearer_exchange("t"),
      .package = "shinyOAuth",
      {
        handle_callback(cli, code = "ok", state = enc, browser_token = btok)
      }
    )
    expect_true(S7::S7_inherits(tok, OAuthToken))
  }

  # 4) Module-level failures: token_exchange_error + audit_login_failed -------
  {
    # Seed a fresh state produced with the same client
    btok <- "__SKIPPED__" # honored when shinyOAuth.skip_browser_token = TRUE
    enc <- parse_query_param(prepare_call(cli, browser_token = btok), "state")

    # Call `use_shinyOAuth()` to silence warning
    ui <- shiny::fluidPage(
      use_shinyOAuth()
    )

    shiny::testServer(
      app = oauth_module_server,
      args = list(
        id = "auth",
        client = cli,
        auto_redirect = FALSE,
        indefinite_session = TRUE
      ),
      expr = {
        with_mocked_bindings(
          swap_code_for_token_set = function(client, code, code_verifier, ...) {
            rlang::abort("boom")
          },
          .package = "shinyOAuth",
          {
            values[[".process_query"]](paste0("?code=bad&state=", enc))
            session[["flushReact"]]()
          }
        )
      }
    )
  }

  # 5) Browser cookie observers: invalid_browser_token + browser_cookie_error -
  {
    shiny::testServer(
      app = oauth_module_server,
      args = list(
        id = "auth2",
        client = cli,
        auto_redirect = FALSE,
        indefinite_session = TRUE
      ),
      expr = {
        # Simulate an invalid cookie value -> triggers audit_invalid_browser_token
        session[["setInputs"]](shinyOAuth_sid = "abc")
        session[["flushReact"]]()
        # Simulate a browser cookie/webcrypto error -> triggers audit_browser_cookie_error
        session[["setInputs"]](
          shinyOAuth_cookie_error = "webcrypto_unavailable"
        )
        session[["flushReact"]]()
      }
    )
  }

  # 6) Session lifecycle: session_cleared + logout ----------------------------
  {
    shiny::testServer(
      app = oauth_module_server,
      args = list(
        id = "auth3",
        client = cli,
        auto_redirect = FALSE,
        indefinite_session = FALSE
      ),
      expr = {
        # Seed an already-expired token to trigger audit_session_cleared
        t <- OAuthToken(
          access_token = "x",
          refresh_token = NA_character_,
          expires_at = as.numeric(Sys.time()) - 1,
          id_token = NA_character_
        )
        values[["token"]] <- t
        session[["flushReact"]]()
        # Also call logout to get audit_logout
        values[["logout"]]()
      }
    )
  }

  # 7) State failures: audit_state_parse_failure ------------------------------
  {
    key <- paste(rep("k", 40), collapse = "")
    expect_error(
      state_decrypt_gcm("***", key = key),
      class = "shinyOAuth_state_error"
    )
  }

  # 8) Token/userinfo paths: audit_token_refresh + audit_userinfo -------------
  {
    # Create a provider with a userinfo URL
    prov <- make_test_provider(use_pkce = TRUE, use_nonce = FALSE)
    prov@userinfo_url <- "https://example.com/userinfo"
    cli2 <- oauth_client(
      provider = prov,
      client_id = "abc",
      client_secret = "",
      redirect_uri = "http://localhost:8100",
      scopes = character(0),
      state_store = cachem::cache_mem(max_age = 600),
      state_entropy = 64,
      state_key = paste0(
        "0123456789abcdefghijklmnopqrstuvwxyz",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
      )
    )

    # Stub HTTP to avoid network and drive both code paths deterministically
    local_mocked_bindings(
      req_with_retry = function(req, ...) {
        # Return success responses; body content depends on URL
        url <- req[["url"]] %||% ""
        if (grepl("/token", url, fixed = TRUE)) {
          httr2::response(
            url = url,
            status = 200,
            headers = list("content-type" = "application/json"),
            body = charToRaw(
              '{"access_token":"new","token_type":"Bearer","expires_in":3600}'
            )
          )
        } else if (grepl("/userinfo", url, fixed = TRUE)) {
          httr2::response(
            url = url,
            status = 200,
            headers = list("content-type" = "application/json"),
            body = charToRaw('{"sub":"u1"}')
          )
        } else {
          httr2::response(
            url = url,
            status = 200,
            headers = list("content-type" = "application/json"),
            body = charToRaw('{"ok":true}')
          )
        }
      },
      .package = "shinyOAuth"
    )

    # Call get_userinfo() directly -> audit_userinfo
    ui <- get_userinfo(cli2, token = "at")
    expect_true(is.list(ui))

    # Call refresh_token() -> audit_token_refresh
    t <- OAuthToken(
      access_token = "old",
      refresh_token = "rt",
      expires_at = as.numeric(Sys.time()) + 60,
      id_token = NA_character_
    )
    t2 <- refresh_token(cli2, t, async = FALSE, introspect = FALSE)
    expect_true(S7::S7_inherits(t2, OAuthToken))
  }

  # These assertions contain only real producer events. Catalog probes cannot
  # make a missing production emission pass.
  required <- paste0(
    "audit_",
    c(
      "redirect_issued",
      "callback_received",
      "callback_validation_failed",
      "callback_validation_success",
      "login_success",
      "login_failed",
      "invalid_browser_token",
      "browser_cookie_error",
      "session_cleared",
      "logout",
      "state_parse_failure",
      "token_refresh",
      "userinfo"
    )
  )
  expect_length(setdiff(required, audit_types(events)), 0L)
  success <- Filter(
    function(e) identical(e[["type"]], "audit_login_success"),
    events
  )[[1L]]
  transaction <- Filter(
    function(e) identical(e[["trace_id"]], success[["trace_id"]]),
    events
  )
  types <- vapply(transaction, function(e) e[["type"]], "")
  ordered <- match(
    c(
      "audit_callback_received",
      "audit_callback_validation_success",
      "audit_login_success"
    ),
    types
  )
  expect_false(anyNA(ordered))
  expect_true(all(diff(ordered) > 0))
  validation <- Filter(
    function(e) identical(e[["type"]], "audit_callback_validation_success"),
    transaction
  )[[1L]]
  expect_true(
    is.character(validation[["state_digest"]]) &&
      nzchar(validation[["state_digest"]])
  )
})

test_that("audit registry entries serialize and have documentation", {
  events <- list()
  withr::local_options(list(
    shinyOAuth.otel_logging_enabled = FALSE,
    shinyOAuth.otel_tracing_enabled = FALSE,
    shinyOAuth.audit_hook = function(e) {
      events[[length(events) + 1L]] <<- e
    }
  ))
  audit_types <- function(events) vapply(events, function(e) e[["type"]], "")
  for (type in shinyOAuth:::audit_event_registry()) {
    shinyOAuth:::audit_event(type, context = list(registry_probe = TRUE))
  }

  # Validate that every captured event can be serialized to JSON ---------------
  for (ev in events) {
    j <- jsonlite::toJSON(ev, auto_unbox = TRUE, null = "null")
    expect_true(nchar(as.character(j)) > 0)
  }

  # Require the authoritative registry, not a second hand-maintained subset.
  # Consider only audit_* events (the audit hook also receives error traces)
  seen <- grep("^audit_", audit_types(events), value = TRUE)
  registered <- paste0("audit_", shinyOAuth:::audit_event_registry())
  expect_setequal(seen, registered)

  # Ensure documentation lists all events we actually emit ---------------------
  # Locate the audit-logging vignette in source or built locations
  cand <- c(
    file.path("vignettes", "audit-logging.Rmd"),
    file.path("doc", "audit-logging.Rmd"),
    system.file("doc", "audit-logging.Rmd", package = "shinyOAuth"),
    # Also try resolving relative to the tests directory in case wd differs
    test_path("..", "..", "vignettes", "audit-logging.Rmd")
  )
  cand <- cand[file.exists(cand) & nzchar(cand)]
  if (!length(cand)) {
    return(invisible(NULL))
  }
  doc_types <- character()
  for (p in cand) {
    rmd <- try(readLines(p), silent = TRUE)
    if (!inherits(rmd, "try-error")) {
      # Collect every event name, including multiple names on the same line.
      cur <- unique(unlist(
        regmatches(
          rmd,
          gregexpr("\\baudit_[a-z0-9_]+\\b", rmd, perl = TRUE)
        ),
        use.names = FALSE
      ))
      doc_types <- unique(c(doc_types, cur))
    }
  }
  # Every registered event type must be documented.
  missing_in_doc <- setdiff(registered, doc_types)
  expect(
    length(missing_in_doc) == 0,
    paste(
      "Missing in audit-logging.Rmd:",
      paste(missing_in_doc, collapse = ", ")
    )
  )
})

test_that("callback audit failures include only the digests available at each check", {
  client <- make_test_client()
  events <- list()
  local_mocked_bindings(
    audit_event = function(type, context, shiny_session) {
      events[[length(events) + 1L]] <<- list(
        type = type,
        context = context,
        session = shiny_session
      )
    }
  )
  error <- simpleError("private condition detail")
  session <- list(is_async = TRUE)
  audit_callback_validation_failure(
    client,
    error,
    "browser_token_validation",
    state = "private state",
    shiny_session = session,
    browser_token = NULL
  )
  audit_callback_validation_failure(
    client,
    error,
    "form_post_callback_lookup",
    handle = "private handle"
  )
  browser <- events[[1]][["context"]]
  bridge <- events[[2]][["context"]]
  expect_identical(events[[1]][["type"]], "callback_validation_failed")
  expect_identical(events[[1]][["session"]], session)
  expect_identical(browser[["state_digest"]], string_digest("private state"))
  expect_identical(browser[["browser_token_digest"]], NA_character_)
  expect_null(browser[["handle_digest"]])
  expect_identical(bridge[["state_digest"]], NA_character_)
  expect_null(bridge[["browser_token_digest"]])
  expect_identical(bridge[["handle_digest"]], string_digest("private handle"))
  expect_identical(bridge[["phase"]], "form_post_callback_lookup")
  expect_false(any(grepl("private", unlist(events), fixed = TRUE)))
})
