# Unit tests for otel helper functions: attribute processing, severity mapping,
# key translation, log emission, and error/span status helpers.

reset_test_otel_cache()
withr::defer(reset_test_otel_cache())

# ===========================================================================
# otel_scalar_attribute
# ===========================================================================

test_that("otel_scalar_attribute handles basic scalars", {
  expect_identical(
    shinyOAuth:::otel_scalar_attribute("hello"),
    "hello"
  )
  expect_identical(shinyOAuth:::otel_scalar_attribute(TRUE), TRUE)
  expect_identical(shinyOAuth:::otel_scalar_attribute(42L), 42L)
  expect_identical(shinyOAuth:::otel_scalar_attribute(3.14), 3.14)
})

test_that("otel_scalar_attribute returns NULL for empty/NA/null", {
  expect_null(shinyOAuth:::otel_scalar_attribute(NULL))
  expect_null(shinyOAuth:::otel_scalar_attribute(character(0)))
  expect_null(shinyOAuth:::otel_scalar_attribute(NA_character_))
  expect_null(shinyOAuth:::otel_scalar_attribute(NA))
  expect_null(shinyOAuth:::otel_scalar_attribute(""))
  expect_null(shinyOAuth:::otel_scalar_attribute(NA_integer_))
  expect_null(shinyOAuth:::otel_scalar_attribute(NA_real_))
})

test_that("otel_scalar_attribute handles lists and multi-element vectors", {
  expect_null(shinyOAuth:::otel_scalar_attribute(list(1, 2)))
  expect_identical(
    shinyOAuth:::otel_scalar_attribute(c("a", "b")),
    "a"
  )
})

test_that("otel_scalar_attribute handles POSIXt", {
  ts <- as.POSIXct("2025-01-01 12:00:00", tz = "UTC")
  result <- shinyOAuth:::otel_scalar_attribute(ts)
  expect_type(result, "character")
  expect_true(nzchar(result))
})

test_that("otel_scalar_attribute handles non-finite numeric", {
  expect_null(shinyOAuth:::otel_scalar_attribute(Inf))
  expect_null(shinyOAuth:::otel_scalar_attribute(-Inf))
  expect_null(shinyOAuth:::otel_scalar_attribute(NaN))
})

# ===========================================================================
# otel_event_severity
# ===========================================================================

test_that("otel_event_severity maps event types correctly", {
  # Info events
  expect_identical(
    shinyOAuth:::otel_event_severity("audit_login_success"),
    "info"
  )
  expect_identical(
    shinyOAuth:::otel_event_severity("audit_session_started"),
    "info"
  )

  # Warning events
  for (evt in c(
    "audit_callback_validation_failed",
    "audit_invalid_browser_token",
    "audit_browser_cookie_error",
    "audit_callback_iss_missing",
    "audit_callback_iss_mismatch",
    "audit_callback_query_rejected",
    "audit_callback_routing_rejected",
    "audit_refresh_failed_but_kept_session",
    "audit_state_parse_failure",
    "audit_state_store_lookup_failed",
    "audit_state_store_removal_failed",
    "audit_error_state_consumption_failed"
  )) {
    expect_identical(
      shinyOAuth:::otel_event_severity(evt),
      "warn",
      info = paste("Expected 'warn' for", evt)
    )
  }

  # Error events
  for (evt in c(
    "error",
    "http_error",
    "transport_error",
    "audit_token_exchange_error",
    "audit_login_failed"
  )) {
    expect_identical(
      shinyOAuth:::otel_event_severity(evt),
      "error",
      info = paste("Expected 'error' for", evt)
    )
  }

  # Default/unknown
  expect_identical(
    shinyOAuth:::otel_event_severity("something_unknown"),
    "info"
  )

  # Generic fallback: types ending in _error or _failed get "warn"
  expect_identical(
    shinyOAuth:::otel_event_severity("audit_some_new_error"),
    "warn"
  )
  expect_identical(
    shinyOAuth:::otel_event_severity("audit_future_op_failed"),
    "warn"
  )

  # NULL/NA/empty
  expect_identical(shinyOAuth:::otel_event_severity(NULL), "info")
  expect_identical(shinyOAuth:::otel_event_severity(NA), "info")
  expect_identical(shinyOAuth:::otel_event_severity(""), "info")
})

test_that("otel_event_severity considers status for multi-outcome events", {
  expect_identical(
    shinyOAuth:::otel_event_severity("audit_userinfo", status = "ok"),
    "info"
  )
  expect_identical(
    shinyOAuth:::otel_event_severity(
      "audit_userinfo",
      status = "parse_error"
    ),
    "error"
  )
  expect_identical(
    shinyOAuth:::otel_event_severity(
      "audit_token_introspection",
      status = "introspection_unsupported"
    ),
    "info"
  )
  expect_identical(
    shinyOAuth:::otel_event_severity(
      "audit_token_introspection",
      status = "invalid_json"
    ),
    "warn"
  )
  expect_identical(
    shinyOAuth:::otel_event_severity(
      "audit_token_revocation",
      status = "http_503"
    ),
    "warn"
  )
  expect_identical(
    shinyOAuth:::otel_event_severity(
      "audit_session_cleared",
      reason = "refresh_failed_async"
    ),
    "error"
  )
  expect_identical(
    shinyOAuth:::otel_event_severity(
      "audit_session_cleared",
      reason = "token_expired"
    ),
    "info"
  )
})

# ===========================================================================
# otel_translate_event_key
# ===========================================================================

test_that("otel_translate_event_key maps known keys correctly", {
  expected <- list(
    provider = "oauth.provider.name",
    client_provider = "oauth.provider.name",
    issuer = "oauth.provider.issuer",
    client_issuer = "oauth.provider.issuer",
    client_id_digest = "oauth.client_id_digest",
    module_id = "shiny.module_id",
    phase = "oauth.phase",
    trace_id = "shinyoauth.trace_id",
    type = "event.type",
    status = "oauth.status"
  )
  for (nm in names(expected)) {
    expect_identical(
      shinyOAuth:::otel_translate_event_key(nm),
      expected[[nm]],
      info = paste("Key:", nm)
    )
  }
})

test_that("otel_translate_event_key passes through unknown keys", {
  expect_identical(
    shinyOAuth:::otel_translate_event_key("custom_field"),
    "custom_field"
  )
})

test_that("otel_translate_event_key returns NULL for invalid input", {
  expect_null(shinyOAuth:::otel_translate_event_key(NULL))
  expect_null(shinyOAuth:::otel_translate_event_key(NA))
  expect_null(shinyOAuth:::otel_translate_event_key(""))
})

# ===========================================================================
# otel_event_attributes
# ===========================================================================

test_that("otel_event_attributes allows only approved fields", {
  event <- list(
    type = "audit_login_success",
    trace_id = "abc123",
    provider = "github",
    code_digest = "safe-code-digest",
    access_token = "secret_token",
    refresh_token = "secret_refresh",
    id_token = "secret_id",
    code = "secret_code",
    state = "secret_state",
    browser_token = "secret_bt",
    client_secret = "secret_client_secret",
    Client_Secret = "secret_client_secret_upper",
    client_assertion = "secret_assertion",
    pkce_code_verifier = "secret_verifier",
    nonce = "secret_nonce",
    dpop_proof = "secret_proof",
    request = "secret_request",
    request_uri = "https://client.example.com/request.jwt",
    api_key = "secret_api_key",
    authorization = "Bearer secret_authorization",
    password = "secret_password",
    unknown_field = "secret_unknown",
    status = "ok"
  )

  attrs <- shinyOAuth:::otel_event_attributes(event)

  for (key in c(
    "access_token",
    "refresh_token",
    "id_token",
    "code",
    "state",
    "browser_token",
    "client_secret",
    "Client_Secret",
    "client_assertion",
    "pkce_code_verifier",
    "nonce",
    "dpop_proof",
    "request",
    "request_uri",
    "api_key",
    "authorization",
    "password",
    "unknown_field"
  )) {
    expect_false(
      key %in% names(attrs),
      info = paste0("Sensitive key '", key, "' should be filtered")
    )
  }

  expect_identical(attrs[["event.type"]], "audit_login_success")
  expect_identical(attrs[["oauth.provider.name"]], "github")
  expect_identical(attrs[["oauth.status"]], "ok")
  expect_identical(attrs[["code_digest"]], "safe-code-digest")
})

test_that("otel_event_attributes sanitizes every URL-valued field", {
  sentinel <- "TOPSECRET_URL_QUERY"
  attrs <- shinyOAuth:::otel_event_attributes(list(
    type = "transport_error",
    url = paste0("https://user:pass@example.test/resource?api_key=", sentinel),
    redirect_uri = paste0("https://client.example.test/cb?value=", sentinel),
    issuer = paste0("https://issuer.example.test/tenant?value=", sentinel),
    api_key = sentinel
  ))

  expect_identical(attrs[["url"]], "https://example.test/")
  expect_identical(
    attrs[["redirect_uri"]],
    "https://client.example.test/"
  )
  expect_identical(
    attrs[["oauth.provider.issuer"]],
    "https://issuer.example.test/"
  )
  serialized <- as.character(jsonlite::toJSON(attrs, auto_unbox = TRUE))
  expect_no_match(serialized, sentinel, fixed = TRUE)
  expect_no_match(serialized, "user:pass", fixed = TRUE)
})

test_that("otel_event_attributes skips timestamp and shiny_session", {
  event <- list(
    type = "audit_session_started",
    timestamp = Sys.time(),
    shiny_session = list(token = "tok")
  )

  attrs <- shinyOAuth:::otel_event_attributes(event)
  expect_false("timestamp" %in% names(attrs))
  expect_false("shiny_session" %in% names(attrs))
})

test_that("otel_event_attributes includes normalized shiny session attributes", {
  attrs <- shinyOAuth:::otel_event_attributes(list(
    type = "audit_userinfo",
    status = "ok",
    shiny_session = list(
      token = "session-token",
      is_async = TRUE,
      process_id = 4321L,
      main_process_id = 1234L
    )
  ))

  expect_identical(attrs[["shiny.session.is_async"]], TRUE)
  expect_identical(attrs[["shiny.session.process_id"]], 4321L)
  expect_true(nzchar(attrs[["shiny.session_token_digest"]]))
})

test_that("otel_shiny_attributes normalizes borrowed async worker session", {
  borrowed_shiny_session <- list(
    token = "session-token",
    http = NULL,
    is_async = TRUE,
    process_id = NULL,
    main_process_id = 1234L
  )

  attrs <- shinyOAuth:::with_async_session_context(
    borrowed_shiny_session,
    shinyOAuth:::otel_shiny_attributes(borrowed_shiny_session)
  )

  expect_identical(attrs[["shiny.session.is_async"]], TRUE)
  expect_identical(
    as.integer(attrs[["shiny.session.process_id"]]),
    Sys.getpid()
  )
})

test_that("otel_shiny_attributes normalizes async main-thread callback session", {
  attrs <- shinyOAuth:::otel_shiny_attributes(list(
    token = "session-token",
    http = NULL,
    is_async = TRUE,
    process_id = NULL,
    main_process_id = Sys.getpid()
  ))

  expect_identical(attrs[["shiny.session.is_async"]], FALSE)
  expect_identical(
    as.integer(attrs[["shiny.session.process_id"]]),
    Sys.getpid()
  )
})

test_that("otel_event_attributes returns NULL for empty/null input", {
  expect_null(shinyOAuth:::otel_event_attributes(NULL))
  expect_null(shinyOAuth:::otel_event_attributes(list()))
})

# ===========================================================================
# otel_http_attributes
# ===========================================================================

test_that("otel_http_attributes extracts host from URL", {
  attrs <- shinyOAuth:::otel_http_attributes(
    method = "POST",
    url = "https://example.com/token?secret=1#frag"
  )
  expect_identical(attrs[["http.request.method"]], "POST")
  expect_identical(attrs[["url.full"]], "https://example.com/")
  expect_identical(attrs[["server.address"]], "example.com")
  expect_identical(attrs[["server.port"]], 443L)
})

test_that("otel_http_attributes extracts from httr2 response", {
  resp <- httr2::response(
    url = "https://provider.example.com:8443/token?code=secret#frag",
    status = 200,
    headers = list("content-type" = "application/json"),
    body = charToRaw("{}")
  )

  attrs <- shinyOAuth:::otel_http_attributes(resp = resp)
  expect_identical(attrs[["http.response.status_code"]], 200L)
  expect_identical(
    attrs[["http.response.content_type"]],
    "application/json"
  )
  expect_identical(
    attrs[["url.full"]],
    "https://provider.example.com:8443/"
  )
  expect_identical(attrs[["server.address"]], "provider.example.com")
  expect_identical(attrs[["server.port"]], 8443L)
})

test_that("otel_http_content_type normalizes media type", {
  expect_identical(
    shinyOAuth:::otel_http_content_type("Application/JSON; charset=utf-8"),
    "application/json"
  )
  expect_null(shinyOAuth:::otel_http_content_type(NULL))
})

# ===========================================================================
# otel_client_attributes
# ===========================================================================

test_that("otel_client_attributes includes expected fields", {
  cli <- make_test_client()
  attrs <- shinyOAuth:::otel_client_attributes(
    client = cli,
    module_id = "my_auth",
    async = TRUE,
    phase = "callback"
  )

  expect_identical(attrs[["oauth.provider.name"]], "example")
  expect_identical(attrs[["shiny.module_id"]], "my_auth")
  expect_identical(attrs[["oauth.async"]], TRUE)
  expect_identical(attrs[["oauth.phase"]], "callback")
  expect_true(is.character(attrs[["oauth.client_id_digest"]]))
  expect_true(nzchar(attrs[["oauth.client_id_digest"]]))
})

test_that("otel_client_attributes handles NULL client", {
  attrs <- shinyOAuth:::otel_client_attributes(
    client = NULL,
    module_id = "test",
    phase = "init"
  )

  expect_null(attrs[["oauth.provider.name"]])
  expect_null(attrs[["oauth.client_id_digest"]])
  expect_identical(attrs[["shiny.module_id"]], "test")
  expect_identical(attrs[["oauth.phase"]], "init")
})

test_that("otel_scope_count includes implied openid for OIDC login", {
  cli <- make_test_client(use_nonce = TRUE, scopes = c("profile", "email"))

  expect_identical(
    shinyOAuth:::otel_scope_count(
      cli@scopes,
      provider = cli@provider,
      ensure_openid = TRUE
    ),
    3L
  )
})

test_that("otel scopes respect issuer-driven OIDC opt-out", {
  cli <- make_test_client(use_nonce = FALSE, scopes = c("profile", "email"))
  cli@provider@issuer <- "https://example.com"
  cli@provider@infer_oidc_from_issuer <- FALSE

  expect_identical(
    shinyOAuth:::otel_scope_count(
      cli@scopes,
      provider = cli@provider,
      ensure_openid = TRUE
    ),
    2L
  )
})

test_that("otel_scope_string normalizes requested and granted scopes", {
  withr::local_options(shinyOAuth.otel_include_authorization_details = TRUE)
  cli <- make_test_client(use_nonce = TRUE, scopes = c("profile", "email"))

  expect_identical(
    shinyOAuth:::otel_scope_string(
      cli@scopes,
      provider = cli@provider,
      ensure_openid = TRUE
    ),
    "openid profile email"
  )
  expect_identical(
    shinyOAuth:::otel_scope_string("openid,profile", allow_commas = TRUE),
    "openid profile"
  )
})

test_that("otel_claim_targets and list join helpers summarize safe lists", {
  withr::local_options(shinyOAuth.otel_include_authorization_details = TRUE)
  expect_identical(
    shinyOAuth:::otel_claim_targets(
      list(
        userinfo = list(email = NULL),
        id_token = list(auth_time = list(essential = TRUE))
      )
    ),
    "id_token,userinfo"
  )
  expect_identical(
    shinyOAuth:::otel_required_acr_values(c("loa2", "loa3")),
    "loa2 loa3"
  )
  expect_identical(
    shinyOAuth:::otel_introspect_elements(c("sub", "scope")),
    "scope,sub"
  )
})

test_that("otel_browser_cookie_path_root reflects effective path mode", {
  expect_true(shinyOAuth:::otel_browser_cookie_path_root(NULL))
  expect_true(shinyOAuth:::otel_browser_cookie_path_root("/"))
  expect_false(shinyOAuth:::otel_browser_cookie_path_root("/app"))
})

test_that("otel_token_response_attributes captures response shape", {
  attrs <- shinyOAuth:::otel_token_response_attributes(list(
    token_type = "Bearer",
    id_token = "idtok",
    refresh_token = "reftok",
    expires_in = 3600,
    scope = "openid,profile"
  ))

  expect_identical(attrs[["oauth.token_type"]], "Bearer")
  expect_identical(attrs[["oauth.received_id_token"]], TRUE)
  expect_identical(attrs[["oauth.received_refresh_token"]], TRUE)
  expect_identical(attrs[["oauth.expires_in_present"]], TRUE)
  expect_identical(attrs[["oauth.expires_in_synthesized"]], FALSE)
  expect_identical(attrs[["oauth.scope.present"]], TRUE)
  expect_null(attrs[["oauth.scopes.granted"]])
  expect_identical(attrs[["oauth.scopes.granted_count"]], 2L)

  missing_attrs <- shinyOAuth:::otel_token_response_attributes(list(
    access_token = "at",
    scope = ""
  ))
  expect_identical(missing_attrs[["oauth.expires_in_present"]], FALSE)
  expect_identical(
    missing_attrs[["oauth.expires_in_synthesized"]],
    TRUE
  )
  expect_identical(missing_attrs[["oauth.scope.present"]], FALSE)
  expect_null(missing_attrs[["oauth.scopes.granted"]])
})

# ===========================================================================
# warn_about_async_otel_workers
# ===========================================================================

test_that("warn_about_async_otel_workers only warns when OTEL is active and allowed", {
  with_mocked_bindings(
    is_tracing_enabled = function(...) FALSE,
    is_logging_enabled = function(...) FALSE,
    .package = "otel",
    {
      withr::local_options(list(
        shinyOAuth.otel_tracing_enabled = TRUE,
        shinyOAuth.otel_logging_enabled = TRUE
      ))

      expect_no_warning(
        shinyOAuth:::warn_about_async_otel_workers()
      )
    }
  )

  with_mocked_bindings(
    is_tracing_enabled = function(...) TRUE,
    is_logging_enabled = function(...) TRUE,
    .package = "otel",
    {
      withr::local_options(list(
        shinyOAuth.otel_tracing_enabled = FALSE,
        shinyOAuth.otel_logging_enabled = FALSE
      ))

      expect_no_warning(
        shinyOAuth:::warn_about_async_otel_workers()
      )
    }
  )

  with_mocked_bindings(
    is_tracing_enabled = function(...) TRUE,
    is_logging_enabled = function(...) FALSE,
    .package = "otel",
    {
      withr::local_options(list(
        shinyOAuth.otel_tracing_enabled = TRUE,
        shinyOAuth.otel_logging_enabled = TRUE
      ))

      expect_warning(
        shinyOAuth:::warn_about_async_otel_workers(),
        "configured in async workers"
      )
    }
  )
})

# ===========================================================================
# otel_emit_log
# ===========================================================================

test_that("otel_emit_log calls otel::log with correct severity", {
  withr::local_options(list(shinyOAuth.otel_logging_enabled = TRUE))
  log_calls <- list()

  with_mocked_bindings(
    log = function(msg, severity, ...) {
      log_calls[[length(log_calls) + 1L]] <<- list(
        msg = msg,
        severity = severity
      )
    },
    .package = "otel",
    {
      shinyOAuth:::otel_emit_log(list(
        type = "audit_login_success",
        trace_id = "abc123",
        provider = "github"
      ))
    }
  )

  expect_length(log_calls, 1L)
  expect_identical(log_calls[[1]][["severity"]], "info")
  expect_identical(log_calls[[1]][["msg"]], "audit_login_success")
})

test_that("otel_emit_log uses error severity for error events", {
  withr::local_options(list(shinyOAuth.otel_logging_enabled = TRUE))
  log_calls <- list()

  with_mocked_bindings(
    log = function(msg, severity, ...) {
      log_calls[[length(log_calls) + 1L]] <<- list(
        msg = msg,
        severity = severity
      )
    },
    .package = "otel",
    {
      shinyOAuth:::otel_emit_log(list(
        type = "audit_token_exchange_error",
        message = "Token exchange failed"
      ))
    }
  )

  expect_length(log_calls, 1L)
  expect_identical(log_calls[[1]][["severity"]], "error")
  expect_identical(
    log_calls[[1]][["msg"]],
    "audit_token_exchange_error"
  )
})

test_that("otel_emit_log uses status-aware severity for multi-outcome events", {
  withr::local_options(list(shinyOAuth.otel_logging_enabled = TRUE))
  log_calls <- list()

  with_mocked_bindings(
    log = function(msg, severity, ...) {
      log_calls[[length(log_calls) + 1L]] <<- list(
        msg = msg,
        severity = severity
      )
    },
    .package = "otel",
    {
      shinyOAuth:::otel_emit_log(list(
        type = "audit_userinfo",
        status = "parse_error"
      ))
      shinyOAuth:::otel_emit_log(list(
        type = "audit_token_introspection",
        status = "invalid_json"
      ))
      shinyOAuth:::otel_emit_log(list(
        type = "audit_session_cleared",
        reason = "refresh_failed_async"
      ))
    }
  )

  expect_length(log_calls, 3L)
  expect_identical(log_calls[[1]][["severity"]], "error")
  expect_identical(log_calls[[2]][["severity"]], "warn")
  expect_identical(log_calls[[3]][["severity"]], "error")
})

test_that("otel_emit_log does not call otel::log for empty events", {
  withr::local_options(list(shinyOAuth.otel_logging_enabled = TRUE))
  log_called <- FALSE
  with_mocked_bindings(
    log = function(...) {
      log_called <<- TRUE
      invisible(NULL)
    },
    .package = "otel",
    {
      shinyOAuth:::otel_emit_log(NULL)
      shinyOAuth:::otel_emit_log(list())
    }
  )
  expect_false(log_called)
})

test_that("otel_emit_log does not include sensitive fields", {
  withr::local_options(list(shinyOAuth.otel_logging_enabled = TRUE))
  captured_attrs <- NULL

  with_mocked_bindings(
    log = function(msg, severity, attributes = NULL, ...) {
      captured_attrs <<- attributes
    },
    .package = "otel",
    {
      shinyOAuth:::otel_emit_log(list(
        type = "audit_login_success",
        provider = "github",
        access_token = "secret_at",
        refresh_token = "secret_rt",
        id_token = "secret_id",
        code = "secret_code",
        state = "secret_state",
        browser_token = "secret_bt"
      ))
    }
  )

  expect_false(is.null(captured_attrs))
  attr_names <- names(captured_attrs)
  for (key in c(
    "access_token",
    "refresh_token",
    "id_token",
    "code",
    "state",
    "browser_token"
  )) {
    expect_false(
      key %in% attr_names,
      info = paste0(
        "Sensitive key '",
        key,
        "' in otel log attributes"
      )
    )
  }
})

# ===========================================================================
# otel_note_error
# ===========================================================================

test_that("otel_note_error sets error status and adds exception event", {
  withr::local_options(list(shinyOAuth.otel_tracing_enabled = TRUE))

  add_event_calls <- list()
  set_status_calls <- list()

  mock_span <- list(
    set_attribute = function(nm, val) {},
    add_event = function(name, attributes = NULL) {
      add_event_calls[[length(add_event_calls) + 1L]] <<- list(
        name = name,
        attrs = attributes
      )
    },
    set_status = function(status, description = NULL) {
      set_status_calls[[length(set_status_calls) + 1L]] <<- list(
        status = status,
        description = description
      )
    }
  )

  err <- simpleError("something went wrong")
  shinyOAuth:::otel_note_error(err, span = mock_span)

  expect_true(length(add_event_calls) >= 1L)
  expect_identical(add_event_calls[[1]][["name"]], "exception")
  expect_identical(
    add_event_calls[[1]][["attrs"]][["exception.type"]],
    "simpleError"
  )
  expect_null(add_event_calls[[1]][["attrs"]][["exception.message"]])
  expect_null(add_event_calls[[1]][["attrs"]][["error.type"]])
  expect_null(add_event_calls[[1]][["attrs"]][["error.message"]])

  expect_true(length(set_status_calls) >= 1L)
  expect_identical(set_status_calls[[1]][["status"]], "error")
  expect_identical(
    set_status_calls[[1]][["description"]],
    "simpleError"
  )
})

test_that("otel_note_error only exposes exception.message when enabled", {
  withr::local_options(list(
    shinyOAuth.otel_tracing_enabled = TRUE,
    shinyOAuth.expose_error_body = TRUE
  ))

  add_event_calls <- list()
  set_status_calls <- list()

  mock_span <- list(
    set_attribute = function(nm, val) {},
    add_event = function(name, attributes = NULL) {
      add_event_calls[[length(add_event_calls) + 1L]] <<- list(
        name = name,
        attrs = attributes
      )
    },
    set_status = function(status, description = NULL) {
      set_status_calls[[length(set_status_calls) + 1L]] <<- list(
        status = status,
        description = description
      )
    }
  )

  err <- simpleError("something went wrong")
  shinyOAuth:::otel_note_error(err, span = mock_span)

  expect_true(length(add_event_calls) >= 1L)
  expect_identical(
    add_event_calls[[1]][["attrs"]][["exception.message"]],
    "something went wrong"
  )

  expect_true(length(set_status_calls) >= 1L)
  expect_identical(
    set_status_calls[[1]][["description"]],
    "simpleError"
  )
})

# ===========================================================================
# otel_end_async_parent
# ===========================================================================

test_that("otel_end_async_parent marks ok or error correctly", {
  withr::local_options(list(shinyOAuth.otel_tracing_enabled = TRUE))

  mock_span <- list(
    set_status = function(...) {},
    add_event = function(...) {},
    set_attribute = function(...) {},
    end = function() invisible(NULL)
  )

  ended_spans <- list()
  local_mocked_bindings(
    end_span = function(span) {
      ended_spans[[length(ended_spans) + 1L]] <<- span
      invisible(NULL)
    },
    .package = "otel"
  )

  # ok path
  ok_calls <- list()
  err_calls <- list()

  with_mocked_bindings(
    otel_mark_span_ok = function(span) {
      ok_calls[[length(ok_calls) + 1L]] <<- TRUE
      invisible(NULL)
    },
    otel_note_error = function(error, span, ...) {
      err_calls[[length(err_calls) + 1L]] <<- conditionMessage(error)
      invisible(NULL)
    },
    .package = "shinyOAuth",
    {
      shinyOAuth:::otel_end_async_parent(
        list(span = mock_span),
        status = "ok"
      )
    }
  )
  expect_length(ok_calls, 1L)
  expect_length(err_calls, 0L)
  expect_identical(ended_spans, list(mock_span))

  # error path
  ok_calls <- list()
  err_calls <- list()
  with_mocked_bindings(
    otel_mark_span_ok = function(span) {
      ok_calls[[length(ok_calls) + 1L]] <<- TRUE
      invisible(NULL)
    },
    otel_note_error = function(error, span, ...) {
      err_calls[[length(err_calls) + 1L]] <<- conditionMessage(error)
      invisible(NULL)
    },
    .package = "shinyOAuth",
    {
      shinyOAuth:::otel_end_async_parent(
        list(span = mock_span),
        status = "error",
        error = simpleError("async failure")
      )
    }
  )
  expect_length(ok_calls, 0L)
  expect_length(err_calls, 1L)
  expect_identical(err_calls[[1]], "async failure")
  expect_identical(ended_spans, list(mock_span, mock_span))
})

# ===========================================================================
# emit_trace_event bridge
# ===========================================================================

test_that("emit_trace_event calls otel_emit_log", {
  withr::local_options(list(shinyOAuth.otel_logging_enabled = TRUE))
  log_called <- FALSE

  with_mocked_bindings(
    otel_emit_log = function(event) {
      log_called <<- TRUE
      invisible(NULL)
    },
    augment_with_shiny_context = function(event) event,
    .package = "shinyOAuth",
    {
      shinyOAuth:::emit_trace_event(list(
        type = "audit_test",
        trace_id = "t1"
      ))
    }
  )

  expect_true(log_called)
})

test_that("emit_trace_event warns on otel_emit_log failure", {
  withr::local_options(list(shinyOAuth.otel_logging_enabled = TRUE))

  with_mocked_bindings(
    otel_emit_log = function(event) stop("otel log error"),
    augment_with_shiny_context = function(event) event,
    .package = "shinyOAuth",
    {
      expect_warning(
        shinyOAuth:::emit_trace_event(list(type = "test")),
        "Failed to emit OpenTelemetry log"
      )
    }
  )
})

test_that("otel_telemetry_warning uses rlang::warn", {
  expect_warning(
    shinyOAuth:::otel_telemetry_warning(
      "test context",
      simpleError("boom")
    ),
    "OpenTelemetry disabled for this operation"
  )
})

test_that("span startup failures cannot replace business work under warn = 2", {
  withr::local_options(list(
    warn = 2,
    shinyOAuth.otel_tracing_enabled = TRUE
  ))
  executed <- FALSE

  expect_warning(
    result <- with_mocked_bindings(
      start_local_active_span = function(...) {
        stop("span startup failed")
      },
      .package = "otel",
      shinyOAuth:::with_otel_span("test.span", {
        executed <- TRUE
        42
      })
    ),
    "OpenTelemetry disabled for this operation"
  )
  expect_true(executed)
  expect_identical(result, 42)

  expect_error(
    suppressWarnings(with_mocked_bindings(
      start_local_active_span = function(...) {
        stop("span startup failed")
      },
      .package = "otel",
      shinyOAuth:::with_otel_span("test.span", stop("business failure"))
    )),
    regexp = "business failure"
  )
})

test_that("span activation failures cannot replace business work under warn = 2", {
  withr::local_options(list(
    warn = 2,
    shinyOAuth.otel_tracing_enabled = TRUE
  ))
  executed <- FALSE

  expect_warning(
    result <- with_mocked_bindings(
      local_active_span = function(...) {
        stop("span activation failed")
      },
      .package = "otel",
      shinyOAuth:::otel_with_active_span(list(), {
        executed <- TRUE
        "ok"
      })
    ),
    "OpenTelemetry disabled for this operation"
  )
  expect_true(executed)
  expect_identical(result, "ok")
})

# ===========================================================================
# with_otel_span error paths (mock-based)
# ===========================================================================

test_that("with_otel_span marks span ok on success", {
  withr::local_options(list(shinyOAuth.otel_tracing_enabled = TRUE))
  marked_ok <- FALSE
  noted_error <- FALSE

  with_mocked_bindings(
    otel_mark_span_ok = function(span = NULL) {
      marked_ok <<- TRUE
      invisible(NULL)
    },
    otel_note_error = function(error, span = NULL, attributes = list()) {
      noted_error <<- TRUE
      invisible(NULL)
    },
    .package = "shinyOAuth",
    {
      result <- shinyOAuth:::with_otel_span("test.span", 42)
    }
  )

  expect_equal(result, 42)
  expect_true(marked_ok)
  expect_false(noted_error)
})

test_that("with_otel_span forwards an explicit parent option", {
  withr::local_options(list(shinyOAuth.otel_tracing_enabled = TRUE))
  captured_parent <- "unset"

  with_mocked_bindings(
    start_local_active_span = function(
      name,
      attributes = NULL,
      options = NULL,
      activation_scope = parent.frame(),
      ...
    ) {
      captured_parent <<- options[["parent"]]
      invisible(NULL)
    },
    .package = "otel",
    {
      result <- shinyOAuth:::with_otel_span(
        "test.parent",
        42,
        mark_ok = FALSE,
        parent = NA
      )
      expect_identical(result, 42)
    }
  )

  expect_true(is.na(captured_parent))
})

test_that("with_otel_span notes error and re-throws on failure", {
  withr::local_options(list(shinyOAuth.otel_tracing_enabled = TRUE))
  marked_ok <- FALSE
  noted_error <- FALSE

  with_mocked_bindings(
    otel_mark_span_ok = function(span = NULL) {
      marked_ok <<- TRUE
      invisible(NULL)
    },
    otel_note_error = function(error, span = NULL, attributes = list()) {
      noted_error <<- TRUE
      expect_true(inherits(error, "error"))
      expect_match(conditionMessage(error), "test failure")
      invisible(NULL)
    },
    .package = "shinyOAuth",
    {
      expect_error(
        shinyOAuth:::with_otel_span("test.span", stop("test failure")),
        "test failure"
      )
    }
  )

  expect_false(marked_ok)
  expect_true(noted_error)
})
test_that("malformed-state digest survives OTel event filtering", {
  digest <- shinyOAuth:::string_digest("synthetic-malformed-state")
  attrs <- shinyOAuth:::otel_event_attributes(list(
    type = "state_parse_failure",
    token_digest = digest,
    token = "synthetic-malformed-state"
  ))
  expect_identical(attrs[["token_digest"]], digest)
  expect_false("token" %in% names(attrs))
})
