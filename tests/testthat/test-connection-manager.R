test_that("owner notifications survive the first subscribing module session", {
  f <- manager_test_fixture()
  first <- shiny::MockShinySession[["new"]]()
  second <- shiny::MockShinySession[["new"]]()
  withr::defer(first[["close"]]())
  withr::defer(second[["close"]]())
  subscribe <- function(session) {
    shiny::withReactiveDomain(session[["makeScope"]]("health"), {
      connection_manager_subscribe(f[["manager"]], "shared-owner")
    })
  }
  a <- subscribe(first)
  b <- subscribe(second)
  withr::defer(a[["release"]]())
  withr::defer(b[["release"]]())
  connection_manager_signal(f[["manager"]], "shared-owner")
  expect_identical(shiny::isolate(b[["changed"]]()), 1)

  first[["close"]]()
  a[["release"]]()
  expect_silent(connection_manager_signal(f[["manager"]], "shared-owner"))
  expect_identical(shiny::isolate(b[["changed"]]()), 2)
  b[["release"]]()
  expect_length(ls(f[["manager"]][["state"]][["signals"]]), 0L)
})

test_that("retained connections support bodies and conditional application headers", {
  skip_if_not_installed("webfakes")
  app <- webfakes::new_app()
  app[["use"]](webfakes::mw_raw(type = "application/fhir+json"))
  app[["use"]](webfakes::mw_raw(type = "application/x-www-form-urlencoded"))
  app[["use"]](function(req, res) {
    res[["send_json"]](
      list(
        method = toupper(req[["method"]]),
        body = rawToChar(req[["raw"]]),
        headers = list(
          authorization = req[["get_header"]]("Authorization"),
          `if-match` = req[["get_header"]]("If-Match"),
          `content-type` = req[["get_header"]]("Content-Type")
        )
      ),
      auto_unbox = TRUE
    )
  })
  process <- webfakes::local_app_process(app)
  f <- manager_test_fixture(api_origin = sub("/$", "", process[["url"]]()))
  cookie <- manager_test_cookie(f)
  requests <- list()
  perform <- req_with_retry
  local_mocked_bindings(
    req_with_retry = function(req, ...) {
      requests[[length(requests) + 1L]] <<- req
      httr2::resp_body_json(perform(req, ...))
    },
    .package = "shinyOAuth"
  )
  shiny::testServer(
    session = manager_test_session(cookie),
    function(input, output, session) {
      ctl <- connection_manager_controller(f[["manager"]], session)
      id <- manager_test_accept(ctl)
      connection <- OAuthConnection[["new"]](
        id,
        f[["manager"]][["clients"]][["a"]],
        function() ctl[["read"]](id)
      )
    },
    {
      for (method in c("POST", "PUT", "PATCH")) {
        response <- connection[["request"]](
          "api",
          "Patient/example",
          method = method,
          required_scopes = "write",
          configure = function(req) {
            expect_null(req[["headers"]][["Authorization"]])
            req |>
              httr2::req_body_json(list(
                resourceType = "Patient",
                active = TRUE
              )) |>
              httr2::req_headers(
                `Content-Type` = "application/fhir+json",
                `If-Match` = 'W/"7"'
              )
          }
        )
        expect_identical(response[["method"]], method)
        expect_identical(
          response[["headers"]][["authorization"]],
          "Bearer synthetic-access"
        )
        expect_identical(response[["headers"]][["if-match"]], 'W/"7"')
        expect_identical(
          response[["headers"]][["content-type"]],
          "application/fhir+json"
        )
        expect_identical(
          jsonlite::fromJSON(response[["body"]])[["resourceType"]],
          "Patient"
        )
        expect_false(tail(requests, 1)[[1]][["options"]][["followlocation"]])
      }
      response <- connection[["request"]](
        "api",
        "Patient/_search",
        method = "POST",
        required_scopes = "read",
        configure = function(req) {
          httr2::req_body_form(req, name = "Synthetic Patient", `_count` = 5)
        }
      )
      expect_identical(response[["method"]], "POST")
      expect_identical(
        response[["headers"]][["content-type"]],
        "application/x-www-form-urlencoded"
      )
      expect_match(response[["body"]], "name=Synthetic(%20|[+])Patient")
      expect_length(requests, 4L)
      configure <- function(req) {
        stop("body must not be configured before scope/destination checks")
      }
      expect_error(
        connection[["request"]](
          "api",
          "https://other.example/Patient",
          configure = configure
        ),
        "approved base"
      )
      expect_error(
        connection[["request"]](
          "api",
          required_scopes = "admin",
          configure = configure
        ),
        "Operation scopes"
      )
      for (configure in list(
        function(req) httr2::req_url(req, "https://other.example/Patient"),
        function(req) httr2::req_method(req, "POST"),
        function(req) httr2::req_options(req, followlocation = TRUE),
        function(req) httr2::req_auth_bearer_token(req, "other"),
        function(req) httr2::req_headers(req, DPoP = "other"),
        function(req) httr2::req_headers(req, Host = "other.example"),
        function(req) httr2::req_body_form(req, access_token = "other"),
        function(req) NULL,
        function(req) stop("sensitive-body-detail")
      )) {
        expect_error(
          connection[["request"]]("api", configure = configure),
          "^.*Connection resource request failed"
        )
      }
      expect_length(requests, 4L)
    }
  )
})

test_that("manager configuration requires explicit retention and distinct registered routes", {
  f <- manager_test_fixture()
  expect_match(capture.output(print(f[["manager"]])), "2 client")
  expect_false(grepl(
    "app.example|api.example|synthetic",
    paste(capture.output(print(f[["manager"]])), collapse = "")
  ))
  expect_error(
    oauth_connections(
      f[["manager"]][["clients"]],
      "https://app.example",
      retention = "browser"
    ),
    "owner policy"
  )
  expect_error(
    oauth_connections(f[["manager"]][["clients"]], "https://other.example"),
    "application origin"
  )
  expect_error(
    oauth_connections(
      f[["manager"]][["clients"]],
      "https://app.example",
      callback_policy = "shared"
    ),
    "distinct"
  )
  expect_error(
    connection_manager_bind(f[["manager"]], "other"),
    "one module namespace"
  )
  expect_error(
    oauth_connections(
      f[["manager"]][["clients"]],
      "https://app.example",
      keys = list()
    ),
    "32-byte"
  )
})

test_that("every client declares all canonical manager callback routes", {
  clients <- manager_test_fixture()[["manager"]][["clients"]]
  for (name in names(clients)) {
    incomplete <- clients
    incomplete[[name]]@authorization_server_redirect_uris <- c(
      clients[[name]]@redirect_uri,
      "https://app.example/unrelated"
    )
    failure <- tryCatch(
      oauth_connections(incomplete, "https://app.example"),
      error = identity
    )
    expect_s3_class(failure, "shinyOAuth_config_error")
  }
  for (name in names(clients)) {
    clients[[name]]@authorization_server_redirect_uris <- c(
      "https://APP.EXAMPLE:443/callback/a",
      "https://APP.EXAMPLE:443/callback/b",
      "https://app.example/other-module"
    )
  }
  expect_s3_class(
    oauth_connections(clients, "https://app.example"),
    "OAuthConnections"
  )
})

test_that("browser UI establishes and clears cookies only at the ordinary HTTP boundary", {
  f <- manager_test_fixture()
  response <- callback_rejection_terminal(f[["ui"]], manager_test_request())
  expect_equal(response[["status"]], 200L)
  expect_match(
    response[["headers"]][["Set-Cookie"]],
    "HttpOnly; SameSite=Lax; Secure",
    fixed = TRUE
  )
  expect_false(grepl(
    "patient|access_token",
    response[["headers"]][["Set-Cookie"]]
  ))
  cookie <- sub(";.*$", "", response[["headers"]][["Set-Cookie"]])
  expect_null(callback_rejection_terminal(
    f[["ui"]],
    manager_test_request(cookie)
  )[["headers"]][[
    "Set-Cookie"
  ]])
  bad_origin <- manager_test_request()
  bad_origin[["HTTP_HOST"]] <- "other.example"
  expect_identical(
    callback_rejection_terminal(f[["ui"]], bad_origin)[["status"]],
    400L
  )
  cross_origin <- manager_test_request()
  cross_origin[["HTTP_ORIGIN"]] <- "https://other.example"
  expect_identical(
    callback_rejection_terminal(f[["ui"]], cross_origin)[["status"]],
    400L
  )
  unknown <- paste0(
    f[["manager"]][["state"]][["owners"]][["cookie_name"]],
    "=",
    random_urlsafe(43L)
  )
  cleared <- callback_rejection_terminal(
    f[["ui"]],
    manager_test_request(unknown)
  )
  expect_identical(cleared[["status"]], 303L)
  expect_match(cleared[["headers"]][["Set-Cookie"]], "Max-Age=0")
  expect_identical(cleared[["headers"]][["Location"]], "https://app.example/")
  continuation <- paste0(oauth_form_post_handle_param, "=", random_urlsafe(32L))
  expect_identical(
    callback_rejection_terminal(
      f[["ui"]],
      manager_test_request(query = continuation)
    )[["status"]],
    400L
  )
  raw <- callback_rejection_terminal(
    f[["ui"]],
    manager_test_request(
      path = "/callback/a",
      query = "code=invalid&state=invalid"
    )
  )
  expect_null(raw[["headers"]][["Set-Cookie"]])
  plain <- manager_test_fixture("shiny")
  expect_null(plain[["ui"]](manager_test_request())[["headers"]][[
    "Set-Cookie"
  ]])
})

test_that("a browser cookie from a previous process clears and recovers", {
  before <- manager_test_fixture()
  old_cookie <- manager_test_cookie(before)
  manager <- oauth_connections(
    before[["manager"]][["clients"]],
    "https://app.example",
    retention = "browser",
    owner_policy = oauth_browser_owner(),
    store = oauth_connection_store_memory(),
    keys = before[["manager"]][["keys"]]
  )
  restarted <- list(
    manager = manager,
    ui = oauth_connections_ui(
      shiny::fluidPage("Connections"),
      "health",
      manager
    )
  )
  response <- restarted[["ui"]](manager_test_request(old_cookie))
  expect_identical(response[["status"]], 303L)
  expect_match(response[["headers"]][["Set-Cookie"]], "Max-Age=0", fixed = TRUE)
  expect_identical(response[["headers"]][["Location"]], "https://app.example/")
  fresh_cookie <- manager_test_cookie(restarted)
  expect_false(identical(fresh_cookie, old_cookie))
  expect_equal(
    restarted[["ui"]](manager_test_request(fresh_cookie))[["status"]],
    200L
  )
  expect_null(restarted[["ui"]](manager_test_request(fresh_cookie))[[
    "headers"
  ]][["Set-Cookie"]])
  shiny::testServer(
    oauth_connections_server,
    args = list(id = "health", manager = restarted[["manager"]]),
    session = manager_test_session(fresh_cookie),
    {
      expect_length(controller[["records"]](), 0L)
      id <- manager_test_accept(controller)
      expect_true(nzchar(id))
      expect_length(controller[["records"]](), 1L)
    }
  )
})

test_that("browser owner capacity is configurable independently of the store", {
  f <- manager_test_fixture(owner = oauth_browser_owner(max_entries = 1L))
  cookie <- manager_test_cookie(f)
  shiny::testServer(
    oauth_connections_server,
    args = list(id = "health", manager = f[["manager"]]),
    session = manager_test_session(cookie),
    {
      id <- manager_test_accept(controller)
      health <- session[["getReturned"]]()
      expect_identical(health[["connection"]](id)[["is_usable"]](), TRUE)
      for (i in seq_len(5L)) {
        expect_equal(
          callback_rejection_terminal(f[["ui"]], manager_test_request())[[
            "status"
          ]],
          200L
        )
      }
      expect_identical(health[["connection"]](id)[["is_usable"]](), TRUE)
      health[["logout"]](revoke = FALSE, reload = FALSE)
    }
  )
  expect_equal(
    callback_rejection_terminal(f[["ui"]], manager_test_request())[["status"]],
    200L
  )
})

test_that("configured account capacity includes logged-out generations", {
  now <- as.numeric(Sys.time())
  auth <- new.env(parent = emptyenv())
  auth[["login"]] <- list(
    subject = "local-account",
    session_id = "login",
    generation = "one",
    authenticated_at = now - 10,
    expires_at = now + 3600
  )
  policy <- oauth_account_owner(
    function(session) auth[["login"]],
    idle_timeout = 600,
    absolute_timeout = 3600,
    reauth_after_seconds = 3600,
    max_entries = 2L
  )
  f <- manager_test_fixture("account", policy)
  for (generation in c("one", "two")) {
    auth[["login"]][["generation"]] <- generation
    shiny::testServer(
      oauth_connections_server,
      args = list(id = "health", manager = f[["manager"]]),
      session = manager_test_session(),
      {
        health <- session[["getReturned"]]()
        expect_length(health[["connections"]](), 0L)
        health[["logout"]](revoke = FALSE, reload = FALSE)
      }
    )
  }
  auth[["login"]][["generation"]] <- "three"
  expect_error(
    shiny::testServer(
      oauth_connections_server,
      args = list(id = "health", manager = f[["manager"]]),
      session = manager_test_session(),
      {}
    ),
    "Owner session capacity reached",
    fixed = TRUE,
    class = "shinyOAuth_token_error"
  )
})

test_that("the same browser restores both grants across separate Shiny sessions", {
  f <- manager_test_fixture()
  cookie <- manager_test_cookie(f)
  kept <- new.env(parent = emptyenv())
  shiny::testServer(
    session = manager_test_session(),
    function(input, output, session) {
      session[["request"]] <- list(
        HTTP_ORIGIN = "https://app.example",
        HTTP_COOKIE = cookie
      )
      ctl <- connection_manager_controller(f[["manager"]], session)
      session[["onSessionEnded"]](ctl[["end"]])
    },
    {
      kept[["a"]] <- manager_test_accept(
        ctl,
        "a",
        manager_test_token("access-a")
      )
      kept[["b"]] <- manager_test_accept(
        ctl,
        "b",
        manager_test_token("access-b")
      )
      expect_length(ctl[["records"]](), 2L)
      kept[["first_controller"]] <- ctl
    }
  )
  shiny::testServer(
    session = manager_test_session(),
    function(input, output, session) {
      session[["request"]] <- list(
        HTTP_ORIGIN = "https://app.example",
        HTTP_COOKIE = cookie
      )
      ctl <- connection_manager_controller(f[["manager"]], session)
    },
    {
      expect_length(ctl[["records"]](), 2L)
      expect_identical(
        ctl[["read"]](kept[["a"]])[["token"]]@access_token,
        "access-a"
      )
      expect_identical(
        ctl[["read"]](kept[["b"]])[["client"]],
        f[["manager"]][["clients"]][["b"]]
      )
      expect_error(
        kept[["first_controller"]][["read"]](kept[["a"]]),
        "owner is unavailable"
      )
      result <- ctl[["disconnect"]](kept[["b"]], revoke = FALSE)
      expect_identical(result[["local"]], "disconnected")
      expect_identical(ctl[["read"]](kept[["b"]])[["status"]], "disconnected")
      expect_identical(
        ctl[["read"]](kept[["a"]])[["token"]]@access_token,
        "access-a"
      )
    }
  )
  foreign <- manager_test_cookie(f)
  shiny::testServer(
    session = manager_test_session(),
    function(input, output, session) {
      session[["request"]] <- list(
        HTTP_ORIGIN = "https://app.example",
        HTTP_COOKIE = foreign
      )
      ctl <- connection_manager_controller(f[["manager"]], session)
    },
    {
      expect_length(ctl[["records"]](), 0L)
      expect_error(ctl[["read"]](kept[["a"]]), "Connection is unavailable")
      expect_error(
        ctl[["disconnect"]](kept[["a"]], FALSE),
        "Connection is unavailable"
      )
    }
  )
})

test_that("owner rotation and disconnect-all invalidate pending managed commits", {
  f <- manager_test_fixture()
  cookie <- manager_test_cookie(f)
  shiny::testServer(
    session = manager_test_session(),
    function(input, output, session) {
      session[["request"]] <- list(
        HTTP_ORIGIN = "https://app.example",
        HTTP_COOKIE = cookie
      )
      ctl <- connection_manager_controller(f[["manager"]], session)
    },
    {
      hooks <- ctl[["hooks"]]("a")
      first <- hooks[["prepare"]]()
      expect_false(ctl[["hooks"]]("b")[["validate"]](first))
      ctl[["disconnect_all"]](FALSE)
      expect_false(hooks[["validate"]](first))
      expect_error(
        hooks[["accept"]](manager_test_token(), first, as.numeric(Sys.time())),
        "owner is unavailable"
      )
      pending <- hooks[["prepare"]]()
      owners <- f[["manager"]][["state"]][["owners"]]
      verified <- owners[["resolve"]](connection_owner_cookie_read(
        session[["request"]],
        owners[["cookie_name"]]
      ))
      owners[["rotate"]](verified)
      expect_false(hooks[["validate"]](pending))
      expect_error(ctl[["records"]](), "owner is unavailable")
    }
  )
})

test_that("refresh preserves grant identity and original retention time", {
  f <- manager_test_fixture()
  cookie <- manager_test_cookie(f)
  local_mocked_bindings(refresh_token_dispatch = function(client, token, ...) {
    manager_test_token("refreshed", "rotated")
  })
  shiny::testServer(
    session = manager_test_session(),
    function(input, output, session) {
      session[["request"]] <- list(
        HTTP_ORIGIN = "https://app.example",
        HTTP_COOKIE = cookie
      )
      ctl <- connection_manager_controller(f[["manager"]], session)
    },
    {
      id <- manager_test_accept(ctl)
      before <- ctl[["read"]](id)
      expect_true(ctl[["refresh"]](id))
      after <- ctl[["read"]](id)
      expect_identical(after[["token"]]@access_token, "refreshed")
      expect_identical(after[["token"]]@refresh_token, "rotated")
      expect_identical(
        after[["authenticated_at"]],
        before[["authenticated_at"]]
      )
      expect_identical(
        after[["stored"]][["expires_at"]],
        before[["stored"]][["expires_at"]]
      )
      expect_gt(
        after[["stored"]][["revision"]],
        before[["stored"]][["revision"]]
      )
    }
  )
})

for (outcome in c("not_consumed", "possibly_consumed", "consumed")) {
  test_that(paste("manager refresh follows the", outcome, "outcome"), {
    f <- manager_test_fixture()
    cookie <- manager_test_cookie(f)
    calls <- 0L
    local_mocked_bindings(refresh_token_dispatch = function(...) {
      calls <<- calls + 1L
      stop(refresh_outcome_error(
        simpleError("sensitive provider response"),
        outcome
      ))
    })
    shiny::testServer(
      session = manager_test_session(),
      function(input, output, session) {
        session[["request"]] <- list(
          HTTP_ORIGIN = "https://app.example",
          HTTP_COOKIE = cookie
        )
        ctl <- connection_manager_controller(f[["manager"]], session)
      },
      {
        id <- manager_test_accept(ctl)
        error <- tryCatch(ctl[["refresh"]](id), error = identity)
        expect_match(conditionMessage(error), "Connection refresh failed")
        expect_false(grepl("sensitive", conditionMessage(error)))
        row <- ctl[["read"]](id)
        expect_identical(
          row[["status"]],
          if (outcome == "not_consumed") "active" else "uncertain"
        )
        if (outcome != "not_consumed") {
          expect_null(row[["token"]])
          expect_error(ctl[["refresh"]](id), "current state")
          expect_identical(calls, 1L)
        }
      }
    )
  })
}

for (revoke in c(FALSE, TRUE)) {
  for (removal in c("disconnect", "disconnect_all", "logout")) {
    test_that(
      paste(
        removal,
        "preserves revoke =",
        revoke,
        "for a sibling session's refresh"
      ),
      {
        skip_if_not_installed("promises")
        f <- manager_test_fixture()
        cookie <- manager_test_cookie(f)
        finish <- NULL
        calls <- 0L
        revoked <- 0L
        local_mocked_bindings(
          refresh_token_dispatch = function(...) {
            calls <<- calls + 1L
            promises::promise(function(resolve, reject) {
              finish <<- resolve
            })
          },
          revoke_token = function(...) {
            revoked <<- revoked + 1L
            list(supported = TRUE, revoked = TRUE)
          }
        )
        shiny::testServer(
          session = manager_test_session(),
          function(input, output, session) {
            session[["request"]] <- list(
              HTTP_ORIGIN = "https://app.example",
              HTTP_COOKIE = cookie
            )
            ctl <- connection_manager_controller(f[["manager"]], session)
          },
          {
            id <- manager_test_accept(ctl)
            failure <- NULL
            promises::catch(
              ctl[["refresh"]](id, async = TRUE),
              function(error) {
                failure <<- error
              }
            )
            expect_identical(ctl[["read"]](id)[["status"]], "refreshing")
            expect_error(ctl[["refresh"]](id, async = TRUE), "current state")
            expect_identical(calls, 1L)
            peer_session <- manager_test_session(cookie)
            peer <- shiny::withReactiveDomain(
              peer_session,
              connection_manager_controller(f[["manager"]], peer_session)
            )
            shiny::withReactiveDomain(peer_session, {
              if (removal == "disconnect") {
                peer[["disconnect"]](id, revoke)
              } else {
                peer[[removal]](revoke)
              }
            })
            finish(manager_test_token("late", "late-rotated"))
            poll_for_async(function() !is.null(failure), session)
            if (removal == "logout") {
              expect_error(ctl[["read"]](id), "owner is unavailable")
            } else {
              expect_identical(ctl[["read"]](id)[["status"]], "disconnected")
              expect_null(ctl[["read"]](id)[["token"]])
            }
            # Both the old pair and any returned pair follow the removal policy.
            expect_identical(revoked, if (revoke) 4L else 0L)
            poll_for_async(
              function() length(f[["manager"]][["state"]][["cleanup"]]) == 0L,
              session
            )
            expect_length(f[["manager"]][["state"]][["cleanup"]], 0L)
            peer[["end"]]()
          }
        )
      }
    )
  }
}

for (revoke in c(FALSE, TRUE)) {
  for (removal in c("disconnect_all", "logout")) {
    test_that(
      paste(removal, "preserves revoke =", revoke, "for a late authorization"),
      {
        f <- manager_test_fixture()
        revoked <- 0L
        local_mocked_bindings(revoke_token = function(...) {
          revoked <<- revoked + 1L
          list(supported = TRUE, revoked = TRUE)
        })
        shiny::testServer(
          session = manager_test_session(manager_test_cookie(f)),
          function(input, output, session) {
            ctl <- connection_manager_controller(f[["manager"]], session)
          },
          {
            hooks <- ctl[["hooks"]]("a")
            context <- hooks[["prepare"]]()
            cleanup <- hooks[["begin_cleanup"]](context)
            ctl[[removal]](revoke)
            expect_false(hooks[["validate"]](context))
            cleanup[["discard"]](manager_test_token("late", "late-refresh"))
            cleanup[["finish"]]()
            expect_identical(revoked, if (revoke) 2L else 0L)
            expect_length(f[["manager"]][["state"]][["cleanup"]], 0L)
          }
        )
      }
    )
  }
}

test_that("logout invalidates the owner before bounded remote cleanup", {
  local_options(
    shinyOAuth.tls_min_version = "1.2",
    shinyOAuth.retry_max_tries = 5L
  )
  # Construct under the same validation policy that will be used for requests.
  f <- manager_test_fixture()
  cookie <- manager_test_cookie(f)
  seen <- list()
  local_mocked_bindings(revoke_token = function(...) {
    seen[[length(seen) + 1L]] <<- list(
      owner = f[["manager"]][["state"]][["owners"]][["resolve"]](sub(
        "^[^=]+=",
        "",
        cookie
      )),
      timeout = getOption("shinyOAuth.timeout"),
      retries = getOption("shinyOAuth.retry_max_tries"),
      tls = getOption("shinyOAuth.tls_min_version")
    )
    stop("private provider response")
  })
  shiny::testServer(
    session = manager_test_session(),
    function(input, output, session) {
      session[["request"]] <- list(
        HTTP_ORIGIN = "https://app.example",
        HTTP_COOKIE = cookie
      )
      ctl <- connection_manager_controller(f[["manager"]], session)
    },
    {
      manager_test_accept(ctl)
      result <- ctl[["logout"]]()
      expect_identical(result[[1L]][["local"]], "disconnected")
      expect_identical(
        result[[1L]][["remote"]],
        list(refresh = "failed", access = "failed")
      )
      expect_length(seen, 2L)
      expect_null(seen[[1L]][["owner"]])
      expect_lte(seen[[1L]][["timeout"]], 2)
      expect_identical(seen[[1L]][["retries"]], 1L)
      expect_identical(seen[[1L]][["tls"]], "1.2")
      expect_identical(getOption("shinyOAuth.retry_max_tries"), 5L)
      expect_error(ctl[["records"]](), "owner is unavailable")
    }
  )
})

test_that("public manager references use latest credentials and redact summaries", {
  local_options(shinyOAuth.skip_browser_token = TRUE)
  f <- manager_test_fixture()
  cookie <- manager_test_cookie(f)
  local_mocked_bindings(
    swap_code_for_token_set = function(...) {
      list(
        access_token = "public-managed-access",
        refresh_token = "public-managed-refresh",
        token_type = "Bearer",
        expires_in = 3600,
        scope = "read write",
        patient = "private-patient"
      )
    },
    req_with_retry = function(req, ...) req,
    refresh_token_dispatch = function(...) {
      manager_test_token("public-rotated", "refresh-rotated")
    }
  )
  shiny::testServer(
    oauth_connections_server,
    args = list(id = "health", manager = f[["manager"]]),
    session = manager_test_session(cookie),
    {
      # Drive the same module callback entry used by the browser bridge. This unit
      # test does not claim real browser navigation or sandbox interoperability.
      health <- session[["getReturned"]]()
      values <- modules[["a"]]
      state <- parse_query_param(values[["build_auth_url"]](), "state")
      values[[".process_query"]](paste0("?code=ok&state=", state))
      session[["flushReact"]]()
      rows <- health[["connections"]]()
      expect_length(rows, 1L)
      id <- rows[[1L]][["connection_id"]]
      connection <- health[["connection"]](id)
      expect_true(connection[["is_usable"]]())
      request <- connection[["request"]]("api", "records")
      expect_identical(request[["url"]], "https://api.example/a/records")
      expect_true(connection[["refresh"]]())
      expect_identical(connection[["summary"]]()[["connection_id"]], id)
      expect_false(grepl(
        "public-managed|private-patient|refresh-rotated",
        paste(capture.output(str(rows)), collapse = "")
      ))
      expect_error(
        connection[["request"]]("api", "https://api.example/b/records"),
        "approved base"
      )
      health[["disconnect"]](id, FALSE)
      expect_false(connection[["is_usable"]]())
      expect_null(values[["token"]])
    }
  )
})

test_that("account restoration requires the trusted current login and stable subject", {
  now <- as.numeric(Sys.time())
  auth <- new.env(parent = emptyenv())
  auth[["login"]] <- list(
    subject = "local-account-a",
    session_id = "login-one",
    generation = "one",
    authenticated_at = now - 10,
    expires_at = now + 3600
  )
  owner <- oauth_account_owner(
    function(session) auth[["login"]],
    600,
    3600,
    3600
  )
  f <- manager_test_fixture("account", owner)
  expect_null(callback_rejection_terminal(f[["ui"]], manager_test_request())[[
    "headers"
  ]][["Set-Cookie"]])
  kept <- new.env(parent = emptyenv())
  server <- function(input, output, session) {
    ctl <- connection_manager_controller(f[["manager"]], session)
    session[["onSessionEnded"]](ctl[["end"]])
  }
  shiny::testServer(server, session = manager_test_session(), {
    kept[["id"]] <- manager_test_accept(ctl)
    kept[["pending"]] <- ctl[["hooks"]]("b")[["prepare"]]()
    auth[["login"]][["generation"]] <- "two"
    expect_error(ctl[["read"]](kept[["id"]]), "owner is unavailable")
    expect_false(ctl[["hooks"]]("b")[["validate"]](kept[["pending"]]))
  })
  shiny::testServer(server, session = manager_test_session(), {
    expect_length(ctl[["records"]](), 1L)
    expect_identical(
      ctl[["read"]](kept[["id"]])[["token"]]@access_token,
      "synthetic-access"
    )
    expect_false(ctl[["hooks"]]("b")[["validate"]](kept[["pending"]]))
    auth[["login"]][["subject"]] <- "local-account-b"
    expect_error(ctl[["records"]](), "owner is unavailable")
  })
  shiny::testServer(server, session = manager_test_session(), {
    expect_length(ctl[["records"]](), 0L)
    expect_error(ctl[["read"]](kept[["id"]]), "Connection is unavailable")
  })
  auth[["login"]][["subject"]] <- "local-account-a"
  auth[["login"]][["session_id"]] <- "login-three"
  shiny::testServer(server, session = manager_test_session(), {
    expect_length(ctl[["records"]](), 1L)
    ctl[["logout"]](FALSE)
    expect_error(ctl[["read"]](kept[["id"]]), "owner is unavailable")
  })
  expect_error(
    shiny::testServer(server, session = manager_test_session(), {}),
    "No active local owner"
  )
  auth[["login"]][["session_id"]] <- "login-four"
  shiny::testServer(server, session = manager_test_session(), {
    expect_identical(ctl[["read"]](kept[["id"]])[["status"]], "disconnected")
    expect_null(ctl[["read"]](kept[["id"]])[["token"]])
  })
})

test_that("session-only navigation retains pending state but drops old grants", {
  f <- manager_test_fixture("shiny")
  kept <- new.env(parent = emptyenv())
  server <- function(input, output, session) {
    ctl <- connection_manager_controller(f[["manager"]], session)
    session[["onSessionEnded"]](ctl[["end"]])
  }
  shiny::testServer(server, session = manager_test_session(), {
    kept[["id"]] <- manager_test_accept(ctl)
    kept[["pending"]] <- ctl[["hooks"]]("b")[["prepare"]]()
    kept[["controller"]] <- ctl
  })
  shiny::testServer(server, session = manager_test_session(), {
    expect_length(ctl[["records"]](), 0L)
    expect_error(ctl[["read"]](kept[["id"]]), "Connection is unavailable")
    expect_error(
      kept[["controller"]][["read"]](kept[["id"]]),
      "owner is unavailable"
    )
    # Only the core callback, after browser/state proof, invokes this commit.
    hooks <- ctl[["hooks"]]("b")
    expect_true(hooks[["validate"]](kept[["pending"]]))
    hooks[["accept"]](
      manager_test_token(),
      kept[["pending"]],
      as.numeric(Sys.time())
    )
    expect_false(hooks[["validate"]](kept[["pending"]]))
    expect_length(ctl[["records"]](), 1L)
  })
  shiny::testServer(server, session = manager_test_session(), {
    expect_length(ctl[["records"]](), 0L)
  })
})

test_that("owner expiry rejects a completed refresh and polling cannot extend idle time", {
  clock <- new.env(parent = emptyenv())
  clock[["now"]] <- as.numeric(Sys.time())
  policy <- oauth_browser_owner(idle_timeout = 10, absolute_timeout = 60)
  f <- manager_test_fixture(owner = policy)
  state <- f[["manager"]][["state"]]
  state[["owners"]] <- connection_browser_sessions(
    policy,
    f[["manager"]][["app_origin"]],
    "health",
    f[["manager"]][["keys"]][["owner"]],
    clock = function() clock[["now"]]
  )
  cookie <- manager_test_cookie(f)
  finish <- NULL
  revoked <- 0L
  local_mocked_bindings(
    refresh_token_dispatch = function(...) {
      promises::promise(function(resolve, reject) {
        finish <<- resolve
      })
    },
    revoke_token = function(...) {
      revoked <<- revoked + 1L
      list(supported = TRUE, revoked = TRUE)
    }
  )
  shiny::testServer(
    oauth_connections_server,
    args = list(id = "health", manager = f[["manager"]], async = TRUE),
    session = manager_test_session(cookie),
    {
      health <- session[["getReturned"]]()
      id <- manager_test_accept(controller)
      row <- controller[["read"]](id)[["stored"]]
      failure <- NULL
      promises::catch(
        controller[["refresh"]](id, async = TRUE),
        function(error) {
          failure <<- error
        }
      )
      clock[["now"]] <- clock[["now"]] + 9
      expect_length(health[["connections"]](), 1L)
      clock[["now"]] <- clock[["now"]] + 2
      session[["elapse"]](10000)
      expect_length(health[["connections"]](), 0L)
      expect_identical(health[["errors"]](), list(owner = "owner_unavailable"))
      finish(manager_test_token("late-expiry", "late-expiry-refresh"))
      poll_for_async(function() !is.null(failure), session)
      expect_identical(
        f[["manager"]][["store"]][["read"]](row[["owner"]], id)[["status"]],
        "uncertain"
      )
      expect_identical(revoked, 2L)
    }
  )
})

test_that("automatic refresh retry cooldown survives new sessions", {
  f <- manager_test_fixture()
  cookie <- manager_test_cookie(f)
  calls <- 0L
  local_mocked_bindings(refresh_token_dispatch = function(...) {
    calls <<- calls + 1L
    stop(refresh_outcome_error(
      simpleError("offline before send"),
      "not_consumed"
    ))
  })
  # This token remains acceptable at import and becomes due under proactive refresh.
  token <- manager_test_token()
  token@expires_at <- as.numeric(Sys.time()) + 45
  args <- list(
    id = "health",
    manager = f[["manager"]],
    refresh_proactively = TRUE
  )
  shiny::testServer(
    oauth_connections_server,
    args = args,
    session = manager_test_session(cookie),
    {
      manager_test_accept(controller, token = token)
      session[["flushReact"]]()
      expect_identical(calls, 1L)
    }
  )
  shiny::testServer(
    oauth_connections_server,
    args = args,
    session = manager_test_session(cookie),
    {
      session[["flushReact"]]()
      expect_identical(calls, 1L)
      expect_length(controller[["records"]](), 1L)
    }
  )
})

test_that("fixed connection outputs recheck owner, token and retention expiry", {
  check_expiry <- function(boundary) {
    clock <- new.env(parent = emptyenv())
    clock[["now"]] <- as.numeric(Sys.time())
    local_mocked_bindings(
      Sys.time = function() {
        as.POSIXct(clock[["now"]], origin = "1970-01-01", tz = "UTC")
      },
      .package = "base"
    )
    f <- manager_test_fixture(
      owner = oauth_browser_owner(
        idle_timeout = if (boundary == "owner") 10 else 60000,
        absolute_timeout = 60000
      )
    )
    cookie <- manager_test_cookie(f)
    requests <- 0L
    local_mocked_bindings(perform_resource_req = function(...) {
      requests <<- requests + 1L
      "synthetic records"
    })
    shiny::testServer(
      oauth_connections_server,
      args = list(
        id = "health",
        manager = f[["manager"]],
        refresh_check_interval_ms = 100
      ),
      session = manager_test_session(cookie),
      {
        token <- manager_test_token(refresh = NA_character_)
        token@expires_at <- clock[["now"]] +
          if (boundary == "token") 10 else 100000
        id <- manager_test_accept(controller, token = token)
        health <- session[["getReturned"]]()
        fixed <- health[["connection"]](id)
        output[["status"]] <- shiny::renderText({
          if (fixed[["is_usable"]]()) {
            fixed[["summary"]]()[["status"]]
          } else {
            "unavailable"
          }
        })
        output[["data"]] <- shiny::renderText({
          if (!fixed[["is_usable"]]()) {
            return("unavailable")
          }
          fixed[["request"]]("api", "records")
        })
        session[["flushReact"]]()
        expect_identical(output[["status"]], "active", info = boundary)
        expect_identical(output[["data"]], "synthetic records", info = boundary)
        expect_identical(requests, 1L, info = boundary)

        clock[["now"]] <- clock[["now"]] + 5
        session[["elapse"]](100)
        expect_identical(output[["status"]], "active", info = boundary)
        expect_identical(output[["data"]], "synthetic records", info = boundary)
        expect_identical(requests, 1L, info = boundary)

        clock[["now"]] <- clock[["now"]] +
          if (boundary == "retention") 28796 else 6
        session[["elapse"]](100)
        expect_identical(output[["status"]], "unavailable", info = boundary)
        expect_identical(output[["data"]], "unavailable", info = boundary)
        expect_identical(requests, 1L, info = boundary)
      }
    )
  }
  invisible(lapply(c("owner", "token", "retention"), check_expiry))
})

test_that("repeated authorizations create independent grants at the same client", {
  f <- manager_test_fixture()
  cookie <- manager_test_cookie(f)
  shiny::testServer(
    oauth_connections_server,
    args = list(id = "health", manager = f[["manager"]]),
    session = manager_test_session(cookie),
    {
      health <- session[["getReturned"]]()
      first <- manager_test_accept(
        controller,
        token = manager_test_token("first")
      )
      second <- manager_test_accept(
        controller,
        token = manager_test_token("second")
      )
      expect_false(identical(first, second))
      expect_length(health[["connections"]](), 2L)
      health[["disconnect"]](second, FALSE)
      expect_true(health[["connection"]](first)[["is_usable"]]())
      expect_false(health[["connection"]](second)[["is_usable"]]())
      expect_identical(
        controller[["read"]](first)[["token"]]@access_token,
        "first"
      )
    }
  )
})

test_that("another owner's changes do not invalidate connection readers", {
  clock <- new.env(parent = emptyenv())
  clock[["now"]] <- as.numeric(Sys.time())
  local_mocked_bindings(
    Sys.time = function() {
      as.POSIXct(clock[["now"]], origin = "1970-01-01", tz = "UTC")
    },
    .package = "base"
  )
  f <- manager_test_fixture(owner = oauth_browser_owner(10, 60))
  cookie <- manager_test_cookie(f)
  other <- manager_test_session(manager_test_cookie(f))
  withr::defer(other[["close"]]())
  foreign <- shiny::withReactiveDomain(
    other,
    shiny::isolate(
      connection_manager_controller(f[["manager"]], other)
    )
  )
  requests <- 0L
  local_mocked_bindings(perform_resource_req = function(...) {
    requests <<- requests + 1L
    "records"
  })
  shiny::testServer(
    oauth_connections_server,
    args = list(
      id = "health",
      manager = f[["manager"]],
      refresh_check_interval_ms = 100
    ),
    session = manager_test_session(cookie),
    {
      id <- manager_test_accept(controller)
      health <- session[["getReturned"]]()
      fixed <- health[["connection"]](id)
      output[["data"]] <- shiny::renderText({
        if (fixed[["is_usable"]]()) {
          fixed[["request"]]("api", "records")
        } else {
          "unavailable"
        }
      })
      session[["flushReact"]]()
      expect_identical(output[["data"]], "records")
      expect_identical(requests, 1L)

      clock[["now"]] <- clock[["now"]] + 5
      shiny::withReactiveDomain(
        other,
        shiny::isolate({
          foreign_id <- manager_test_accept(foreign)
          foreign[["disconnect"]](foreign_id, revoke = FALSE)
        })
      )
      session[["flushReact"]]()
      expect_identical(output[["data"]], "records")
      expect_identical(requests, 1L)

      clock[["now"]] <- clock[["now"]] + 6
      session[["elapse"]](100)
      expect_identical(output[["data"]], "unavailable")
      expect_identical(requests, 1L)
    }
  )
  other[["close"]]()
  expect_length(f[["manager"]][["state"]][["signals"]], 0L)
})

test_that("a retained refresh notifies a replacement session after its initiator closes", {
  f <- manager_test_fixture()
  cookie <- manager_test_cookie(f)
  first <- manager_test_session(cookie)
  withr::defer(first[["close"]]())
  finish <- NULL
  completed <- FALSE
  local_mocked_bindings(
    refresh_token_dispatch = function(...) {
      promises::promise(function(resolve, reject) {
        finish <<- resolve
      })
    },
    perform_resource_req = function(token, ...) token@access_token
  )
  retained_id <- shiny::withReactiveDomain(
    first,
    shiny::isolate({
      initiating <- connection_manager_controller(f[["manager"]], first)
      id <- manager_test_accept(initiating)
      promises::then(
        initiating[["refresh"]](id, async = TRUE, touch = FALSE),
        function(value) {
          completed <<- value
        }
      )
      id
    })
  )
  first[["close"]]()
  expect_length(f[["manager"]][["state"]][["signals"]], 0L)
  shiny::testServer(
    oauth_connections_server,
    args = list(id = "health", manager = f[["manager"]]),
    session = manager_test_session(cookie),
    {
      health <- session[["getReturned"]]()
      fixed <- health[["connection"]](retained_id)
      output[["data"]] <- shiny::renderText({
        if (fixed[["is_usable"]]()) {
          fixed[["request"]]("api", "records")
        } else {
          "unavailable"
        }
      })
      session[["flushReact"]]()
      expect_identical(output[["data"]], "unavailable")
      finish(manager_test_token("replacement-session-access"))
      poll_for_async(function() completed, session)
      expect_true(completed)
      expect_identical(output[["data"]], "replacement-session-access")
    }
  )
  expect_length(f[["manager"]][["state"]][["signals"]], 0L)
})

for (retention in c("browser", "account")) {
  test_that(
    paste(
      retention,
      "automatic refresh updates readers without extending idle expiry"
    ),
    {
      clock <- new.env(parent = emptyenv())
      # Use an exact binary fraction whose expiry used to round upward when
      # restored from decimal storage on Apple ARM, missing the refresh boundary.
      clock[["now"]] <- 1789412675 + 38 * 2^-22
      local_mocked_bindings(
        Sys.time = function() {
          as.POSIXct(clock[["now"]], origin = "1970-01-01", tz = "UTC")
        },
        .package = "base"
      )
      identity <- list(
        subject = "account",
        session_id = "login",
        generation = "one",
        authenticated_at = clock[["now"]],
        expires_at = clock[["now"]] + 60
      )
      owner <- if (retention == "browser") {
        oauth_browser_owner(10, 60)
      } else {
        oauth_account_owner(function(session) identity, 10, 60, 60)
      }
      f <- manager_test_fixture(retention, owner)
      cookie <- if (retention == "browser") manager_test_cookie(f) else NULL
      refreshes <- 0L
      requests <- 0L
      local_mocked_bindings(
        refresh_token_dispatch = function(...) {
          refreshes <<- refreshes + 1L
          manager_test_token("current-access", "current-refresh")
        },
        perform_resource_req = function(token, ...) {
          requests <<- requests + 1L
          token@access_token
        }
      )
      shiny::testServer(
        oauth_connections_server,
        args = list(
          id = "health",
          manager = f[["manager"]],
          refresh_proactively = TRUE,
          refresh_lead_seconds = 2,
          refresh_check_interval_ms = 100
        ),
        session = manager_test_session(cookie),
        {
          token <- manager_test_token()
          token@expires_at <- clock[["now"]] + 8
          id <- manager_test_accept(controller, token = token)
          expect_identical(
            controller[["read"]](id)[["token"]]@expires_at,
            token@expires_at
          )
          health <- session[["getReturned"]]()
          fixed <- health[["connection"]](id)
          output[["data"]] <- shiny::renderText({
            if (fixed[["is_usable"]]()) {
              fixed[["request"]]("api", "records")
            } else {
              "unavailable"
            }
          })
          session[["flushReact"]]()
          expect_identical(output[["data"]], "synthetic-access")
          expect_identical(refreshes, 0L)

          clock[["now"]] <- clock[["now"]] + 6
          session[["elapse"]](100)
          expect_identical(refreshes, 1L)
          expect_identical(output[["data"]], "current-access")
          expect_gt(requests, 1L)

          clock[["now"]] <- clock[["now"]] + 5
          session[["elapse"]](100)
          expect_identical(output[["data"]], "unavailable")
          expect_identical(
            health[["errors"]](),
            list(owner = "owner_unavailable")
          )
        }
      )
      expect_length(f[["manager"]][["state"]][["signals"]], 0L)
    }
  )

  test_that(
    paste(
      retention,
      "explicit user activity extends only a live owning session"
    ),
    {
      clock <- new.env(parent = emptyenv())
      clock[["now"]] <- as.numeric(Sys.time())
      local_mocked_bindings(
        Sys.time = function() {
          as.POSIXct(clock[["now"]], origin = "1970-01-01", tz = "UTC")
        },
        .package = "base"
      )
      identity <- list(
        subject = "account",
        session_id = "login",
        generation = "one",
        authenticated_at = clock[["now"]],
        expires_at = clock[["now"]] + 60
      )
      owner <- if (retention == "browser") {
        oauth_browser_owner(10, 60)
      } else {
        oauth_account_owner(function(session) identity, 10, 60, 60)
      }
      f <- manager_test_fixture(retention, owner)
      cookie <- if (retention == "browser") manager_test_cookie(f) else NULL
      foreign <- manager_test_session()
      withr::defer(foreign[["close"]]())
      shiny::testServer(
        oauth_connections_server,
        args = list(
          id = "health",
          manager = f[["manager"]],
          refresh_check_interval_ms = 100
        ),
        session = manager_test_session(cookie),
        {
          id <- manager_test_accept(controller)
          health <- session[["getReturned"]]()
          shiny::observeEvent(input[["read"]], health[["touch"]]())
          session[["flushReact"]]()
          expect_error(
            shiny::withReactiveDomain(
              foreign,
              shiny::isolate(health[["touch"]]())
            ),
            "owner is unavailable"
          )

          clock[["now"]] <- clock[["now"]] + 6
          session[["setInputs"]](read = 1)
          clock[["now"]] <- clock[["now"]] + 5
          session[["elapse"]](100)
          expect_length(health[["connections"]](), 1L)

          clock[["now"]] <- clock[["now"]] + 6
          session[["elapse"]](100)
          expect_length(health[["connections"]](), 0L)
          expect_error(health[["touch"]](), "owner is unavailable")
        }
      )
    }
  )
}

test_that("Shiny setup rejects missing or cross-origin request headers", {
  f <- manager_test_fixture()
  cookie <- manager_test_cookie(f)
  for (origin in list(
    NULL,
    "https://other.example",
    "https://app.example/path"
  )) {
    session <- manager_test_session(cookie)
    session[["request"]] <- list(HTTP_COOKIE = cookie, HTTP_ORIGIN = origin)
    expect_error(
      shiny::testServer(
        oauth_connections_server,
        args = list(id = "health", manager = f[["manager"]]),
        session = session,
        {}
      ),
      "configured application Origin"
    )
  }
})

test_that("HTTP continuations route to the manager's nested module namespace", {
  local_options(shinyOAuth.skip_browser_token = TRUE)
  f <- manager_test_fixture()
  cookie <- manager_test_cookie(f)
  local_mocked_bindings(swap_code_for_token_set = function(...) {
    list(
      access_token = "bridge-access",
      token_type = "Bearer",
      expires_in = 3600,
      scope = "read write"
    )
  })
  shiny::testServer(
    oauth_connections_server,
    args = list(id = "health", manager = f[["manager"]]),
    session = manager_test_session(cookie),
    {
      health <- session[["getReturned"]]()
      for (site in c("a", "b")) {
        state <- parse_query_param(
          modules[[site]][["build_auth_url"]](),
          "state"
        )
        response <- callback_rejection_terminal(
          f[["ui"]],
          manager_test_request(
            cookie,
            path = paste0("/callback/", site),
            query = paste0("code=ok&state=", state)
          )
        )
        expect_identical(response[["status"]], 303L)
        query <- response[["headers"]][["Location"]]
        expect_match(query, paste0("health-", site), fixed = TRUE)
        for (module in modules) {
          module[[".process_query"]](
            query,
            current_uri = paste0(
              f[["manager"]][["clients"]][[site]]@redirect_uri,
              query
            )
          )
        }
        session[["flushReact"]]()
        expect_length(health[["errors"]](), 0L)
      }
      expect_length(health[["connections"]](), 2L)
      expect_null(modules[["a"]][["token"]])
      expect_null(modules[["b"]][["token"]])
    }
  )
})

test_that("nested callback documents load dependencies from the public app directory", {
  f <- manager_test_fixture()
  response <- callback_rejection_terminal(
    f[["ui"]],
    manager_test_request(path = "/callback/a")
  )
  expect_match(
    response[["content"]],
    '<head><base href="https://app.example/">',
    fixed = TRUE
  )
  expect_lt(
    regexpr("<base ", response[["content"]])[[1L]],
    regexpr("<script", response[["content"]])[[1L]]
  )
  ui <- oauth_connections_ui(
    shiny::fluidPage("App"),
    "health",
    f[["manager"]],
    app_base_path = "/callback/"
  )
  response <- ui(manager_test_request(path = "/callback/a"))
  expect_match(
    response[["content"]],
    '<base href="https://app.example/callback/">',
    fixed = TRUE
  )
  expect_error(
    oauth_connections_ui(
      shiny::fluidPage(),
      "health",
      f[["manager"]],
      app_base_path = "/other/"
    ),
    "inside app_base_path"
  )
  expect_error(
    oauth_connections_ui(
      shiny::fluidPage(),
      "health",
      f[["manager"]],
      app_base_path = "/callback"
    ),
    "directory path"
  )
})

test_that("document base insertion invalidates old HTML length and validators", {
  response <- shiny::httpResponse(
    content = "<html><head></head><body>App</body></html>",
    headers = list(
      "Content-Length" = "41",
      ETag = "old",
      "Content-MD5" = "old",
      "X-Frame-Options" = "DENY"
    )
  )
  updated <- oauth_document_base(response, "https://app.example/")
  expect_null(updated[["headers"]][["Content-Length"]])
  expect_null(updated[["headers"]][["ETag"]])
  expect_null(updated[["headers"]][["Content-MD5"]])
  expect_identical(updated[["headers"]][["X-Frame-Options"]], "DENY")
  expect_match(
    updated[["content"]],
    '<base href="https://app.example/">',
    fixed = TRUE
  )
})

test_that("shared upstream grants can cascade revocation beyond one local connection", {
  for (revoke in c(FALSE, TRUE)) {
    f <- manager_test_fixture()
    cookie <- manager_test_cookie(f)
    remote_active <- TRUE
    calls <- 0L
    local_mocked_bindings(
      revoke_token = function(...) {
        calls <<- calls + 1L
        remote_active <<- FALSE
        list(supported = TRUE, revoked = TRUE)
      },
      req_with_retry = function(req, ...) {
        httr2::response(
          url = req[["url"]],
          status = if (remote_active) 200L else 401L,
          headers = list("content-type" = "application/json"),
          body = charToRaw("{}")
        )
      }
    )
    shiny::testServer(
      session = manager_test_session(cookie),
      function(input, output, session) {
        ctl <- connection_manager_controller(f[["manager"]], session)
      },
      {
        first <- manager_test_accept(
          ctl,
          token = manager_test_token("access-one", "refresh-one")
        )
        second <- manager_test_accept(
          ctl,
          token = manager_test_token("access-two", "refresh-two")
        )
        sibling <- OAuthConnection[["new"]](
          second,
          f[["manager"]][["clients"]][["a"]],
          function() ctl[["read"]](second)
        )
        result <- ctl[["disconnect"]](first, revoke = revoke)
        expect_identical(result[["local"]], "disconnected")
        expect_null(ctl[["read"]](first)[["token"]])
        expect_true(sibling[["is_usable"]]())
        expect_identical(sibling[["summary"]]()[["status"]], "active")
        expect_identical(
          httr2::resp_status(sibling[["request"]]("api", "records")),
          if (revoke) 401L else 200L
        )
        expect_identical(calls, if (revoke) 2L else 0L)
        if (!revoke) expect_identical(result[["remote"]], "not_requested")
      }
    )
  }
})

test_that("disconnect all cancels managed logins waiting for a browser cookie", {
  local_options(shinyOAuth.skip_browser_token = FALSE)
  redirects <- list()
  ack <- new.env(parent = emptyenv())
  local_mocked_bindings(
    send_oauth_module_set_browser_token = function(
      ...,
      request_id = NULL,
      token = NULL
    ) {
      ack[["id"]] <- request_id
      ack[["token"]] <- token
    },
    send_oauth_module_redirect = function(session, url) {
      redirects[[length(redirects) + 1L]] <<- url
    }
  )
  f <- manager_test_fixture()
  cookie <- manager_test_cookie(f)
  shiny::testServer(
    oauth_connections_server,
    args = list(id = "health", manager = f[["manager"]]),
    session = manager_test_session(cookie),
    {
      session[["flushReact"]]()
      api <- session[["getReturned"]]()
      other <- connection_manager_controller(f[["manager"]], session)
      acknowledge <- function() {
        expect_true(is_valid_string(ack[["id"]]))
        session[["setInputs"]](
          `a-shinyOAuth_sid` = ack[["token"]],
          `a-shinyOAuth_cookie_ack` = list(requestId = ack[["id"]])
        )
        later::run_now(0)
        session[["flushReact"]]()
      }
      for (replace in c(FALSE, TRUE)) {
        if (replace) {
          token <- manager_test_token()
          token@granted_scopes <- "read"
          api[["reauthorize"]](manager_test_accept(controller, token = token))
          other[["disconnect_all"]](FALSE)
        } else {
          api[["connect"]]("a")
          api[["disconnect_all"]](FALSE)
        }
        acknowledge()
        expect_length(redirects, 0L)
        expect_length(f[["manager"]][["state"]][["pending"]], 0L)
      }
      api[["connect"]]("a")
      acknowledge()
      poll_for_async(function() length(redirects) > 0L, session)
      expect_length(redirects, 1L)
      expect_identical(
        httr2::url_parse(redirects[[1L]])[["query"]][["scope"]],
        "read write"
      )
    }
  )
})

test_that("a managed request does not rerun after rotating its own token", {
  f <- manager_test_fixture()
  calls <- refreshes <- 0L
  local_mocked_bindings(
    refresh_token_dispatch = function(...) {
      refreshes <<- refreshes + 1L
      manager_test_token("rotated")
    },
    perform_resource_req = function(...) {
      calls <<- calls + 1L
      httr2::response()
    }
  )
  shiny::testServer(
    oauth_connections_server,
    args = list(id = "health", manager = f[["manager"]]),
    session = manager_test_session(manager_test_cookie(f)),
    {
      token <- manager_test_token()
      token@expires_at <- as.numeric(Sys.time()) + 15
      current <- connection(manager_test_accept(controller, token = token))
      session[["flushReact"]]()
      shiny::observe({
        current[["request"]]("api", "invoices", method = "POST", refresh = TRUE)
      })
      session[["flushReact"]]()
      expect_identical(refreshes, 1L)
      expect_identical(calls, 1L)
    }
  )
})
