test_that("logout invalidates a pending async login", {
  skip_if_not_installed("promises")
  skip_if_not_installed("later")
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)
  login <- make_deferred_promise()
  revoked <- character()

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE,
      async = TRUE
    ),
    expr = {
      url <- values[["build_auth_url"]]()
      state <- parse_query_param(url, "state")

      with_mocked_bindings(
        prepare_client_for_worker = function(client) client,
        async_dispatch = function(...) login[["promise"]],
        revoke_token = function(oauth_client, token, token_kind, ...) {
          revoked <<- c(revoked, token_kind)
          invisible(NULL)
        },
        .package = "shinyOAuth",
        {
          values[[".process_query"]](paste0("?code=old&state=", state))
          values[["logout"]]()

          login[["resolve"]](OAuthToken(
            access_token = "stale-login",
            refresh_token = "stale-refresh"
          ))
          poll_for_async(function() length(revoked) == 2L, session)
        }
      )

      session[["flushReact"]]()
      expect_null(values[["token"]])
      expect_identical(values[["error"]], "logged_out")
      expect_false(isTRUE(values[["authenticated"]]))
      expect_setequal(revoked, c("refresh", "access"))
    }
  )
})

test_that("logout invalidates pending refresh and releases its flag", {
  skip_if_not_installed("promises")
  skip_if_not_installed("later")
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)
  refresh <- make_deferred_promise()
  revoked <- character()

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE,
      async = TRUE,
      refresh_proactively = TRUE,
      refresh_lead_seconds = 4000,
      refresh_check_interval = 100
    ),
    expr = {
      with_mocked_bindings(
        coordinate_refresh = function(...) refresh[["promise"]],
        revoke_token = function(oauth_client, token, token_kind, ...) {
          revoked <<- c(
            revoked,
            paste(token@access_token, token_kind, sep = ":")
          )
          invisible(NULL)
        },
        .package = "shinyOAuth",
        {
          values[["token"]] <- OAuthToken(
            access_token = "old",
            refresh_token = "old-refresh",
            expires_at = as.numeric(Sys.time()) + 3600
          )
          values[["error"]] <- NULL
          poll_for_async(
            function() isTRUE(values[["refresh_in_progress"]]),
            session
          )

          values[["logout"]]()
          expect_false(isTRUE(values[["refresh_in_progress"]]))

          refresh[["resolve"]](OAuthToken(
            access_token = "stale-refresh-result",
            refresh_token = "rotated-refresh",
            expires_at = as.numeric(Sys.time()) + 3600
          ))
          poll_for_async(
            function() sum(grepl("^stale-refresh-result:", revoked)) == 2L,
            session
          )
        }
      )

      session[["flushReact"]]()
      expect_null(values[["token"]])
      expect_identical(values[["error"]], "logged_out")
      expect_false(isTRUE(values[["refresh_in_progress"]]))
    }
  )
})

test_that("old refresh failure cannot clear a replacement login", {
  skip_if_not_installed("promises")
  skip_if_not_installed("later")
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)
  refresh <- make_deferred_promise()
  login <- make_deferred_promise()

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE,
      async = TRUE,
      refresh_proactively = TRUE,
      refresh_lead_seconds = 4000,
      refresh_check_interval = 100
    ),
    expr = {
      url <- values[["build_auth_url"]]()
      state <- parse_query_param(url, "state")

      with_mocked_bindings(
        prepare_client_for_worker = function(client) client,
        async_dispatch = function(...) login[["promise"]],
        coordinate_refresh = function(...) refresh[["promise"]],
        revoke_token = function(...) invisible(NULL),
        .package = "shinyOAuth",
        {
          values[["token"]] <- OAuthToken(
            access_token = "old",
            refresh_token = "old-refresh",
            expires_at = as.numeric(Sys.time()) + 3600
          )
          values[["error"]] <- NULL
          poll_for_async(
            function() isTRUE(values[["refresh_in_progress"]]),
            session
          )

          # Join the pending refresh so the rejection has been handled before
          # asserting anything about the replacement session.
          failure <- NULL
          promises::catch(
            refresh_current_token(async = TRUE, wait_only = TRUE),
            function(e) {
              failure <<- e
              invisible(NULL)
            }
          )
          values[["logout"]]()
          values[["browser_token"]] <- "__SKIPPED__"
          values[[".process_query"]](paste0("?code=new&state=", state))
          expect_false(isTRUE(values[["refresh_in_progress"]]))

          login[["resolve"]](OAuthToken(
            access_token = "new-login",
            refresh_token = "new-refresh",
            expires_at = as.numeric(Sys.time()) + 10000
          ))
          poll_for_async(
            function() {
              !is.null(values[["token"]]) &&
                identical(values[["token"]]@access_token, "new-login")
            },
            session
          )

          refresh[["reject"]](simpleError("old refresh failed"))
          poll_for_async(function() !is.null(failure), session)
          expect_s3_class(failure, "shinyOAuth_access_error")
          expect_identical(
            failure[["context"]][["reason"]],
            "authorization_unavailable"
          )
        }
      )

      expect_identical(values[["token"]]@access_token, "new-login")
      expect_null(values[["error"]])
      expect_false(isTRUE(values[["refresh_in_progress"]]))
    }
  )
})

test_that("refresh completion requires the same source token", {
  skip_if_not_installed("promises")
  skip_if_not_installed("later")
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)
  refresh <- make_deferred_promise()

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE,
      async = TRUE,
      refresh_proactively = TRUE,
      refresh_lead_seconds = 4000,
      refresh_check_interval = 100
    ),
    expr = {
      with_mocked_bindings(
        coordinate_refresh = function(...) refresh[["promise"]],
        revoke_token = function(...) invisible(NULL),
        .package = "shinyOAuth",
        {
          values[["token"]] <- OAuthToken(
            access_token = "source",
            refresh_token = "source-refresh",
            expires_at = as.numeric(Sys.time()) + 3600
          )
          poll_for_async(
            function() isTRUE(values[["refresh_in_progress"]]),
            session
          )

          values[["token"]] <- OAuthToken(
            access_token = "replacement",
            refresh_token = "replacement-refresh",
            expires_at = as.numeric(Sys.time()) + 10000
          )
          refresh[["resolve"]](OAuthToken(
            access_token = "stale",
            refresh_token = "rotated",
            expires_at = as.numeric(Sys.time()) + 3600
          ))
          poll_for_async(
            function() !isTRUE(values[["refresh_in_progress"]]),
            session
          )
        }
      )

      expect_identical(values[["token"]]@access_token, "replacement")
      expect_false(isTRUE(values[["refresh_in_progress"]]))
    }
  )
})

test_that("reauthentication invalidates a pending refresh", {
  skip_if_not_installed("promises")
  skip_if_not_installed("later")
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)
  refresh <- make_deferred_promise()
  stale_revocations <- 0L
  dispatched <- 0L

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE,
      async = TRUE,
      reauth_after_seconds = 60,
      refresh_proactively = TRUE,
      refresh_lead_seconds = 4000,
      refresh_check_interval_ms = 100
    ),
    expr = {
      with_mocked_bindings(
        coordinate_refresh = function(...) {
          dispatched <<- dispatched + 1L
          refresh[["promise"]]
        },
        revoke_token = function(oauth_client, token, token_kind, ...) {
          if (identical(token@access_token, "stale")) {
            stale_revocations <<- stale_revocations + 1L
          }
          invisible(NULL)
        },
        .package = "shinyOAuth",
        {
          values[["auth_started_at"]] <- as.numeric(Sys.time())
          values[["token"]] <- OAuthToken(
            access_token = "source",
            refresh_token = "source-refresh",
            expires_at = as.numeric(Sys.time()) + 3600
          )
          poll_for_async(function() dispatched > 0L, session)
          expect_identical(dispatched, 1L)
          expect_true(values[["refresh_in_progress"]])
          values[["auth_started_at"]] <- as.numeric(Sys.time()) - 70
          poll_for_async(
            function() identical(values[["error"]], "reauth_required"),
            session
          )

          refresh[["resolve"]](OAuthToken(
            access_token = "stale",
            refresh_token = "rotated",
            expires_at = as.numeric(Sys.time()) + 3600
          ))
          poll_for_async(function() stale_revocations == 2L, session)
          expect_identical(stale_revocations, 2L)
        }
      )

      expect_null(values[["token"]])
      expect_identical(values[["error"]], "reauth_required")
      expect_false(isTRUE(values[["refresh_in_progress"]]))
    }
  )
})

test_that("a late completion cannot release its replacement's refresh", {
  shiny::isolate({
    token <- OAuthToken(access_token = "current")
    values <- shiny::reactiveValues(token = token)
    owner <- module_authorization_lifecycle(
      make_test_client(),
      values,
      NULL,
      async = FALSE,
      revoke_on_session_end = FALSE,
      auto_redirect = FALSE
    )
    old <- owner[["begin"]]("refresh", token)
    owner[["advance"]]()
    current <- owner[["begin"]]("refresh", token)
    expect_false(owner[["can_apply"]](old))
    expect_false(owner[["finish"]](old))
    expect_true(values[["refresh_in_progress"]])
    expect_true(owner[["can_apply"]](current))

    values[["token"]] <- OAuthToken(access_token = "replacement")
    expect_false(owner[["can_apply"]](current))
    expect_true(owner[["finish"]](current))
    expect_false(values[["refresh_in_progress"]])
    expect_identical(values[["token"]]@access_token, "replacement")
  })
})

test_that("a replacement login retains limits until logout invalidates that attempt", {
  shiny::isolate({
    token <- OAuthToken(access_token = "current")
    values <- shiny::reactiveValues(token = token, token_stale = TRUE)
    owner <- module_authorization_lifecycle(
      make_test_client(),
      values,
      NULL,
      async = FALSE,
      revoke_on_session_end = FALSE,
      auto_redirect = FALSE
    )
    refresh <- owner[["begin"]]("refresh", token)
    owner[["reauthorize"]](list(scopes = "read"), TRUE)
    expect_false(owner[["can_apply"]](refresh))
    expect_false(values[["refresh_in_progress"]])
    expect_null(values[["token"]])
    expect_false(values[["token_stale"]])
    expect_identical(owner[["operations"]][["reauth_scopes"]], "read")
    expect_true(owner[["operations"]][["force_oidc_reauth"]])
    login <- owner[["begin"]]("login", NULL)
    owner[["logout"]]()
    expect_false(owner[["can_apply"]](login))
    expect_identical(values[["error"]], "logged_out")
    expect_null(owner[["operations"]][["reauth_scopes"]])
    expect_false(owner[["operations"]][["force_oidc_reauth"]])
  })
})

test_that("a narrowed refresh remains binding across epoch changes until logout", {
  shiny::isolate({
    client <- make_test_client(use_nonce = FALSE, scopes = c("read", "write"))
    token <- OAuthToken(access_token = "current", granted_scopes = "read")
    values <- shiny::reactiveValues(token = token)
    owner <- module_authorization_lifecycle(
      client,
      values,
      NULL,
      async = FALSE,
      revoke_on_session_end = FALSE,
      auto_redirect = FALSE
    )
    operations <- owner[["operations"]]
    owner[["accept_refresh"]](token, NULL, NULL, TRUE, "read")
    expect_true(operations[["refresh_scope_narrowed"]])
    refresh <- owner[["begin_refresh"]](token, NULL)
    owner[["advance"]]()
    expect_false(owner[["can_apply"]](refresh))
    expect_false(operations[["refresh_scope_narrowed"]])
    expect_true(operations[["last_authorized_scope_narrowed"]])
    expect_identical(operations[["last_authorized_scopes"]], "read")
    owner[["logout"]]()
    expect_null(operations[["last_authorized_scopes"]])
    expect_null(operations[["last_authorized_scope_narrowed"]])
  })
})

test_that("each operation owns its slot until replacement or a new epoch", {
  shiny::isolate({
    token <- OAuthToken(access_token = "current")
    values <- shiny::reactiveValues(token = token)
    owner <- module_authorization_lifecycle(
      make_test_client(),
      values,
      NULL,
      async = FALSE,
      revoke_on_session_end = FALSE,
      auto_redirect = FALSE
    )
    operations <- owner[["operations"]]
    for (kind in c("authorization", "jarm", "login", "refresh")) {
      old <- owner[["begin"]](kind, token)
      current <- owner[["begin"]](kind, token)
      expect_false(owner[["finish"]](old))
      expect_true(owner[["can_apply"]](current))
      owner[["advance"]]()
      expect_identical(operations[["active"]], list())
      replacement <- owner[["begin"]](kind, token)
      expect_false(owner[["can_apply"]](current))
      expect_false(owner[["finish"]](current))
      expect_true(owner[["finish"]](replacement))
    }
  })
})
