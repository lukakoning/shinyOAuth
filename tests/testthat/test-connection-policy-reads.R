test_that("connection fingerprints validate the current host policy and TLS files", {
  local_options(shinyOAuth.allowed_hosts = NULL)
  client <- make_test_client(use_nonce = FALSE)
  client@redirect_uri <- "https://app.example/callback"
  ca_file <- withr::local_tempfile()
  file.create(ca_file)
  client@mtls_client_ca_file <- ca_file

  expect_identical(
    connection_client_fingerprint(client),
    connection_client_fingerprint(client, full_validation = TRUE)
  )
  withr::with_options(list(shinyOAuth.allowed_hosts = "other.example"), {
    expect_error(
      connection_client_fingerprint(client),
      "redirect URI not accepted as a host"
    )
  })

  unlink(ca_file)
  expect_error(
    connection_client_fingerprint(client),
    "mtls_client_ca_file must point to an existing file"
  )
})

test_that("connection fingerprints reserve full validation for admission and advanced clients", {
  client <- make_test_client(use_nonce = FALSE)
  key_client <- client
  key_client@client_assertion_private_key <- openssl::read_key(
    mtls_pem_fixture("client-key.pem")
  )
  validate <- oauth_client_validate
  full_checks <- 0L
  local_mocked_bindings(oauth_client_validate = function(self) {
    full_checks <<- full_checks + 1L
    validate(self)
  })

  fingerprint <- connection_client_fingerprint(client, full_validation = TRUE)
  expect_identical(full_checks, 1L)
  expect_identical(connection_client_fingerprint(client), fingerprint)
  expect_identical(full_checks, 1L)
  expect_type(connection_client_fingerprint(key_client), "character")
  expect_identical(full_checks, 2L)
})

test_that("managed authorization checks client policy before and after sealing", {
  fixture <- manager_test_fixture()
  fingerprint <- connection_client_fingerprint
  seal <- connection_credentials_seal
  calls <- new.env(parent = emptyenv())
  local_mocked_bindings(
    connection_client_fingerprint = function(...) {
      calls[["events"]] <- c(calls[["events"]], "fingerprint")
      fingerprint(...)
    },
    connection_credentials_seal = function(...) {
      calls[["events"]] <- c(calls[["events"]], "seal")
      seal(...)
    }
  )
  shiny::testServer(
    session = manager_test_session(manager_test_cookie(fixture)),
    function(input, output, session) {
      controller <- connection_manager_controller(fixture[["manager"]], session)
    },
    {
      hooks <- controller[["hooks"]]("a")
      calls[["events"]] <- character()
      context <- hooks[["prepare"]]()
      expect_identical(calls[["events"]], "fingerprint")

      calls[["events"]] <- character()
      expect_true(hooks[["validate"]](context))
      expect_identical(calls[["events"]], "fingerprint")

      calls[["events"]] <- character()
      expect_true(hooks[["accept"]](
        manager_test_token(),
        context,
        as.numeric(Sys.time())
      ))
      expect_identical(
        calls[["events"]],
        c("fingerprint", "seal", "fingerprint")
      )
    }
  )
})

test_that("refresh rejects a policy change during HTTP before sealing credentials", {
  local_options(shinyOAuth.tls_min_version = NULL)
  fixture <- manager_test_fixture("shiny")
  session <- manager_test_session()
  withr::defer(session[["close"]]())

  shiny::withReactiveDomain(session, shiny::isolate({
    controller <- connection_manager_controller(fixture[["manager"]], session)
    id <- manager_test_accept(controller)
    seal <- connection_credentials_seal
    seal_called <- FALSE
    local_mocked_bindings(
      refresh_token_dispatch = function(...) {
        options(shinyOAuth.tls_min_version = "1.3")
        manager_test_token("new", "rotated")
      },
      connection_credentials_seal = function(...) {
        seal_called <<- TRUE
        seal(...)
      }
    )

    expect_error(controller[["refresh"]](id), "Connection refresh failed")
    expect_identical(getOption("shinyOAuth.tls_min_version"), "1.3")
    expect_false(seal_called)
    stored <- controller[["read"]](id)[["stored"]]
    expect_identical(stored[["status"]], "uncertain")
    expect_null(stored[["sealed"]])
  }))
})

test_that("refresh rejects a policy change in the final account owner check", {
  local_options(shinyOAuth.tls_min_version = NULL)
  replacement_sealed <- FALSE
  now <- as.numeric(Sys.time())
  login <- list(
    subject = "account",
    session_id = "login",
    generation = "one",
    authenticated_at = now,
    expires_at = now + 3600
  )
  owner <- oauth_account_owner(function(session) {
    if (replacement_sealed) options(shinyOAuth.tls_min_version = "1.3")
    login
  }, idle_timeout = 600, absolute_timeout = 3600, reauth_after_seconds = 3600)
  fixture <- manager_test_fixture("account", owner)
  session <- manager_test_session()
  withr::defer(session[["close"]]())

  shiny::withReactiveDomain(session, shiny::isolate({
    controller <- connection_manager_controller(fixture[["manager"]], session)
    id <- manager_test_accept(controller)
    seal <- connection_credentials_seal
    local_mocked_bindings(
      refresh_token_dispatch = function(...) manager_test_token("new", "rotated"),
      connection_credentials_seal = function(...) {
        sealed <- seal(...)
        replacement_sealed <<- TRUE
        sealed
      }
    )

    expect_error(controller[["refresh"]](id), "Connection refresh failed")
    expect_identical(getOption("shinyOAuth.tls_min_version"), "1.3")
    stored <- controller[["read"]](id)[["stored"]]
    expect_identical(stored[["status"]], "uncertain")
    expect_null(stored[["sealed"]])
  }))
})

test_that("repeated connection reads recheck transport policy and key-file contents", {
  local_options(shinyOAuth.skip_browser_token = TRUE)
  local_options(shinyOAuth.tls_min_version = NULL)
  for (managed in c(FALSE, TRUE)) {
    for (change in c("transport", "key")) {
      key_file <- withr::local_tempfile(fileext = ".pem")
      writeLines(openssl::write_pem(openssl::rsa_keygen(2048)), key_file)
      client <- make_test_client(use_nonce = FALSE, scopes = c("read", "write"))
      client@redirect_uri <- "https://app.example/callback"
      client@client_assertion_private_key <- key_file
      provider <- client@provider
      provider@token_target_mode <- "rfc8707"
      S7::props(client) <- list(
        provider = provider,
        token_targets = list(
          api = list(resource = "urn:api", scopes = c("read", "write"))
        ),
        token_target_default = "api"
      )
      fixture <- ordinary_manager_fixture(client)
      shiny::testServer(
        if (managed) oauth_connections_server else oauth_module_server,
        args = if (managed) {
          list(id = "health", manager = fixture[["manager"]])
        } else {
          list(
            id = "auth",
            client = client,
            auto_redirect = FALSE,
            revoke_on_session_end = FALSE
          )
        },
        session = manager_test_session(
          if (managed) manager_test_cookie(fixture) else NULL
        ),
        {
          session[["flushReact"]]()
          if (managed) {
            id <- manager_test_accept(controller, token = manager_test_token())
            current <- connection(id)
          } else {
            .accept_login_token(manager_test_token(), NULL)
            current <- values[["connection"]]()
          }
          session[["flushReact"]]()
          for (i in 1:3) {
            expect_identical(current[["access_token"]](), "synthetic-access")
            expect_true(current[["has_scopes"]]("read"))
          }
          # Neither mutation changes the client object or stored grant. A cache
          # keyed by those values would incorrectly preserve authorization.
          check_rejected <- function() {
            expect_false(current[["has_scopes"]]("read"))
            expect_error(
              current[["access_token"]](),
              "no longer available",
              class = "shinyOAuth_access_error"
            )
          }
          if (change == "transport") {
            withr::with_options(
              list(shinyOAuth.tls_min_version = "1.3"),
              check_rejected()
            )
          } else {
            writeLines(openssl::write_pem(openssl::rsa_keygen(2048)), key_file)
            check_rejected()
          }
        }
      )
    }
  }
})
