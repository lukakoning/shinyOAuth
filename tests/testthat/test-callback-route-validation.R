make_mixup_route_client <- function(
  name,
  issuer,
  redirect_uri,
  client_id,
  authorization_server_mode = "single",
  authorization_server_redirect_uris = character(0)
) {
  provider <- oauth_provider(
    name = name,
    auth_url = paste0(issuer, "/authorize"),
    token_url = paste0(issuer, "/token"),
    issuer = issuer,
    infer_oidc_from_issuer = FALSE,
    authorization_response_iss_parameter_supported = FALSE,
    id_token_validation = FALSE,
    id_token_required = FALSE,
    use_nonce = FALSE,
    use_pkce = TRUE,
    token_auth_style = "public"
  )

  oauth_client(
    provider = provider,
    client_id = client_id,
    redirect_uri = redirect_uri,
    enforce_callback_issuer = FALSE,
    authorization_server_mode = authorization_server_mode,
    authorization_server_redirect_uris = authorization_server_redirect_uris,
    scopes = character(0),
    scope_validation = "none",
    state_store = cachem::cache_mem(max_age = 600),
    state_key = paste0(
      "0123456789abcdefghijklmnopqrstuvwxyz",
      "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    )
  )
}

test_that("callback routes compare canonical scheme authority and path", {
  expect_true(shinyOAuth:::oauth_callback_route_matches(
    "HTTPS://APP.EXAMPLE/callback?registered=1&code=ok&state=opaque",
    "https://app.example:443/callback?registered=1"
  ))
  expect_false(shinyOAuth:::oauth_callback_route_matches(
    "http://app.example/callback",
    "https://app.example/callback"
  ))
  expect_false(shinyOAuth:::oauth_callback_route_matches(
    "https://other.example/callback",
    "https://app.example/callback"
  ))
  expect_false(shinyOAuth:::oauth_callback_route_matches(
    "https://app.example/other",
    "https://app.example/callback"
  ))
})

test_that("callback routes preserve escaped reserved path characters", {
  for (path in c("/cb%2Fa", "/cb%3Aa", "/cb%3Ba")) {
    registered <- paste0("https://app.example", path)
    expect_true(oauth_callback_route_matches(registered, registered))
    expect_false(oauth_callback_route_matches(
      utils::URLdecode(registered),
      registered
    ))
    expect_false(oauth_callback_route_matches(
      registered,
      utils::URLdecode(registered)
    ))
  }
})

test_that("HTTP callback bridge rejects a decoded route without consuming state", {
  client <- make_mixup_route_client(
    "escaped",
    "https://as.example",
    "https://app.example/cb%2Fa",
    "client"
  )
  state <- parse_query_param(
    prepare_call(client, valid_browser_token()),
    "state",
    decode = TRUE
  )
  ui <- oauth_ui(shiny::fluidPage("callback"), "auth", client)
  req <- list(
    REQUEST_METHOD = "GET",
    rook.url_scheme = "https",
    HTTP_HOST = "app.example",
    PATH_INFO = "/cb/a",
    SCRIPT_NAME = "",
    QUERY_STRING = httr2::url_query_build(list(
      code = "synthetic-code",
      state = state
    ))
  )
  expect_identical(callback_rejection_terminal(ui, req)[["status"]], 400L)
  req[["PATH_INFO"]] <- "/cb%2Fa"
  expect_identical(callback_rejection_terminal(ui, req)[["status"]], 303L)
})

test_that("wrong-route callback transports are ignored before dispatch", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))
  direct_client <- make_mixup_route_client(
    "direct",
    "https://direct-as.example",
    "https://app.example/direct/callback",
    "direct-client"
  )
  jarm_client <- make_mixup_route_client(
    "jarm",
    "https://jarm-as.example",
    "https://app.example/jarm/callback",
    "jarm-client"
  )
  jarm_client@response_mode <- "query.jwt"
  jarm_client@jarm_signed_response_alg <- "RS256"

  wrapper_server <- function(input, output, session) {
    direct <- oauth_module_server(
      "direct",
      direct_client,
      auto_redirect = FALSE,
      indefinite_session = TRUE
    )
    jarm <- oauth_module_server(
      "jarm",
      jarm_client,
      auto_redirect = FALSE,
      indefinite_session = TRUE
    )
  }

  shiny::testServer(wrapper_server, {
    direct[[".process_query"]](
      "?code=stolen&state=not-parsed",
      current_uri = "https://app.example/honest/callback"
    )
    direct[[".process_query"]](
      "?error=access_denied&state=not-parsed",
      current_uri = "https://app.example/honest/callback"
    )
    direct[[".process_query"]](
      "?shinyOAuth_form_post=missing&shinyOAuth_form_post_id=direct",
      current_uri = "https://app.example/honest/callback"
    )
    jarm[[".process_query"]](
      "?response=not-a-compact-jwt",
      current_uri = "https://app.example/honest/callback"
    )
    session[["flushReact"]]()

    expect_null(direct[["error"]])
    expect_null(direct[["token"]])
    expect_null(jarm[["error"]])
    expect_null(jarm[["token"]])
  })
})

test_that("distinct redirect routes stop a public-client provider mix-up", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))
  redirect_uris <- c(
    "https://app.example/callback/malicious",
    "https://app.example/callback/honest"
  )
  malicious <- make_mixup_route_client(
    "malicious",
    "https://malicious-as.example",
    redirect_uris[[1L]],
    "malicious-client",
    authorization_server_mode = "multi_redirect_uri",
    authorization_server_redirect_uris = redirect_uris
  )
  honest <- make_mixup_route_client(
    "honest",
    "https://honest-as.example",
    redirect_uris[[2L]],
    "honest-client",
    authorization_server_mode = "multi_redirect_uri",
    authorization_server_redirect_uris = redirect_uris
  )
  exchanges <- list()

  wrapper_server <- function(input, output, session) {
    malicious_auth <- oauth_module_server(
      "malicious_auth",
      malicious,
      auto_redirect = FALSE,
      indefinite_session = TRUE
    )
    honest_auth <- oauth_module_server(
      "honest_auth",
      honest,
      auto_redirect = FALSE,
      indefinite_session = TRUE
    )
  }

  shiny::testServer(wrapper_server, {
    malicious_request <- malicious_auth[["build_auth_url"]]()
    malicious_state <- parse_query_param(malicious_request, "state")
    expect_true(is_valid_string(parse_query_param(
      malicious_request,
      "code_challenge",
      decode = TRUE
    )))

    # The malicious AS forwards its transaction to the honest AS, preserving
    # state and PKCE challenge. The honest AS then returns its code on the
    # honest redirect URI. Every module observes the URL, but only the honest
    # route may inspect it.
    callback_query <- paste0(
      "?code=honest-authorization-code&state=",
      malicious_state
    )
    with_mocked_bindings(
      swap_code_for_token_set = function(client, code, code_verifier, ...) {
        exchanges[[length(exchanges) + 1L]] <<- list(
          issuer = client@provider@issuer,
          code = code,
          code_verifier = code_verifier
        )
        fail("no token endpoint may receive the mixed-up code")
      },
      .package = "shinyOAuth",
      {
        malicious_auth[[".process_query"]](
          callback_query,
          current_uri = honest@redirect_uri
        )
        honest_auth[[".process_query"]](
          callback_query,
          current_uri = honest@redirect_uri
        )
        session[["flushReact"]]()
      }
    )

    expect_length(exchanges, 0L)
    expect_null(malicious_auth[["error"]])
    expect_null(malicious_auth[["token"]])
    expect_false(isTRUE(honest_auth[["authenticated"]]))
    expect_true(is_valid_string(honest_auth[["error"]]))
    expect_null(honest_auth[["token"]])

    decoded_state <- shiny::parseQueryString(paste0(
      "?state=",
      malicious_state
    ))[["state"]]
    payload <- shinyOAuth:::state_payload_decrypt_validate(
      malicious,
      decoded_state,
      audit_success = FALSE
    )
    expect_true(is.list(shinyOAuth:::state_store_get(
      malicious,
      payload[["state"]]
    )))
  })
})
test_that("synchronous multi-redirect callbacks complete only on their own route", {
  routes <- c("https://app.example/one", "https://app.example/two")
  client <- make_mixup_route_client(
    "one",
    "https://as.example",
    routes[1],
    "client",
    "multi_redirect_uri",
    routes
  )
  browser <- valid_browser_token()
  state <- parse_query_param(
    prepare_call(client, browser),
    "state",
    decode = TRUE
  )
  calls <- 0L
  local_mocked_bindings(
    swap_code_for_token_set = function(...) {
      calls <<- calls + 1L
      list(access_token = "synthetic", token_type = "Bearer", expires_in = 3600)
    },
    .package = "shinyOAuth"
  )
  server <- function(input, output, session) {
    auth <- oauth_module_server(
      "auth",
      client,
      async = FALSE,
      auto_redirect = FALSE,
      indefinite_session = TRUE
    )
  }
  shiny::testServer(server, {
    session[["setInputs"]](`auth-shinyOAuth_sid` = browser)
    query <- paste0("?code=ok&state=", utils::URLencode(state, reserved = TRUE))
    auth[[".process_query"]](query, current_uri = routes[2])
    expect_identical(calls, 0L)
    expect_false(auth[["authenticated"]])
    auth[[".process_query"]](query, current_uri = routes[1])
    session[["flushReact"]]()
    expect_identical(calls, 1L)
    expect_null(auth[["error_description"]])
    expect_true(auth[["authenticated"]])
  })
})

test_that("callback fields choose a route before any session state is read", {
  signed <- list(mode = "query.jwt", transport = "query")
  posted <- list(mode = "form_post.jwt", transport = "form_post")
  code <- list(code = "abc", state = "s")
  compact <- list(response = "a.b.c")
  app <- list(response = "report")
  classify <- function(query, jarm = NULL, form_post = FALSE) {
    classify_callback_query(
      query,
      jarm,
      identical(jarm, signed) && "response" %in% names(query),
      form_post = form_post
    )
  }

  expect_identical(classify(app)[["type"]], "none")
  expect_identical(classify(c(app, code))[["type"]], "code")
  expect_identical(
    classify(list(error = "denied", state = "s"))[["type"]],
    "error"
  )
  expect_identical(classify(compact, signed)[["type"]], "jarm")
  bridge <- stats::setNames(list("handle"), oauth_form_post_handle_param)
  expect_identical(classify(c(bridge, code), posted)[["type"]], "bridge")

  mixed <- classify(c(compact, code), signed)
  expect_identical(mixed[["reason"]], "mixed_jarm_and_direct_callback_params")
  expect_true(mixed[["drop_response"]])
  expect_identical(
    classify(c(app, code), signed)[["reason"]],
    "invalid_query_jarm_response"
  )
  expect_identical(
    classify(compact, posted)[["reason"]],
    "wrong_jarm_callback_transport"
  )
  expect_identical(
    classify(code, form_post = TRUE)[["reason"]],
    "wrong_callback_transport"
  )
  expect_identical(classify(list(code = "a"))[["error_code"]], "invalid_state")
  expect_identical(
    classify(list(code = "a", error = "b"))[["error_code"]],
    "invalid_callback_query"
  )
})
