test_that("fixed redirect values must decode and match the registered URI", {
  client <- make_test_client()
  base <- "https://example.com/callback?"
  for (query in c("tab=50%", "label=%E9", "q=%00", "=unnamed")) {
    expect_error(
      client@redirect_uri <- paste0(base, query),
      "invalid fixed query"
    )
  }
  for (query in c("tab=50%25", "label=%C3%A9", "q=%2B", "tag=a&tag=b")) {
    uri <- paste0(base, query)
    client@redirect_uri <- uri
    expect_true(oauth_callback_route_matches(uri, client@redirect_uri))
    expect_true(oauth_callback_route_matches(
      paste0(uri, "&code=x&state=y"),
      uri
    ))
  }
})

test_that("client configuration rejects reserved fixed callback query names", {
  for (key in c(
    oauth_module_callback_query_keys,
    "response",
    "scope",
    "%73tate",
    connection_owner_recovery_param,
    "%73hinyOAuth_owner_recovery"
  )) {
    client <- make_test_client()
    expect_error(
      client@redirect_uri <- paste0(
        "https://example.com/callback?",
        key,
        "=fixed"
      ),
      "callback-reserved"
    )
  }
  client <- make_test_client()
  expect_no_error({
    client@redirect_uri <- "https://example.com/callback?tenant=one&tag=a&tag=b"
  })
})

test_that("SMART callbacks retain registered queries and HTTPS policy", {
  site <- smart_client_fixture()
  registered <- "https://app.example/callback?tenant=one&tag=a&tag=b&empty=&label=hello+world"
  create <- function(uri, ...) {
    smart_client(site, "example", uri, scopes = "user/Patient.r", ...)
  }
  for (mode in c("query", "form_post")) {
    client <- create(registered, response_mode = mode)
    request <- httr2::url_parse(prepare_call(
      client,
      browser_token = valid_browser_token()
    ))[["query"]]
    expect_identical(request[["redirect_uri"]], registered)
    expect_identical(
      oauth_callback_route_matches(
        paste0(registered, "&code=example&state=example"),
        client@redirect_uri
      ),
      TRUE
    )
    expect_identical(
      oauth_callback_route_matches(
        sub("tenant=one", "tenant=two", registered, fixed = TRUE),
        client@redirect_uri
      ),
      FALSE
    )
  }
  for (uri in c(
    "http://app.example/callback?tenant=one",
    "http://localhost/callback?tenant=one",
    paste0(registered, "#fragment"),
    "https://user@app.example/callback?tenant=one"
  )) {
    expect_error(create(uri), "SMART redirect_uri")
  }
  expect_error(
    create("https://app.example/callback?%73tate=fixed"),
    "callback-reserved"
  )
  site[["allow_http_loopback"]] <- TRUE
  expect_no_error(create("http://localhost/callback?tenant=one"))
  site[["fhir_base"]] <- paste0(site[["fhir_base"]], "?tenant=one")
  expect_error(create(registered), "SMART fhir_base")
})

test_that("callback routes enforce the registered query multiset", {
  registered <- "https://app.example/callback?tenant=one&tag=a&tag=b&empty=&label=hello+world"
  valid <- "label=hello%20world&tag=b&empty&tenant=one&tag=a"
  for (response in c(
    "code=ok&state=s",
    "error=access_denied&state=s",
    "response=a.b.c",
    "shinyOAuth_form_post=handle&shinyOAuth_form_post_id=auth"
  )) {
    expect_true(oauth_callback_route_matches(
      paste0("https://app.example/callback?", valid, "&", response),
      registered
    ))
  }
  for (query in c(
    "",
    "tenant=two&tag=a&tag=b&empty=&label=hello+world",
    sub("&tag=a", "", valid, fixed = TRUE),
    paste0(valid, "&tenant=two"),
    paste0(valid, "&tag=a"),
    sub("tenant=one", "tenant=on%ZZ", valid, fixed = TRUE)
  )) {
    expect_false(oauth_callback_route_matches(
      paste0("https://app.example/callback?", query, "&code=ok"),
      registered
    ))
  }
  expect_false(oauth_callback_route_matches(
    "https://app.example/callback",
    "https://app.example/callback?registered=1"
  ))
})

test_that("the live Shiny callback URI includes fixed query context", {
  session <- list(
    clientData = list(
      url_protocol = "https:",
      url_hostname = "app.example",
      url_port = "",
      url_pathname = "/callback",
      url_search = "?tenant=one&code=ok"
    )
  )
  expect_identical(
    oauth_shiny_session_callback_uri(session),
    "https://app.example/callback?tenant=one&code=ok"
  )
})

test_that("form-post routing checks fixed parameters even with a trusted proxy resolver", {
  req <- new.env(parent = emptyenv())
  req[["REQUEST_METHOD"]] <- "POST"
  req[["QUERY_STRING"]] <- "tenant=two"
  matches <- function() {
    oauth_form_post_request_matches(
      req,
      "/callback",
      "https://app.example/callback?tenant=one",
      oauth_callback_route,
      request_uri_resolver = function(req) "https://app.example/callback"
    )
  }
  expect_false(matches())
  req[["QUERY_STRING"]] <- "tenant=one&extra=discard"
  expect_true(matches())
  location <- oauth_form_post_redirect_location(
    req,
    "auth",
    "handle",
    "https://app.example/callback?tenant=one&tag=a&tag=b"
  )
  expect_identical(
    location,
    "?tenant=one&tag=a&tag=b&shinyOAuth_form_post=handle&shinyOAuth_form_post_id=auth"
  )
  expect_false(grepl("extra|discard", location))
})

test_that("a mismatched fixed query cannot dispatch a callback", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))
  client <- make_test_client()
  client@redirect_uri <- "https://app.example/callback?tenant=one"
  server <- function(input, output, session) {
    auth <- oauth_module_server("auth", client, auto_redirect = FALSE)
  }
  shiny::testServer(server, {
    auth[[".process_query"]](
      "?tenant=two&code=synthetic&state=unparsed",
      current_uri = "https://app.example/callback?tenant=two&code=synthetic&state=unparsed"
    )
    session[["flushReact"]]()
    expect_null(auth[["error"]])
    expect_null(auth[["token"]])
  })
})
