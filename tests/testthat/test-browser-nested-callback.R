# shinyOAuth-browser-suite

test_that("nested callbacks load executable Shiny assets and complete login", {
  skip_if_not(tolower(Sys.getenv("SHINYOAUTH_BROWSER_TESTS")) == "true")
  issuer <- webfakes::new_app()
  issuer[["post"]]("/token", function(req, res) {
    res[["send_json"]](list(
      access_token = "example", token_type = "Bearer", expires_in = 3600
    ), auto_unbox = TRUE)
  })
  server <- webfakes::new_app_process(issuer)
  withr::defer(server[["stop"]]())
  browser <- chromote::ChromoteSession[["new"]]()
  withr::defer(browser[["close"]]())
  evaluate <- function(script) {
    browser[["Runtime"]][["evaluate"]](
      script, returnByValue = TRUE, awaitPromise = TRUE
    )[["result"]][["value"]]
  }
  # Emulate a mount that strips the public prefix from asset requests.
  # Document navigation and the module still see the public callback route.
  browser[["Fetch"]][["requestPaused"]](function(params) {
    request <- params[["request"]]
    browser[["Fetch"]][["continueRequest"]](
      requestId = params[["requestId"]],
      url = sub("/portal/", "/", request[["url"]], fixed = TRUE)
    )
  })
  browser[["Fetch"]][["enable"]](patterns = lapply(
    c("Script", "Stylesheet", "Font", "Fetch"),
    function(type) list(urlPattern = "http://127.0.0.1:*/portal/*", resourceType = type)
  ))
  run_case <- function(base, post) {
    port <- httpuv::randomPort(min = 49152L, max = 65535L)
    callback <- paste0("http://127.0.0.1:", port, base, "auth/callback")
    client <- make_test_client(response_mode = if (post) "form_post" else NULL)
    client@redirect_uri <- callback
    client@provider@token_url <- server[["url"]]("/token")
    state_file <- withr::local_tempfile()
    process <- callr::r_bg(function(client, port, post, state_file, base) {
      library(shinyOAuth)
      options(shinyOAuth.skip_browser_token = TRUE)
      wrapper <- if (post) oauth_form_post_ui else oauth_ui
      ui <- wrapper(shiny::fluidPage(shiny::textOutput("status")), "auth", client,
                    app_base_path = base)
      url <- prepare_call(client, "__SKIPPED__")
      writeLines(httr2::url_parse(url)[["query"]][["state"]], state_file)
      shiny::runApp(shiny::shinyApp(ui, function(input, output, session) {
        auth <- oauth_module_server("auth", client, auto_redirect = FALSE)
        output[["status"]] <- shiny::renderText(if (auth[["authenticated"]]) "ready" else "waiting")
      }, uiPattern = ".*"), port = port, host = "127.0.0.1", launch.browser = FALSE)
    }, args = list(client, port, post, state_file, base), libpath = .libPaths(),
    stdout = "|", stderr = "|")
    withr::defer(process[["kill"]]())
    for (i in seq_len(200)) {
      if (!process[["is_alive"]]()) process[["get_result"]]()
      if (any(grepl("Listening on", process[["read_error_lines"]]()))) break
      Sys.sleep(0.1)
    }
    state <- readLines(state_file)
    if (post) {
      browser[["go_to"]](paste0("http://127.0.0.1:", port, "/"))
      evaluate(paste0(
        "const f=document.createElement('form'); f.method='post'; f.action='", callback, "';",
        "f.innerHTML='<input name=code value=example><input name=state value=", state, ">';",
        "document.body.appendChild(f); f.submit()"
      ))
    } else {
      browser[["go_to"]](paste0(callback, "?code=example&state=", state))
    }
    for (i in seq_len(150)) {
      status <- try(evaluate("document.getElementById('status')?.textContent"), silent = TRUE)
      if (identical(status, "ready")) break
      Sys.sleep(0.1)
    }
    expect_identical(status, "ready")
    expect_identical(evaluate("location.search"), "")
    browser[["go_to"]](callback)
    for (i in seq_len(150)) {
      status <- try(
        evaluate("document.getElementById('status')?.textContent"),
        silent = TRUE
      )
      if (identical(status, "waiting")) {
        break
      }
      Sys.sleep(0.1)
    }
    expect_identical(status, "waiting")
    expect_true(evaluate("Shiny.shinyapp.isConnected()"))
    expect_identical(evaluate("new URL(document.baseURI).pathname"), base)
    expect_match(evaluate(paste0(
      "fetch([...document.scripts].find(s=>s.src.endsWith('/shinyOAuth.js')).src)",
      ".then(r=>r.headers.get('content-type'))"
    )), "javascript")
  }
  for (base in c("/", "/portal/")) {
    for (post in c(FALSE, TRUE)) run_case(base, post)
  }
})
