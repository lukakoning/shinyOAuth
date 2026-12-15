# Run from the repository root with this checkout installed.
local({
  source("integration/connections/browser-suite.R", local = TRUE)
  args <- commandArgs(trailingOnly = TRUE)
  if (!all(args %in% c("--post", "--repeated", "--strict"))) {
    stop(
      "Usage: Rscript integration/connections/run-tests.R [--post] [--repeated] [--strict]"
    )
  }
  authorization_method <- if ("--post" %in% args) "POST" else "GET"
  files <- if ("--strict" %in% args) {
    "test-browser-strict-callbacks.R"
  } else {
    c(
      if (!"--repeated" %in% args) "test-browser-retention.R",
      "test-repeated-authorizations.R"
    )
  }
  run_connection_suite(
    files = files,
    evidence = list(
      gate = "P3d",
      authorization_method = authorization_method,
      transport = "HTTP loopback development exception",
      provider = "synthetic PKCE and rotating-refresh fixture; not independent conformance",
      modes = c("sync", "async"),
      responses = c("query", "form_post"),
      scenarios = files
    )
  )
})
