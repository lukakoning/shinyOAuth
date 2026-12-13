# Run from the repository root with this checkout installed.
local({
  source("integration/connections/browser-suite.R", local = TRUE)
  run_connection_suite(
    files = "test-browser-shared-router.R",
    prefix = "shared-",
    evidence = list(
      gate = "P6",
      transport = "HTTP loopback development exception",
      provider = "one synthetic PKCE/rotating-refresh server, two registrations and resource paths; not independent conformance",
      modes = c("sync", "async"),
      responses = c("query", "form_post")
    )
  )
})
