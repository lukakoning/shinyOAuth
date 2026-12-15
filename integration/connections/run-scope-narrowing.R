# Run from the repository root with this checkout installed.
local({
  source("integration/connections/browser-suite.R", local = TRUE)
  run_connection_suite(
    files = "test-browser-scope-narrowing.R",
    prefix = "scopes-",
    evidence = list(
      gate = "P7a",
      external_conformance = FALSE,
      transport = "HTTP loopback development exception",
      provider = "synthetic PKCE and rotating-refresh server retaining the original refresh-token grant",
      modes = c("sync", "async"),
      responses = c("query", "form_post")
    )
  )
})
