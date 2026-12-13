# Run from the repository root with this checkout installed.
local({
  source("integration/connections/browser-suite.R", local = TRUE)
  run_connection_suite(
    files = "test-browser-account.R",
    prefix = "account-",
    extra_packages = c("future", "processx"),
    evidence = list(
      gate = "account retention",
      transport = "loopback HTTPS with a test certificate and local proxy",
      account_login = "synthetic password login with revocable server sessions and Secure HttpOnly cookies",
      provider = "synthetic PKCE/rotating-refresh fixtures; not independent conformance",
      modes = c("sync", "async"),
      responses = c("query", "form_post")
    )
  )
})
