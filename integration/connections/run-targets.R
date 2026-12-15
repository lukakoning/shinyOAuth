# Run from the repository root with this checkout installed.
local({
  source("integration/connections/browser-suite.R", local = TRUE)
  run_connection_suite(
    files = "test-browser-targets.R",
    prefix = "targets-",
    fixture = "fixture-target-provider.R",
    extra_packages = character(),
    fail_on_warning = TRUE,
    evidence = list(
      gate = "token targets",
      external_conformance = FALSE,
      transport = "HTTP loopback development exception",
      scenarios = c(
        "target acquisition",
        "narrowed replacement",
        "pending acquisition replacement",
        "cancellation",
        "post-logout login"
      )
    )
  )
})
