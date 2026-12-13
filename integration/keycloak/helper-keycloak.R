# testthat loads this file for the full suite and for individual test files.
# Load configuration first so curl uses the local certificate authority.
for (helper in c(
  "config",
  "admin",
  "tls",
  "discovery",
  "browser",
  "http",
  "clients",
  "login",
  "state"
)) {
  sys.source(file.path("support", paste0(helper, ".R")), envir = environment())
}
rm(helper)
