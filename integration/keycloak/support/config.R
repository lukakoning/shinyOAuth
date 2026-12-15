# 1 Keycloak test environment --------------------------------------------------

keycloak_configure_curl_ssl_backend <- function() {
  if (!identical(.Platform[["OS.type"]], "windows")) {
    return(invisible(FALSE))
  }
  if (nzchar(Sys.getenv("CURL_SSL_BACKEND", unset = ""))) {
    return(invisible(FALSE))
  }

  # R's Windows libcurl build can default to Schannel, which ignores local
  # PEM CA bundles in this harness. Prefer OpenSSL before curl is initialized.
  Sys.setenv(CURL_SSL_BACKEND = "openssl")
  invisible(TRUE)
}

keycloak_configure_curl_ssl_backend()

get_issuer <- function() {
  "http://localhost:8080/realms/shinyoauth"
}

get_https_issuer <- function() {
  "https://localhost:8443/realms/shinyoauth"
}

keycloak_base_url <- function() {
  sub("/realms/shinyoauth$", "", get_issuer())
}

keycloak_nonempty_string <- function(x) {
  is.character(x) &&
    length(x) == 1L &&
    !is.na(x) &&
    nzchar(x)
}

keycloak_strict_integration <- function() {
  identical(Sys.getenv("SHINYOAUTH_INT_STRICT", unset = ""), "1")
}

keycloak_skip_or_fail <- function(message) {
  if (keycloak_strict_integration()) {
    return(testthat::fail(message))
  }

  testthat::skip(message)
}

keycloak_reachable <- function() {
  ok <- tryCatch(
    {
      disc <- get_discovery_document(force = TRUE)
      is.list(disc) &&
        identical(
          disc[["issuer"]] %||% NA_character_,
          get_issuer()
        )
    },
    error = function(...) FALSE
  )
  isTRUE(ok)
}

keycloak_https_reachable <- function() {
  ok <- tryCatch(
    {
      disc <- get_https_discovery_document(force = TRUE)
      is.list(disc) &&
        identical(
          disc[["issuer"]] %||% NA_character_,
          get_https_issuer()
        )
    },
    error = function(...) FALSE
  )
  isTRUE(ok)
}

maybe_skip_keycloak <- function() {
  if (!keycloak_reachable()) {
    keycloak_skip_or_fail("Keycloak not reachable at localhost:8080")
  }
}

maybe_skip_keycloak_https <- function() {
  if (!keycloak_https_reachable()) {
    keycloak_skip_or_fail("Keycloak HTTPS not reachable at localhost:8443")
  }
}

## Standard local_options for headless protocol testServer tests
local_test_options <- function(.local_envir = parent.frame()) {
  ca_file <- get_keycloak_tls_ca_file()

  # These tests intentionally bypass the real browser cookie boundary so they
  # can focus on OAuth/OIDC protocol behavior inside testServer. Browser-origin,
  # SameSite, and live redirect behavior are covered by the *_browser*.R and
  # *_e2e.R tests.
  withr::local_options(
    list(
      shinyOAuth.skip_browser_token = TRUE,
      shinyOAuth.allow_insecure_oidc_loopback = TRUE,
      # This realm issues JWTs. Its DPoP and mTLS tests check token bindings.
      shinyOAuth.access_token_cnf = "jwt",
      shinyOAuth.expose_error_body = FALSE,
      shinyOAuth.timeout = 10
    ),
    .local_envir = .local_envir
  )

  if (is.character(ca_file) && length(ca_file) == 1L && nzchar(ca_file)) {
    withr::local_envvar(
      c(CURL_CA_BUNDLE = ca_file),
      .local_envir = .local_envir
    )
  }
}

local_keycloak_audit_events <- function(.local_envir = parent.frame()) {
  captured <- new.env(parent = emptyenv())
  captured[["events"]] <- list()
  withr::local_options(
    list(shinyOAuth.audit_hook = function(event) {
      captured[["events"]][[length(captured[["events"]]) + 1L]] <- event
    }),
    .local_envir = .local_envir
  )
  captured
}

## Standard skip checks for testServer tests
skip_common <- function() {
  maybe_skip_keycloak()
  testthat::skip_if_not_installed("xml2")
  testthat::skip_if_not_installed("rvest")
}

skip_mtls_common <- function() {
  skip_common()
  maybe_skip_keycloak_https()
}

default_module_args <- function(client, ...) {
  list(
    id = "auth",
    client = client,
    auto_redirect = FALSE,
    indefinite_session = TRUE,
    ...
  )
}
