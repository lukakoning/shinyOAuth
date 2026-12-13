test_that("OAuthProvider rejects jwks_cache with incompatible signatures", {
  base <- "http://localhost"

  provider_with_cache <- function(
    get = function(key, missing = NULL) missing,
    set = function(key, value) invisible(NULL),
    ...
  ) {
    oauth_provider(
      name = "sig-check",
      auth_url = paste0(base, "/auth"),
      token_url = paste0(base, "/token"),
      use_nonce = FALSE,
      id_token_validation = FALSE,
      jwks_cache = list(get = get, set = set, ...)
    )
  }
  expect_error(
    provider_with_cache(get = function(key) NULL),
    "jwks_cache\\$get must accept argument 'missing'"
  )
  expect_error(
    provider_with_cache(set = function(key) NULL),
    "jwks_cache\\$set must accept \\(key, value\\)"
  )
  expect_error(
    provider_with_cache(remove = function() NULL),
    "jwks_cache\\$remove must accept \\(key\\)"
  )
  expect_error(
    provider_with_cache(set_if_absent = function(key, value) TRUE),
    "jwks_cache\\$set_if_absent must accept"
  )
})

test_that("OAuthProvider validator does not probe-call jwks_cache$get", {
  base <- "http://localhost"
  calls <- 0L

  cache <- list(
    get = function(key, missing = NULL) {
      calls <<- calls + 1L
      missing
    },
    set = function(key, value) invisible(NULL)
  )

  prov <- oauth_provider(
    name = "sig-check",
    auth_url = paste0(base, "/auth"),
    token_url = paste0(base, "/token"),
    use_nonce = FALSE,
    id_token_validation = FALSE,
    jwks_cache = cache
  )

  expect_true(S7::S7_inherits(prov, shinyOAuth::OAuthProvider))
  expect_identical(calls, 0L)
})
