test_that("OAuthClient rejects state_store with incompatible signatures", {
  prov <- oauth_provider(
    name = "sig-check",
    auth_url = "http://localhost/auth",
    token_url = "http://localhost/token",
    use_nonce = FALSE,
    id_token_validation = FALSE
  )

  client_with_store <- function(
    get = function(key, missing = NULL) missing,
    set = function(key, value) invisible(NULL),
    remove = function(key) invisible(NULL),
    take = NULL
  ) {
    oauth_client(
      provider = prov,
      client_id = "x",
      client_secret = "y",
      redirect_uri = "http://localhost/redirect",
      state_store = list(get = get, set = set, remove = remove, take = take),
      state_entropy = 32,
      state_key = random_urlsafe(64)
    )
  }
  expect_error(
    client_with_store(get = function(key) NULL),
    "state_store\\$get must accept argument 'missing'"
  )
  expect_error(
    client_with_store(set = function(key) NULL),
    "state_store\\$set must accept \\(key, value\\)"
  )
  expect_error(
    client_with_store(remove = function() NULL),
    "state_store\\$remove must accept \\(key\\)"
  )
  expect_error(
    client_with_store(take = function(key) NULL),
    "state_store\\$take must accept argument 'missing'"
  )
  expect_silent(client_with_store(
    get = function(...) stop("unexpected cache read"),
    set = function(...) stop("unexpected cache write"),
    remove = function(id) stop("unexpected cache removal"),
    take = function(...) stop("unexpected cache consumption")
  ))
})
