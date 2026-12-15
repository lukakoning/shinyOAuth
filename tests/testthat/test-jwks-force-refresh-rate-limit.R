test_that("Unknown kid triggers at most one forced JWKS refresh per interval", {
  skip_if_not_installed("jose")

  now <- as.numeric(Sys.time())
  base <- "http://localhost"

  # Generate an RSA key pair and a public JWK that will be returned by the mocked JWKS fetch.
  rsa <- openssl::rsa_keygen(bits = 2048)
  priv_jwk_json <- write_test_jwk(rsa)
  priv_jwk <- jsonlite::fromJSON(priv_jwk_json, simplifyVector = TRUE)
  pub_jwk <- list(
    kty = priv_jwk[["kty"]],
    n = priv_jwk[["n"]],
    e = priv_jwk[["e"]]
  )
  pub_jwk[["kid"]] <- "rsa-1"

  # Configure provider/client with an in-memory jwks_cache so the rate-limit state persists
  # across repeated validations.
  prov <- oauth_provider(
    name = "local",
    auth_url = paste0(base, "/auth"),
    token_url = paste0(base, "/token"),
    issuer = base,
    id_token_allowed_algs = c("RS256"),
    jwks_cache = cachem::cache_mem(max_age = 60)
  )
  cli <- oauth_client(
    provider = prov,
    client_id = "c1",
    client_secret = "ignore",
    redirect_uri = paste0(base, "/cb")
  )

  # Create a token whose header kid does not exist in the (mocked) JWKS.
  id_token <- jose::jwt_encode_sig(
    jose::jwt_claim(
      iss = base,
      aud = "c1",
      sub = "u",
      exp = now + 120,
      iat = now - 1
    ),
    key = rsa,
    header = list(alg = "RS256", kid = "unknown-kid-1", typ = "JWT")
  )

  force_refresh_true <- 0L
  total_fetches <- 0L

  with_mocked_bindings(
    fetch_jwks = function(
      issuer,
      jwks_cache,
      force_refresh = FALSE,
      pins = NULL,
      pin_mode = c("any", "all"),
      provider = NULL
    ) {
      total_fetches <<- total_fetches + 1L
      if (isTRUE(force_refresh)) {
        force_refresh_true <<- force_refresh_true + 1L
      }
      list(keys = list(pub_jwk))
    },
    .package = "shinyOAuth",
    {
      # First call: allowed to force-refresh once, then errors with no matching kid.
      expect_error(
        shinyOAuth:::validate_id_token(cli, id_token),
        class = "shinyOAuth_id_token_error",
        regexp = "No JWKS key matches kid"
      )

      # Second call immediately: forced refresh should be rate-limited.
      expect_error(
        shinyOAuth:::validate_id_token(cli, id_token),
        class = "shinyOAuth_id_token_error",
        regexp = "rate-limited"
      )
    }
  )

  expect_identical(force_refresh_true, 1L)
  expect_gte(total_fetches, 3L)
})

test_that("ID token verification refreshes rotated key material with the same kid", {
  skip_if_not_installed("jose")

  old_key <- openssl::rsa_keygen(bits = 2048)
  new_key <- openssl::rsa_keygen(bits = 2048)
  as_public_jwk <- function(key) {
    jwk <- jsonlite::fromJSON(write_test_jwk(key), simplifyVector = TRUE)
    list(kty = jwk[["kty"]], n = jwk[["n"]], e = jwk[["e"]], kid = "stable-kid")
  }
  stale_jwks <- list(keys = list(as_public_jwk(old_key)))
  fresh_jwks <- list(keys = list(as_public_jwk(new_key)))
  now <- as.numeric(Sys.time())
  issuer <- "https://issuer.example.test"
  provider <- oauth_provider(
    name = "rotating",
    auth_url = paste0(issuer, "/authorize"),
    token_url = paste0(issuer, "/token"),
    issuer = issuer,
    id_token_allowed_algs = "RS256",
    jwks_cache = cachem::cache_mem(max_age = 3600)
  )
  client <- oauth_client(
    provider = provider,
    client_id = "client-1",
    client_secret = "unused",
    redirect_uri = "https://client.example.test/callback"
  )
  id_token <- jose::jwt_encode_sig(
    jose::jwt_claim(
      iss = issuer,
      aud = "client-1",
      sub = "user-1",
      exp = now + 120,
      iat = now - 1
    ),
    key = new_key,
    header = list(alg = "RS256", kid = "stable-kid", typ = "JWT")
  )
  fetches <- 0L

  with_mocked_bindings(
    fetch_jwks = function(..., force_refresh = FALSE) {
      fetches <<- fetches + 1L
      if (isTRUE(force_refresh)) fresh_jwks else stale_jwks
    },
    jwks_force_refresh_allowed = function(...) TRUE,
    .package = "shinyOAuth",
    {
      payload <- shinyOAuth:::validate_id_token(client, id_token)
      expect_identical(payload[["sub"]], "user-1")
    }
  )

  expect_identical(fetches, 2L)
})

test_that("RSA to EC rotations refresh absent and retained kid candidates once", {
  old_key <- openssl::rsa_keygen()
  new_key <- openssl::ec_keygen("P-256")
  public <- function(key) {
    jwk <- jsonlite::fromJSON(write_test_jwk(key[["pubkey"]]))
    jwk[["kid"]] <- "stable"
    jwk
  }
  forced <- 0L
  local_mocked_bindings(
    fetch_jwks = function(..., force_refresh = FALSE) {
      if (force_refresh) {
        forced <<- forced + 1L
      }
      list(keys = list(public(if (force_refresh) new_key else old_key)))
    },
    .package = "shinyOAuth"
  )
  for (kind in c("id_token", "jarm", "userinfo")) {
    for (kid in list(NULL, "stable")) {
      prov <- oauth_provider(
        name = "rotation",
        issuer = "https://example.com",
        auth_url = "https://example.com/auth",
        token_url = "https://example.com/token",
        id_token_allowed_algs = c("RS256", "ES256"),
        jwks_cache = cachem::cache_mem()
      )
      cli <- oauth_client(
        provider = prov,
        client_id = "client",
        client_secret = "secret",
        redirect_uri = "http://localhost:8100"
      )
      header <- list(alg = "ES256")
      if (!is.null(kid)) {
        header[["kid"]] <- kid
      }
      jwt <- jose::jwt_encode_sig(
        jose::jwt_claim(
          iss = prov@issuer,
          aud = "client",
          sub = "user",
          iat = as.numeric(Sys.time()),
          exp = as.numeric(Sys.time()) + 120
        ),
        key = new_key,
        header = header
      )
      verify <- function() {
        switch(
          kind,
          id_token = shinyOAuth:::validate_id_token(cli, jwt),
          jarm = shinyOAuth:::verify_jarm_signature(cli, jwt, "ES256", kid),
          userinfo = shinyOAuth:::decode_userinfo_jwt(
            httr2::response(
              status_code = 200L,
              body = charToRaw(jwt)
            ),
            cli
          )
        )
      }
      before <- forced
      expect_no_error(verify())
      expect_identical(forced, before + 1L)
      expect_error(verify())
      expect_identical(forced, before + 1L)
    }
  }
})

test_that("shared JWKS refresh throttling uses an atomic claim", {
  claimed <- FALSE
  get_calls <- 0L
  set_calls <- 0L
  seen_ttl <- NULL
  cache <- list(
    get = function(key, missing = NULL) {
      get_calls <<- get_calls + 1L
      missing
    },
    set = function(key, value) {
      set_calls <<- set_calls + 1L
      invisible(NULL)
    },
    set_if_absent = function(key, value, ttl = NULL) {
      seen_ttl <<- ttl
      if (claimed) {
        return(FALSE)
      }
      claimed <<- TRUE
      TRUE
    }
  )

  allowed <- function() {
    shinyOAuth:::jwks_force_refresh_allowed(
      issuer = "https://issuer.example.com",
      jwks_cache = cache,
      min_interval = 30,
      now = 100
    )
  }

  expect_true(allowed())
  expect_false(allowed())
  expect_identical(seen_ttl, 30)
  expect_identical(get_calls, 0L)
  expect_identical(set_calls, 0L)
})

test_that("shared JWKS refresh throttling fails closed without atomic claim", {
  cache <- list(
    get = function(...) stop("non-atomic get must not be used"),
    set = function(...) stop("non-atomic set must not be used")
  )

  expect_false(shinyOAuth:::jwks_force_refresh_allowed(
    issuer = "https://issuer.example.com",
    jwks_cache = cache,
    min_interval = 30,
    now = 100
  ))
})

test_that("a refreshed key set is filtered again before verification", {
  filtered <- character()
  refreshed <- 0L
  local_mocked_bindings(
    select_candidate_jwks = function(jwks, ...) jwks,
    verify_jwt_with_jwks = function(jwt, keys, alg) {
      if ("replacement" %in% keys) "verified"
    }
  )
  result <- verify_jwt_with_rotation(
    "jwt",
    "RS256",
    "id",
    "old",
    character(),
    filter_keys = function(keys) {
      filtered <<- c(filtered, keys)
      setdiff(keys, "replacement")
    },
    refresh = function() {
      refreshed <<- refreshed + 1L
      "replacement"
    },
    unknown_kid = function(limited) fail("The key identifier was present")
  )
  expect_identical(filtered, c("old", "replacement"))
  expect_identical(refreshed, 1L)
  expect_null(result[["verified"]])
  expect_identical(result[["candidates"]], 0L)
})
