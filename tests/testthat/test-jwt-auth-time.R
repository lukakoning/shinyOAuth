# Tests for auth_time claim validation when max_age is requested
# (OIDC Core §3.1.2.1 / §2)

enc_b64url <- function(x) {
  b <- openssl::base64_encode(charToRaw(x))
  b <- gsub("=+$", "", b)
  chartr("+/", "-_", b)
}

build_jwt <- function(header, claims, sig = "") {
  paste(
    enc_b64url(jsonlite::toJSON(header, auto_unbox = TRUE)),
    enc_b64url(jsonlite::toJSON(claims, auto_unbox = TRUE)),
    sig,
    sep = "."
  )
}

mk_client <- function(extra_auth_params = list()) {
  prov <- shinyOAuth::oauth_provider(
    name = "test",
    auth_url = "https://example.com/auth",
    token_url = "https://example.com/token",
    userinfo_url = NA_character_,
    userinfo_required = FALSE,
    userinfo_id_token_match = FALSE,
    issuer = "https://issuer.example.com",
    id_token_validation = TRUE,
    id_token_required = TRUE,
    id_token_allowed_algs = c("RS256", "ES256"),
    leeway = 5,
    extra_auth_params = extra_auth_params
  )
  shinyOAuth::oauth_client(
    prov,
    client_id = "client-xyz",
    client_secret = "secret",
    redirect_uri = "http://localhost:8100",
    scopes = "openid",
    scope_validation = "none"
  )
}


test_that("oauth_provider validates extra_auth_params$max_age early", {
  bad_values <- list(
    "abc",
    -1,
    c("10", "20")
  )

  for (bad_value in bad_values) {
    expect_error(
      shinyOAuth::oauth_provider(
        name = "test",
        auth_url = "https://example.com/auth",
        token_url = "https://example.com/token",
        issuer = "https://issuer.example.com",
        id_token_validation = TRUE,
        id_token_required = TRUE,
        id_token_allowed_algs = c("RS256", "ES256"),
        extra_auth_params = list(max_age = bad_value)
      ),
      regexp = "extra_auth_params\\$max_age"
    )
  }
})


test_that("prepare_call binds the normalized transmitted max_age to state", {
  client <- mk_client(extra_auth_params = list(max_age = "0"))

  auth_url <- shinyOAuth:::prepare_call(
    client,
    browser_token = valid_browser_token()
  )
  encrypted_state <- parse_query_param(auth_url, "state")
  state <- shinyOAuth:::state_decrypt_gcm(
    encrypted_state,
    key = client@state_key
  )

  expect_identical(parse_query_param(auth_url, "max_age", decode = TRUE), "0")
  expect_equal(state[["max_age"]], 0)
})


test_that("max_age changes provider and callback-policy fingerprints", {
  without_max_age <- mk_client()
  with_max_age <- mk_client(extra_auth_params = list(max_age = 0))

  expect_false(identical(
    shinyOAuth:::provider_fingerprint(without_max_age@provider),
    shinyOAuth:::provider_fingerprint(with_max_age@provider)
  ))
  expect_false(identical(
    shinyOAuth:::state_client_policy_fingerprint(without_max_age),
    shinyOAuth:::state_client_policy_fingerprint(with_max_age)
  ))
})


# --- validate_id_token: auth_time required when max_age is passed ---

test_that("validate_id_token requires auth_time when max_age is passed", {
  client <- mk_client()
  now <- floor(as.numeric(Sys.time()))

  # Valid ID token WITHOUT auth_time
  jwt <- build_jwt(
    list(alg = "none"),
    list(
      iss = "https://issuer.example.com",
      aud = "client-xyz",
      sub = "user-1",
      exp = now + 300,
      iat = now - 1
    )
  )

  withr::with_options(list(shinyOAuth.skip_id_sig = TRUE), {
    # Without max_age: should pass (auth_time not required)
    expect_silent(
      shinyOAuth:::validate_id_token(client, jwt)
    )

    # With max_age: should fail because auth_time is missing
    expect_error(
      shinyOAuth:::validate_id_token(client, jwt, max_age = 300),
      regexp = "auth_time"
    )
  })
})


test_that("validate_id_token accepts valid auth_time within max_age window", {
  client <- mk_client()
  now <- floor(as.numeric(Sys.time()))

  # auth_time 100 seconds ago, max_age 300 seconds => 100 <= 300 + 5 (leeway) => OK

  jwt <- build_jwt(
    list(alg = "none"),
    list(
      iss = "https://issuer.example.com",
      aud = "client-xyz",
      sub = "user-1",
      exp = now + 300,
      iat = now - 1,
      auth_time = now - 100
    )
  )

  withr::with_options(list(shinyOAuth.skip_id_sig = TRUE), {
    expect_silent(
      shinyOAuth:::validate_id_token(client, jwt, max_age = 300)
    )
  })
})


test_that("validate_id_token rejects auth_time exceeding max_age + leeway", {
  client <- mk_client()
  now <- floor(as.numeric(Sys.time()))

  # auth_time 400 seconds ago, max_age 300, leeway 5 => 400 > 305 => reject
  jwt <- build_jwt(
    list(alg = "none"),
    list(
      iss = "https://issuer.example.com",
      aud = "client-xyz",
      sub = "user-1",
      exp = now + 300,
      iat = now - 1,
      auth_time = now - 400
    )
  )

  withr::with_options(list(shinyOAuth.skip_id_sig = TRUE), {
    expect_error(
      shinyOAuth:::validate_id_token(client, jwt, max_age = 300),
      regexp = "auth_time exceeded max_age"
    )
  })
})


test_that("validate_id_token accepts auth_time at exact boundary (max_age + leeway)", {
  client <- mk_client()
  # Keep token creation and validation on the same second, even on slow runners.
  fixed_now <- as.POSIXct(1800000000, origin = "1970-01-01", tz = "UTC")
  local_mocked_bindings(Sys.time = function() fixed_now, .package = "base")
  now <- as.numeric(fixed_now)

  # auth_time exactly max_age + leeway ago => elapsed == max_age + leeway => NOT exceeded
  jwt <- build_jwt(
    list(alg = "none"),
    list(
      iss = "https://issuer.example.com",
      aud = "client-xyz",
      sub = "user-1",
      exp = now + 300,
      iat = now - 1,
      auth_time = now - 305
    )
  )

  withr::with_options(list(shinyOAuth.skip_id_sig = TRUE), {
    expect_silent(
      shinyOAuth:::validate_id_token(client, jwt, max_age = 300)
    )
  })
})


test_that("validate_id_token rejects auth_time one second past boundary", {
  client <- mk_client()
  fixed_now <- as.POSIXct(1800000000, origin = "1970-01-01", tz = "UTC")
  local_mocked_bindings(Sys.time = function() fixed_now, .package = "base")
  now <- as.numeric(fixed_now)

  # auth_time 306 seconds ago, max_age 300, leeway 5 => 306 > 305 => reject
  jwt <- build_jwt(
    list(alg = "none"),
    list(
      iss = "https://issuer.example.com",
      aud = "client-xyz",
      sub = "user-1",
      exp = now + 300,
      iat = now - 1,
      auth_time = now - 306
    )
  )

  withr::with_options(list(shinyOAuth.skip_id_sig = TRUE), {
    expect_error(
      shinyOAuth:::validate_id_token(client, jwt, max_age = 300),
      regexp = "auth_time exceeded max_age"
    )
  })
})


test_that("validate_id_token rejects non-numeric auth_time when max_age is requested", {
  client <- mk_client()
  now <- floor(as.numeric(Sys.time()))

  jwt <- build_jwt(
    list(alg = "none"),
    list(
      iss = "https://issuer.example.com",
      aud = "client-xyz",
      sub = "user-1",
      exp = now + 300,
      iat = now - 1,
      auth_time = "not-a-number"
    )
  )

  withr::with_options(list(shinyOAuth.skip_id_sig = TRUE), {
    expect_error(
      shinyOAuth:::validate_id_token(client, jwt, max_age = 300),
      regexp = "auth_time claim must be a single finite number"
    )
  })
})


test_that("validate_id_token works with max_age = 0 (equivalent to prompt=login)", {
  client <- mk_client()
  now <- floor(as.numeric(Sys.time()))

  # max_age = 0 means authentication must be right now; auth_time 10s ago => reject
  jwt_old <- build_jwt(
    list(alg = "none"),
    list(
      iss = "https://issuer.example.com",
      aud = "client-xyz",
      sub = "user-1",
      exp = now + 300,
      iat = now - 1,
      auth_time = now - 10
    )
  )

  # auth_time within leeway (5s) => accept
  jwt_fresh <- build_jwt(
    list(alg = "none"),
    list(
      iss = "https://issuer.example.com",
      aud = "client-xyz",
      sub = "user-1",
      exp = now + 300,
      iat = now - 1,
      auth_time = now - 3
    )
  )

  withr::with_options(list(shinyOAuth.skip_id_sig = TRUE), {
    expect_error(
      shinyOAuth:::validate_id_token(client, jwt_old, max_age = 0),
      regexp = "auth_time exceeded max_age"
    )
    expect_silent(
      shinyOAuth:::validate_id_token(client, jwt_fresh, max_age = 0)
    )
  })
})


test_that("optional auth_time respects the clock-skew boundary without max_age", {
  client <- mk_client()
  fixed_now <- as.POSIXct(1800000000, origin = "1970-01-01", tz = "UTC")
  local_mocked_bindings(Sys.time = function() fixed_now, .package = "base")
  local_options(shinyOAuth.skip_id_sig = TRUE)
  now <- as.numeric(fixed_now)
  for (offset in c(-99999, -1, 0, 5, 6, 3600)) {
    jwt <- build_jwt(
      list(alg = "none"),
      list(
        iss = client@provider@issuer,
        aud = client@client_id,
        sub = "user-1",
        iat = now - 1,
        exp = now + 300,
        auth_time = now + offset
      )
    )
    if (offset <= client@provider@leeway) {
      expect_silent(validate_id_token(client, jwt, max_age = NULL))
    } else {
      expect_error(
        validate_id_token(client, jwt, max_age = NULL),
        "auth_time is in the future",
        class = "shinyOAuth_id_token_error"
      )
    }
  }
})

test_that("validate_id_token validates optional auth_time without max_age", {
  client <- mk_client()
  now <- floor(as.numeric(Sys.time()))

  # A valid but very old auth_time is accepted because age is not enforced.
  jwt <- build_jwt(
    list(alg = "none"),
    list(
      iss = "https://issuer.example.com",
      aud = "client-xyz",
      sub = "user-1",
      exp = now + 300,
      iat = now - 1,
      auth_time = now - 99999
    )
  )

  withr::with_options(list(shinyOAuth.skip_id_sig = TRUE), {
    expect_silent(
      shinyOAuth:::validate_id_token(client, jwt)
    )

    bad_auth_times <- list(
      "123",
      list(value = 123),
      I(c(123, 124)),
      NULL
    )
    for (bad_auth_time in bad_auth_times) {
      invalid_jwt <- build_jwt(
        list(alg = "none"),
        list(
          iss = "https://issuer.example.com",
          aud = "client-xyz",
          sub = "user-1",
          exp = now + 300,
          iat = now - 1,
          auth_time = bad_auth_time
        )
      )
      expect_error(
        shinyOAuth:::validate_id_token(client, invalid_jwt),
        regexp = "auth_time claim must be a single finite number"
      )
    }
  })
})


# --- verify_token_set: transaction-bound max_age propagation ---

test_that("verify_token_set uses the max_age bound to the transaction", {
  now <- floor(as.numeric(Sys.time()))

  # The callback worker no longer has max_age configured. The transaction's
  # sealed value must still be enforced.
  client <- mk_client()

  # Token set with an ID token where auth_time is too old (400s ago)
  jwt <- build_jwt(
    list(alg = "none"),
    list(
      iss = "https://issuer.example.com",
      aud = "client-xyz",
      sub = "user-1",
      exp = now + 300,
      iat = now - 1,
      auth_time = now - 400
    )
  )

  token_set <- list(
    access_token = "at_123",
    token_type = "Bearer",
    id_token = jwt,
    scope = "openid"
  )

  withr::with_options(list(shinyOAuth.skip_id_sig = TRUE), {
    expect_error(
      shinyOAuth:::verify_token_set(
        client,
        token_set = token_set,
        nonce = NULL,
        is_refresh = FALSE,
        requested_max_age = 300
      ),
      regexp = "auth_time exceeded max_age"
    )
  })
})


test_that("verify_token_set does not pass max_age during refresh", {
  now <- floor(as.numeric(Sys.time()))

  client <- mk_client(extra_auth_params = list(max_age = 300))

  # Original ID token for sub match
  original_jwt <- build_jwt(
    list(alg = "none"),
    list(
      iss = "https://issuer.example.com",
      aud = "client-xyz",
      sub = "user-1",
      exp = now + 300,
      iat = now - 500,
      auth_time = now - 500
    )
  )

  # New ID token with old auth_time; during refresh, max_age should NOT be enforced
  new_jwt <- build_jwt(
    list(alg = "none"),
    list(
      iss = "https://issuer.example.com",
      aud = "client-xyz",
      sub = "user-1",
      exp = now + 300,
      iat = now - 1,
      auth_time = now - 500
    )
  )

  token_set <- list(
    access_token = "at_refresh",
    token_type = "Bearer",
    id_token = new_jwt,
    scope = "openid"
  )

  withr::with_options(list(shinyOAuth.skip_id_sig = TRUE), {
    # Should NOT fail on auth_time during refresh
    expect_silent(
      shinyOAuth:::verify_token_set(
        client,
        token_set = token_set,
        nonce = NULL,
        is_refresh = TRUE,
        original_id_token = original_jwt
      )
    )
  })
})


test_that("verify_token_set accepts token when auth_time is within max_age", {
  now <- floor(as.numeric(Sys.time()))

  client <- mk_client(extra_auth_params = list(max_age = 300))

  jwt <- build_jwt(
    list(alg = "none"),
    list(
      iss = "https://issuer.example.com",
      aud = "client-xyz",
      sub = "user-1",
      exp = now + 300,
      iat = now - 1,
      auth_time = now - 100
    )
  )

  token_set <- list(
    access_token = "at_ok",
    token_type = "Bearer",
    id_token = jwt,
    scope = "openid"
  )

  withr::with_options(list(shinyOAuth.skip_id_sig = TRUE), {
    expect_silent(
      shinyOAuth:::verify_token_set(
        client,
        token_set = token_set,
        nonce = NULL,
        is_refresh = FALSE,
        requested_max_age = 300
      )
    )
  })
})


# --- Future auth_time rejection (CVE-style regression) ---

test_that("validate_id_token rejects auth_time far in the future", {
  client <- mk_client()
  now <- floor(as.numeric(Sys.time()))

  # auth_time 1 hour in the future; max_age = 0 should reject
  jwt <- build_jwt(
    list(alg = "none"),
    list(
      iss = "https://issuer.example.com",
      aud = "client-xyz",
      sub = "user-1",
      exp = now + 300,
      iat = now - 1,
      auth_time = now + 3600
    )
  )

  withr::with_options(list(shinyOAuth.skip_id_sig = TRUE), {
    expect_error(
      shinyOAuth:::validate_id_token(client, jwt, max_age = 0),
      regexp = "auth_time is in the future"
    )
  })
})


test_that("validate_id_token rejects auth_time slightly beyond leeway in the future", {
  client <- mk_client() # leeway = 5
  now <- floor(as.numeric(Sys.time()))

  # auth_time 10s in the future, leeway is 5 => 10 > 5 => reject
  jwt <- build_jwt(
    list(alg = "none"),
    list(
      iss = "https://issuer.example.com",
      aud = "client-xyz",
      sub = "user-1",
      exp = now + 300,
      iat = now - 1,
      auth_time = now + 10
    )
  )

  withr::with_options(list(shinyOAuth.skip_id_sig = TRUE), {
    expect_error(
      shinyOAuth:::validate_id_token(client, jwt, max_age = 300),
      regexp = "auth_time is in the future"
    )
  })
})


test_that("validate_id_token accepts auth_time within leeway in the future", {
  client <- mk_client() # leeway = 5
  now <- floor(as.numeric(Sys.time()))

  # auth_time 3s in the future, leeway is 5 => 3 <= 5 => accept
  jwt <- build_jwt(
    list(alg = "none"),
    list(
      iss = "https://issuer.example.com",
      aud = "client-xyz",
      sub = "user-1",
      exp = now + 300,
      iat = now - 1,
      auth_time = now + 3
    )
  )

  withr::with_options(list(shinyOAuth.skip_id_sig = TRUE), {
    expect_silent(
      shinyOAuth:::validate_id_token(client, jwt, max_age = 300)
    )
  })
})


test_that("verify_token_set rejects ID token missing auth_time when max_age requested", {
  now <- floor(as.numeric(Sys.time()))

  client <- mk_client(extra_auth_params = list(max_age = 300))

  # ID token WITHOUT auth_time claim
  jwt <- build_jwt(
    list(alg = "none"),
    list(
      iss = "https://issuer.example.com",
      aud = "client-xyz",
      sub = "user-1",
      exp = now + 300,
      iat = now - 1
    )
  )

  token_set <- list(
    access_token = "at_missing",
    token_type = "Bearer",
    id_token = jwt,
    scope = "openid"
  )

  withr::with_options(list(shinyOAuth.skip_id_sig = TRUE), {
    expect_error(
      shinyOAuth:::verify_token_set(
        client,
        token_set = token_set,
        nonce = NULL,
        is_refresh = FALSE,
        requested_max_age = 300
      ),
      regexp = "auth_time"
    )
  })
})

test_that("max_age needs OIDC and is decimal in browser forms", {
  provider <- make_test_provider()
  expect_error(
    {
      provider@extra_auth_params <- list(max_age = 60)
    },
    "max_age requires an OpenID Connect provider"
  )
  client <- mk_client(list(max_age = 100000))
  client@authorization_method <- "POST"
  request <- prepare_authorization_request(client, valid_browser_token())
  age <- Filter(
    function(x) identical(x[["name"]], "max_age"),
    request[["fields"]]
  )
  expect_identical(age[[1]][["value"]], "100000")
})
