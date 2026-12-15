# Regression test: userinfo must be fetched AFTER ID token validation
# This ensures cryptographic validation occurs before making external calls
# or exposing PII via the userinfo endpoint.

#' Create a nonce-enabled client for UserInfo login tests
#'
#' Each client gets fresh login state and a fresh key cache.
#'
#' @param id_token_validation Whether the provider explicitly requires ID token
#'   validation.
#' @param userinfo_id_token_match Whether to explicitly require matching
#'   subjects.
#' @return An OAuth client.
#' @keywords internal
#' @noRd
userinfo_login_client <- function(
  id_token_validation = TRUE,
  userinfo_id_token_match = FALSE
) {
  prov <- oauth_provider(
    name = "test",
    auth_url = "https://test.example.com/auth",
    token_url = "https://test.example.com/token",
    userinfo_url = "https://test.example.com/userinfo",
    issuer = "https://test.example.com",
    use_nonce = TRUE,
    use_pkce = TRUE,
    pkce_method = "S256",
    userinfo_required = TRUE,
    id_token_required = TRUE,
    id_token_validation = id_token_validation,
    userinfo_id_token_match = userinfo_id_token_match,
    token_auth_style = "body",
    jwks_cache = cachem::cache_mem(max_age = 60),
    id_token_allowed_algs = c("RS256"),
    allowed_token_types = c("Bearer")
  )

  oauth_client(
    provider = prov,
    client_id = "test-client",
    client_secret = "",
    redirect_uri = "http://localhost:8100",
    scopes = c("openid", "profile"),
    state_store = cachem::cache_mem(max_age = 600),
    state_key = paste0(
      "0123456789abcdefghijklmnopqrstuvwxyz",
      "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    )
  )
}

#' Create a client for UserInfo subject checks during token verification
#'
#' Require matching subjects independently of the browser nonce.
#'
#' @return An OAuth client.
#' @keywords internal
#' @noRd
userinfo_subject_client <- function() {
  prov <- oauth_provider(
    name = "test",
    auth_url = "https://test.example.com/auth",
    token_url = "https://test.example.com/token",
    userinfo_url = "https://test.example.com/userinfo",
    issuer = "https://test.example.com",
    use_nonce = FALSE,
    use_pkce = FALSE,
    userinfo_required = TRUE,
    id_token_required = FALSE,
    id_token_validation = TRUE,
    userinfo_id_token_match = TRUE,
    token_auth_style = "body",
    allowed_token_types = c("Bearer"),
    jwks_cache = cachem::cache_mem(max_age = 60)
  )

  oauth_client(
    provider = prov,
    client_id = "test-client",
    client_secret = "secret",
    redirect_uri = "http://localhost:8100",
    scopes = c("openid"),
    scope_validation = "none"
  )
}

test_that("login retrieves UserInfo after validating the ID token", {
  id_token <- build_dummy_jwt(list(
    sub = "user123",
    iss = "https://test.example.com"
  ))

  cli <- userinfo_login_client()

  tok <- valid_browser_token()
  url <- shinyOAuth:::prepare_call(cli, browser_token = tok)
  enc <- parse_query_param(url, "state")

  # Track call order
  call_order <- character()

  result <- with_mocked_bindings(
    swap_code_for_token_set = function(client, code, code_verifier, ...) {
      list(
        access_token = "test-access-token",
        token_type = "Bearer",
        expires_in = 3600,
        id_token = id_token,
        scope = "openid profile"
      )
    },
    validate_id_token = function(
      client,
      id_token,
      expected_nonce = NULL,
      expected_sub = NULL,
      expected_access_token = NULL,
      max_age = NULL
    ) {
      call_order <<- c(call_order, "validate_id_token")
      mock_verified_id_token(client, id_token)
    },
    get_userinfo = function(...) {
      call_order <<- c(call_order, "get_userinfo")
      list(sub = "user123", name = "Test User")
    },
    .package = "shinyOAuth",
    {
      shinyOAuth:::handle_callback(
        cli,
        code = "auth-code",
        state = enc,
        browser_token = tok
      )
    }
  )

  # Verify both functions were called

  expect_true("validate_id_token" %in% call_order)
  expect_true("get_userinfo" %in% call_order)

  validate_pos <- which(call_order == "validate_id_token")[1]
  userinfo_pos <- which(call_order == "get_userinfo")[1]
  expect_lt(
    validate_pos,
    userinfo_pos,
    label = "validate_id_token must be called before get_userinfo"
  )
})

test_that("handle_callback binds userinfo to a nonce-validated id_token even when the flag is FALSE", {
  id_token <- build_dummy_jwt(list(
    sub = "user123",
    iss = "https://test.example.com"
  ))

  cli <- userinfo_login_client(id_token_validation = FALSE)

  tok <- valid_browser_token()
  url <- shinyOAuth:::prepare_call(cli, browser_token = tok)
  enc <- parse_query_param(url, "state")
  match_called <- FALSE

  with_mocked_bindings(
    swap_code_for_token_set = function(client, code, code_verifier, ...) {
      list(
        access_token = "test-access-token",
        token_type = "Bearer",
        expires_in = 3600,
        id_token = id_token,
        scope = "openid profile"
      )
    },
    validate_id_token = mock_verified_id_token,
    get_userinfo = function(...) {
      list(sub = "user123", name = "Test User")
    },
    verify_userinfo_id_token_subject_match = function(
      client,
      userinfo,
      id_token
    ) {
      match_called <<- TRUE
      invisible(TRUE)
    },
    .package = "shinyOAuth",
    {
      shinyOAuth:::handle_callback(
        cli,
        code = "auth-code",
        state = enc,
        browser_token = tok
      )
    }
  )

  expect_true(
    match_called,
    label = paste(
      "validated ID token + userinfo must still be bound even when",
      "userinfo_id_token_match = FALSE"
    )
  )
})

test_that("oauth_provider accepts and infers nonce-driven userinfo subject binding", {
  explicit <- oauth_provider(
    name = "test",
    auth_url = "https://test.example.com/auth",
    token_url = "https://test.example.com/token",
    userinfo_url = "https://test.example.com/userinfo",
    issuer = "https://test.example.com",
    use_nonce = TRUE,
    use_pkce = TRUE,
    userinfo_required = TRUE,
    id_token_validation = FALSE,
    userinfo_id_token_match = TRUE,
    token_auth_style = "body"
  )

  inferred <- oauth_provider(
    name = "test",
    auth_url = "https://test.example.com/auth",
    token_url = "https://test.example.com/token",
    userinfo_url = "https://test.example.com/userinfo",
    issuer = "https://test.example.com",
    use_nonce = TRUE,
    use_pkce = TRUE,
    userinfo_required = TRUE,
    id_token_validation = FALSE,
    token_auth_style = "body"
  )

  expect_true(explicit@userinfo_id_token_match)
  expect_true(inferred@userinfo_id_token_match)
  expect_false(explicit@id_token_validation)
  expect_false(inferred@id_token_validation)
})

test_that("login skips UserInfo when ID token validation fails", {
  # Ensure that if ID token validation fails, we never reach the userinfo call
  cli <- userinfo_login_client()

  tok <- valid_browser_token()
  url <- shinyOAuth:::prepare_call(cli, browser_token = tok)
  enc <- parse_query_param(url, "state")
  id_token <- build_dummy_jwt(list(
    sub = "user123",
    iss = "https://test.example.com"
  ))

  userinfo_called <- FALSE

  expect_error(
    with_mocked_bindings(
      swap_code_for_token_set = function(client, code, code_verifier, ...) {
        list(
          access_token = "test-access-token",
          token_type = "Bearer",
          expires_in = 3600,
          id_token = id_token,
          scope = "openid profile"
        )
      },
      validate_id_token = function(
        client,
        id_token,
        expected_nonce = NULL,
        expected_sub = NULL,
        expected_access_token = NULL,
        max_age = NULL
      ) {
        shinyOAuth:::err_id_token("Simulated ID token validation failure")
      },
      get_userinfo = function(...) {
        userinfo_called <<- TRUE
        list(sub = "user123")
      },
      .package = "shinyOAuth",
      {
        shinyOAuth:::handle_callback(
          cli,
          code = "auth-code",
          state = enc,
          browser_token = tok
        )
      }
    ),
    class = "shinyOAuth_id_token_error"
  )

  # userinfo should NOT have been called because ID token validation failed first

  expect_false(
    userinfo_called,
    label = "get_userinfo must not be called when ID token validation fails"
  )
})

# Tests for verify_token_set behavior with userinfo/id_token subject match -----
# These lock in the behavior that verify_token_set:
# - Does NOT perform userinfo/id_token match during initial login (is_refresh = FALSE)
#   because handle_callback now does it explicitly after fetching userinfo
# - Only performs the match during refresh when BOTH userinfo and id_token are present

test_that("verify_token_set: initial login does not call userinfo match (no userinfo yet)", {
  # During initial login, verify_token_set is called BEFORE userinfo is fetched,
  # so it should NOT attempt to validate the userinfo/id_token subject match.
  # That check is now done by handle_callback after fetching userinfo.

  # Generate an ID token for validation
  key <- openssl::rsa_keygen(2048)
  now <- as.integer(Sys.time())
  claims <- jose::jwt_claim(
    iss = "https://test.example.com",
    aud = "test-client",
    sub = "user123",
    iat = now - 10,
    exp = now + 3600
  )
  id_token <- jose::jwt_encode_sig(claims, key)

  cli <- userinfo_subject_client()

  # Token set WITH id_token but WITHOUT userinfo (simulating state when verify_token_set is called)
  token_set <- list(
    access_token = "test-access-token",
    token_type = "Bearer",
    expires_in = 3600,
    id_token = id_token,
    userinfo = NULL, # Not yet fetched
    scope = "openid"
  )

  match_called <- FALSE

  # Mock validate_id_token to avoid JWKS fetch, and verify match is not called
  result <- with_mocked_bindings(
    validate_id_token = mock_verified_id_token,
    verify_userinfo_id_token_subject_match = function(
      client,
      userinfo,
      id_token
    ) {
      match_called <<- TRUE
      stop("Should not be called during initial login")
    },
    .package = "shinyOAuth",
    {
      shinyOAuth:::verify_token_set(
        cli,
        token_set = token_set,
        nonce = NULL,
        is_refresh = FALSE # Initial login
      )
    }
  )

  expect_false(
    match_called,
    label = "verify_userinfo_id_token_subject_match must not be called during initial login"
  )
  expect_type(result, "list")
})

test_that("verify_token_set: refresh with both userinfo and id_token calls match", {
  # During refresh, if BOTH userinfo and id_token are present, the match should run

  # Generate valid ID tokens for the test
  key <- openssl::rsa_keygen(2048)
  now <- as.integer(Sys.time())
  claims <- jose::jwt_claim(
    iss = "https://test.example.com",
    aud = "test-client",
    sub = "user123",
    iat = now - 10,
    exp = now + 3600
  )
  id_token <- jose::jwt_encode_sig(claims, key)
  original_id_token <- id_token # Same token for original

  cli <- userinfo_subject_client()

  # Token set WITH both userinfo and id_token
  token_set <- list(
    access_token = "test-access-token",
    token_type = "Bearer",
    expires_in = 3600,
    id_token = id_token,
    userinfo = list(sub = "user123", name = "Test User"),
    scope = "openid"
  )

  match_called <- FALSE

  result <- with_mocked_bindings(
    validate_id_token = mock_verified_id_token,
    verify_userinfo_id_token_subject_match = function(
      client,
      userinfo,
      id_token
    ) {
      match_called <<- TRUE
      invisible(TRUE)
    },
    .package = "shinyOAuth",
    {
      shinyOAuth:::verify_token_set(
        cli,
        token_set = token_set,
        nonce = NULL,
        is_refresh = TRUE,
        original_id_token = original_id_token # Required for OIDC 12.2 check
      )
    }
  )

  expect_true(
    match_called,
    label = "verify_userinfo_id_token_subject_match must be called during refresh when both present"
  )
})

test_that("verify_token_set: refresh without userinfo skips match", {
  # During refresh, if userinfo is missing, skip the match check

  key <- openssl::rsa_keygen(2048)
  now <- as.integer(Sys.time())
  claims <- jose::jwt_claim(
    iss = "https://test.example.com",
    aud = "test-client",
    sub = "user123",
    iat = now - 10,
    exp = now + 3600
  )
  id_token <- jose::jwt_encode_sig(claims, key)
  original_id_token <- id_token

  cli <- userinfo_subject_client()

  # Token set with id_token but NO userinfo
  token_set <- list(
    access_token = "test-access-token",
    token_type = "Bearer",
    expires_in = 3600,
    id_token = id_token,
    userinfo = NULL, # Missing
    scope = "openid"
  )

  match_called <- FALSE

  result <- with_mocked_bindings(
    validate_id_token = mock_verified_id_token,
    verify_userinfo_id_token_subject_match = function(
      client,
      userinfo,
      id_token
    ) {
      match_called <<- TRUE
      stop("Should not be called when userinfo is missing")
    },
    .package = "shinyOAuth",
    {
      shinyOAuth:::verify_token_set(
        cli,
        token_set = token_set,
        nonce = NULL,
        is_refresh = TRUE,
        original_id_token = original_id_token
      )
    }
  )

  expect_false(
    match_called,
    label = "verify_userinfo_id_token_subject_match must not be called when userinfo missing"
  )
})

test_that("verify_token_set: refresh without id_token fails closed when policy requires binding", {
  # During refresh, if userinfo is present but no validated ID token baseline is
  # available, userinfo_id_token_match = TRUE must fail closed.

  cli <- userinfo_subject_client()

  # Token set with userinfo but NO id_token
  token_set <- list(
    access_token = "test-access-token",
    token_type = "Bearer",
    expires_in = 3600,
    id_token = NULL, # Missing - OIDC 12.2 allows this during refresh
    userinfo = list(sub = "user123", name = "Test User"),
    scope = "openid"
  )

  expect_error(
    shinyOAuth:::verify_token_set(
      cli,
      token_set = token_set,
      nonce = NULL,
      is_refresh = TRUE
      # No original_id_token needed since there's no validated baseline
    ),
    class = "shinyOAuth_userinfo_error",
    regexp = "validated ID token"
  )
})

# Test that handle_callback DOES perform userinfo/id_token match after fetching userinfo

test_that("handle_callback: userinfo/id_token match IS performed after userinfo fetch", {
  cli <- userinfo_login_client(userinfo_id_token_match = TRUE)

  tok <- valid_browser_token()
  url <- shinyOAuth:::prepare_call(cli, browser_token = tok)
  enc <- parse_query_param(url, "state")
  id_token <- build_dummy_jwt(list(
    sub = "user123",
    iss = "https://test.example.com"
  ))

  match_called <- FALSE
  match_args <- list()

  result <- with_mocked_bindings(
    swap_code_for_token_set = function(client, code, code_verifier, ...) {
      list(
        access_token = "test-access-token",
        token_type = "Bearer",
        expires_in = 3600,
        id_token = id_token,
        scope = "openid profile"
      )
    },
    validate_id_token = mock_verified_id_token,
    get_userinfo = function(...) {
      list(sub = "user123", name = "Test User")
    },
    verify_userinfo_id_token_subject_match = function(
      client,
      userinfo,
      id_token
    ) {
      match_called <<- TRUE
      match_args <<- list(userinfo = userinfo, id_token = id_token)
      invisible(NULL)
    },
    .package = "shinyOAuth",
    {
      shinyOAuth:::handle_callback(
        cli,
        code = "auth-code",
        state = enc,
        browser_token = tok
      )
    }
  )

  # The match MUST have been called
  expect_true(
    match_called,
    label = "verify_userinfo_id_token_subject_match must be called during handle_callback"
  )

  # Verify it was called with the correct arguments
  expect_equal(
    match_args[["userinfo"]],
    list(sub = "user123", name = "Test User")
  )
  expect_equal(match_args[["id_token"]], id_token)
})

test_that("handle_callback: userinfo/id_token mismatch aborts login", {
  # When userinfo_id_token_match = TRUE and subjects don't match,
  # handle_callback must abort with the appropriate error.

  cli <- userinfo_login_client(userinfo_id_token_match = TRUE)

  tok <- valid_browser_token()
  url <- shinyOAuth:::prepare_call(cli, browser_token = tok)
  enc <- parse_query_param(url, "state")
  id_token <- build_dummy_jwt(list(
    sub = "user123",
    iss = "https://test.example.com"
  ))

  # Let the real verify_userinfo_id_token_subject_match run - it should detect mismatch

  expect_error(
    with_mocked_bindings(
      swap_code_for_token_set = function(client, code, code_verifier, ...) {
        list(
          access_token = "test-access-token",
          token_type = "Bearer",
          expires_in = 3600,
          id_token = id_token,
          scope = "openid profile"
        )
      },
      validate_id_token = mock_verified_id_token,
      get_userinfo = function(...) {
        # Userinfo says sub = "different-user" - MISMATCH!
        list(sub = "different-user", name = "Imposter")
      },
      .package = "shinyOAuth",
      {
        shinyOAuth:::handle_callback(
          cli,
          code = "auth-code",
          state = enc,
          browser_token = tok
        )
      }
    ),
    class = "shinyOAuth_userinfo_error"
  )
})
