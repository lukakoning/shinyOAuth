test_that("NA optional fields yield clean validator errors", {
  prov_base <- list(
    name = "ex",
    auth_url = "https://example.com/auth",
    token_url = "https://example.com/token",
    userinfo_url = "https://example.com/userinfo",
    issuer = "https://example.com"
  )

  # token_auth_style = NA -> targeted error (not base NA if)
  expect_error(
    do.call(
      oauth_provider,
      c(prov_base, list(token_auth_style = NA_character_))
    ),
    regexp = paste(
      "token_auth_style must be one of 'header', 'body',",
      "'public',",
      "'tls_client_auth', 'self_signed_tls_client_auth',",
      "'client_secret_jwt', or 'private_key_jwt'",
      "\\('none' is accepted as an alias for 'public'\\)"
    )
  )

  # jwks_pin_mode = NA -> targeted error
  expect_error(
    do.call(oauth_provider, c(prov_base, list(jwks_pin_mode = NA_character_))),
    regexp = "jwks_pin_mode must be 'any' or 'all'"
  )

  # pkce_method = NA -> no error; normalizes to S256
  prov <- do.call(
    oauth_provider,
    c(prov_base, list(pkce_method = NA_character_))
  )
  expect_true(S7::S7_inherits(prov, shinyOAuth::OAuthProvider))
  expect_identical(prov@pkce_method, "S256")
})

test_that("client validation reports the earliest configuration problem", {
  client <- make_test_client()
  expect_error(
    S7::props(client) <- list(
      jarm_signed_response_alg = "",
      request_object_audience = "",
      state_entropy = 1
    ),
    "jarm_signed_response_alg must be non-empty"
  )
  expect_error(
    S7::props(client) <- list(
      request_object_audience = "",
      request_object_encryption_kid = ""
    ),
    "request_object_audience must be non-empty"
  )
})

test_that("provider algorithm diagnostics identify the first invalid field", {
  provider <- make_test_provider()
  expect_error(
    S7::props(provider) <- list(
      request_object_encryption_enc_values_supported = NA_character_,
      dpop_signing_alg_values_supported = ""
    ),
    "request_object_encryption_enc_values_supported must contain only non-empty strings"
  )
  expect_error(
    S7::props(provider) <- list(
      jarm_signing_alg_values_supported = character(),
      jarm_encryption_enc_values_supported = c("A128CBC-HS256", "")
    ),
    "jarm_encryption_enc_values_supported must contain only non-empty strings"
  )
})
