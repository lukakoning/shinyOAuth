test_that("provider constructors agree on derived identity checks and explicit overrides", {
  base <- list(
    name = "test",
    auth_url = "https://example.test/auth",
    token_url = "https://example.test/token",
    issuer = "https://example.test",
    userinfo_url = "https://example.test/profile"
  )
  cases <- list(
    oidc = list(),
    oauth = list(issuer = NA_character_),
    issuer_only = list(infer_oidc_from_issuer = FALSE),
    manual_profile = list(userinfo_required = FALSE),
    no_profile = list(userinfo_url = NA_character_),
    validation_only = list(
      infer_oidc_from_issuer = FALSE,
      id_token_validation = TRUE
    ),
    nonce_only = list(
      id_token_validation = FALSE,
      id_token_required = FALSE
    ),
    disabled = list(
      use_nonce = FALSE,
      id_token_validation = FALSE,
      id_token_required = FALSE
    ),
    explicit = list(
      jwks_host_issuer_match = FALSE,
      userinfo_id_token_match = FALSE,
      userinfo_required = TRUE
    )
  )
  for (case in names(cases)) {
    args <- utils::modifyList(base, cases[[case]])
    raw <- do.call(OAuthProvider, args)
    helper <- do.call(oauth_provider, args)
    for (field in c(
      "use_nonce",
      "id_token_required",
      "id_token_validation",
      "jwks_host_issuer_match",
      "userinfo_id_token_match"
    )) {
      expect_identical(
        S7::prop(helper, field),
        S7::prop(raw, field),
        info = paste(case, field)
      )
    }
    # Only the convenience constructor opts into fetching an available profile.
    expect_identical(raw@userinfo_required, identical(case, "explicit"))
    expect_identical(
      helper@userinfo_required,
      !case %in% c("manual_profile", "no_profile")
    )
    expect_identical(
      helper@jwks_host_issuer_match,
      case %in% c("oidc", "manual_profile", "no_profile", "validation_only")
    )
    expect_identical(
      helper@userinfo_id_token_match,
      case %in% c("oidc", "manual_profile", "validation_only", "nonce_only")
    )
  }
})

test_that("provider NULL inputs use inferred defaults and invalid flags stay errors", {
  args <- list(
    name = "test",
    auth_url = "https://example.test/auth",
    token_url = "https://example.test/token",
    issuer = "https://example.test",
    userinfo_url = "https://example.test/profile"
  )
  provider <- do.call(
    oauth_provider,
    c(
      args,
      list(
        use_nonce = NULL,
        id_token_required = NULL,
        id_token_validation = NULL,
        userinfo_required = NULL,
        jwks_host_issuer_match = NULL,
        userinfo_id_token_match = NULL,
        id_token_allowed_algs = NULL
      )
    )
  )
  expect_identical(
    provider@allowed_algs,
    do.call(oauth_provider, args)@allowed_algs
  )
  for (field in c(
    "use_nonce",
    "id_token_required",
    "id_token_validation",
    "userinfo_required",
    "jwks_host_issuer_match",
    "userinfo_id_token_match",
    "infer_oidc_from_issuer"
  )) {
    expect_true(S7::prop(provider, field))
    invalid <- args
    invalid[[field]] <- NA
    expect_error(
      do.call(oauth_provider, invalid),
      field,
      class = "shinyOAuth_input_error"
    )
  }
})

test_that("raw clients with a DPoP key require DPoP access tokens by default", {
  provider <- make_test_provider()
  args <- list(
    provider = provider,
    client_id = "test",
    client_secret = "",
    redirect_uri = "http://localhost:8100",
    scopes = character(),
    state_key = paste(rep("a", 64), collapse = "")
  )
  expect_false(do.call(OAuthClient, args)@dpop_require_access_token)
  args[["dpop_private_key"]] <- openssl::rsa_keygen()
  expect_true(do.call(OAuthClient, args)@dpop_require_access_token)
  expect_error(
    verify_token_type_allowlist(
      do.call(OAuthClient, args),
      list(access_token = "opaque", token_type = "Bearer")
    ),
    class = "shinyOAuth_token_error"
  )
  args[["dpop_require_access_token"]] <- FALSE
  expect_false(do.call(OAuthClient, args)@dpop_require_access_token)
})

test_that("raw OIDC clients reject token sets without an ID token", {
  provider <- OAuthProvider(
    name = "test",
    issuer = "https://example.test",
    auth_url = "https://example.test/auth",
    token_url = "https://example.test/token"
  )
  client <- OAuthClient(
    provider = provider,
    client_id = "test",
    client_secret = "test-secret",
    redirect_uri = "http://localhost:8100",
    scopes = "openid",
    state_key = strrep("a", 64)
  )
  expect_error(
    verify_token_set(
      client,
      list(access_token = "opaque", token_type = "Bearer", expires_in = 3600),
      nonce = "expected"
    ),
    class = "shinyOAuth_id_token_error"
  )
})
