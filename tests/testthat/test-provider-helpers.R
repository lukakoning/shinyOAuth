# Tests for provider helper constructors
#
# Verifies that each pre-configured provider constructor produces an
# OAuthProvider with the expected properties. Discovery-based providers
# (Apple, Slack, Keycloak, Okta, Auth0) are tested by mocking the discovery
# call to avoid network access.

make_apple_discovery_doc <- function() {
  jsonlite::toJSON(
    list(
      issuer = "https://appleid.apple.com",
      authorization_endpoint = "https://appleid.apple.com/auth/authorize",
      token_endpoint = "https://appleid.apple.com/auth/token",
      revocation_endpoint = "https://appleid.apple.com/auth/revoke",
      jwks_uri = "https://appleid.apple.com/auth/keys",
      response_types_supported = list("code"),
      subject_types_supported = list("public"),
      response_modes_supported = list("query", "fragment", "form_post"),
      token_endpoint_auth_methods_supported = list("client_secret_post"),
      id_token_signing_alg_values_supported = list("RS256")
    ),
    auto_unbox = TRUE
  )
}

mock_apple_discovery <- function(
  disc_json = make_apple_discovery_doc(),
  .env = parent.frame()
) {
  local_mocked_bindings(
    req_with_retry = function(req, ...) {
      expect_match(
        as.character(req[["url"]]),
        "appleid\\.apple\\.com/.well-known/openid-configuration"
      )

      httr2::response(
        url = as.character(req[["url"]]),
        status = 200,
        headers = list("content-type" = "application/json"),
        body = charToRaw(as.character(disc_json))
      )
    },
    .package = "shinyOAuth",
    .env = .env
  )
}

# ── Non-discovery providers ─────────────────────────────────────────────────

test_that("oauth_provider_github returns valid OAuthProvider with expected defaults", {
  p <- oauth_provider_github()

  expect_true(S7::S7_inherits(p, shinyOAuth::OAuthProvider))
  expect_identical(p@name, "github")
  expect_match(p@auth_url, "github\\.com/login/oauth/authorize")
  expect_match(p@token_url, "github\\.com/login/oauth/access_token")
  expect_match(p@userinfo_url, "api\\.github\\.com/user")
  expect_true(is.na(p@issuer))
  expect_true(is.na(p@introspection_url))
  expect_false(p@use_nonce)
  expect_true(p@use_pkce)
  expect_identical(p@pkce_method, "S256")
  expect_identical(p@token_auth_style, "body")
  expect_true(p@userinfo_required)
  expect_false(p@userinfo_id_token_match)
  expect_false(p@id_token_required)
  expect_false(p@id_token_validation)

  # extra_token_headers should include Accept: application/json (GitHub quirk)
  expect_true("Accept" %in% names(p@extra_token_headers))
  expect_identical(
    unname(p@extra_token_headers[["Accept"]]),
    "application/json"
  )

  # userinfo_id_selector should extract [["id"]] (not [["sub"]])
  fake_ui <- list(id = 12345, login = "octocat")
  expect_identical(p@userinfo_id_selector(fake_ui), "12345")
})

test_that("oauth_provider_github allows custom name", {
  p <- oauth_provider_github(name = "my-github")
  expect_identical(p@name, "my-github")
})

test_that("oauth_provider_apple returns valid OAuthProvider with expected defaults", {
  mock_apple_discovery()

  p <- oauth_provider_apple()

  expect_true(S7::S7_inherits(p, shinyOAuth::OAuthProvider))
  expect_identical(p@name, "apple")
  expect_identical(p@auth_url, "https://appleid.apple.com/auth/authorize")
  expect_identical(p@token_url, "https://appleid.apple.com/auth/token")
  expect_identical(p@revocation_url, "https://appleid.apple.com/auth/revoke")
  expect_true(is.na(p@userinfo_url))
  expect_true(is.na(p@introspection_url))
  expect_identical(p@issuer, "https://appleid.apple.com")
  expect_true(p@use_nonce)
  expect_true(p@use_pkce)
  expect_identical(p@pkce_method, "S256")
  expect_identical(p@token_auth_style, "body")
  expect_identical(
    p@response_modes_supported,
    c("query", "fragment", "form_post")
  )
  expect_identical(p@allowed_algs, "RS256")
  expect_false(p@userinfo_required)
  expect_false(p@userinfo_id_token_match)
  expect_true(p@id_token_required)
  expect_true(p@id_token_validation)
})

test_that("Apple signed ID tokens accept only documented email verification values", {
  mock_apple_discovery()
  local_options(shinyOAuth.skip_id_sig = FALSE)
  provider <- oauth_provider_apple()
  client <- oauth_client(
    provider,
    client_id = "com.example.app",
    client_secret = "secret",
    redirect_uri = "https://app.example/callback",
    response_mode = "form_post",
    scopes = "openid email"
  )
  key <- openssl::read_key(mtls_pem_fixture("client-key.pem"))
  jwk <- jsonlite::fromJSON(
    write_test_jwk(key[["pubkey"]]),
    simplifyVector = FALSE
  )
  jwk[["alg"]] <- "RS256"
  local_mocked_bindings(fetch_jwks = function(...) list(keys = list(jwk)))
  claims <- list(
    iss = provider@issuer,
    aud = client@client_id,
    sub = "apple-user",
    iat = as.numeric(Sys.time()),
    exp = as.numeric(Sys.time()) + 120,
    nonce = "nonce"
  )
  sign <- function(value, signing_key = key) {
    payload <- c(claims, list(email_verified = value))
    jose::jwt_encode_sig(do.call(jose::jwt_claim, payload), key = signing_key)
  }
  for (value in list(TRUE, FALSE, "true", "false")) {
    result <- validate_id_token(client, sign(value), expected_nonce = "nonce")
    expect_identical(
      result[["email_verified"]],
      identical(value, TRUE) || identical(value, "true")
    )
  }
  for (value in list("TRUE", "False", "yes", 1, list("true"))) {
    expect_error(
      validate_id_token(client, sign(value), expected_nonce = "nonce"),
      "JSON Boolean",
      class = "shinyOAuth_id_token_error"
    )
  }
  expect_error(
    validate_id_token(
      client,
      sign("true", openssl::rsa_keygen(2048)),
      expected_nonce = "nonce"
    ),
    class = "shinyOAuth_id_token_error"
  )
  client@provider@issuer <- "https://other.example"
  claims[["iss"]] <- "https://other.example"
  expect_error(
    validate_id_token(client, sign("true"), expected_nonce = "nonce"),
    "JSON Boolean"
  )
})

test_that("oauth_provider_apple allows custom name", {
  mock_apple_discovery()

  p <- oauth_provider_apple(name = "my-apple")
  expect_identical(p@name, "my-apple")
})

test_that("oauth_provider_google returns valid OAuthProvider with expected defaults", {
  p <- oauth_provider_google()

  expect_true(S7::S7_inherits(p, shinyOAuth::OAuthProvider))
  expect_identical(p@name, "google")
  expect_match(p@auth_url, "accounts\\.google\\.com")
  expect_match(p@token_url, "googleapis\\.com/token")
  expect_identical(p@issuer, "https://accounts.google.com")
  expect_true(p@use_nonce)
  expect_true(p@use_pkce)
  expect_identical(p@token_auth_style, "header")
  expect_true(p@userinfo_required)
  expect_true(p@userinfo_id_token_match)
  expect_true(p@id_token_required)
  expect_true(p@id_token_validation)

  # Google has a revocation endpoint
  expect_match(p@revocation_url, "googleapis\\.com/revoke")
})

test_that("oauth_provider_google allows custom name", {
  p <- oauth_provider_google(name = "my-google")
  expect_identical(p@name, "my-google")
})

test_that("oauth_provider_spotify returns valid OAuthProvider with expected defaults", {
  p <- oauth_provider_spotify()

  expect_true(S7::S7_inherits(p, shinyOAuth::OAuthProvider))
  expect_identical(p@name, "spotify")
  expect_match(p@auth_url, "accounts\\.spotify\\.com/authorize")
  expect_match(p@token_url, "accounts\\.spotify\\.com/api/token")
  expect_match(p@userinfo_url, "api\\.spotify\\.com/v1/me")
  expect_true(is.na(p@issuer))
  expect_true(is.na(p@introspection_url))
  expect_false(p@use_nonce)
  expect_true(p@use_pkce)
  expect_identical(p@pkce_method, "S256")
  expect_identical(p@token_auth_style, "header")
  expect_true(p@userinfo_required)
  expect_false(p@userinfo_id_token_match)
  expect_false(p@id_token_required)
  expect_false(p@id_token_validation)

  fake_ui <- list(account_id = "stable-account", id = "mutable-id")
  expect_identical(p@userinfo_id_selector(fake_ui), "stable-account")
  expect_true(is.na(p@userinfo_id_selector(list(id = "old-id"))))
  legacy <- oauth_provider_spotify(allow_legacy_id = TRUE)
  expect_identical(legacy@userinfo_id_selector(fake_ui), "stable-account")
  expect_identical(legacy@userinfo_id_selector(list(id = "old-id")), "old-id")
  expect_true(is.na(legacy@userinfo_id_selector(list(
    account_id = "",
    id = "old"
  ))))
})

test_that("oauth_provider_microsoft with common tenant has correct defaults", {
  p <- oauth_provider_microsoft(tenant = "common")

  expect_true(S7::S7_inherits(p, shinyOAuth::OAuthProvider))
  expect_identical(p@name, "microsoft")
  expect_match(p@auth_url, "login\\.microsoftonline\\.com/common")
  expect_match(p@token_url, "login\\.microsoftonline\\.com/common")
  expect_match(p@userinfo_url, "graph\\.microsoft\\.com")
  expect_identical(
    p@issuer,
    "https://login.microsoftonline.com/common/v2.0"
  )
  expect_true(is.na(p@introspection_url))
  expect_true(p@use_nonce)
  expect_true(p@use_pkce)
  expect_identical(p@token_auth_style, "body")
  expect_identical(p@allowed_algs, c("RS256"))
  expect_true(p@id_token_validation)
  expect_true(p@id_token_required)
  expect_true(p@userinfo_id_token_match)
})

test_that("oauth_provider_microsoft with consumers tenant uses stable issuer", {
  p <- oauth_provider_microsoft(tenant = "consumers")

  expect_match(p@auth_url, "login\\.microsoftonline\\.com/consumers")
  expect_match(p@token_url, "login\\.microsoftonline\\.com/consumers")
  expect_identical(
    p@issuer,
    "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0"
  )
  expect_true(p@use_nonce)
  expect_true(p@id_token_validation)
  expect_true(p@id_token_required)
})

test_that("oauth_provider_microsoft with GUID tenant enables validation", {
  guid <- "12345678-1234-1234-1234-123456789abc"
  p <- oauth_provider_microsoft(tenant = guid)

  expect_match(p@auth_url, guid, fixed = TRUE)
  expect_match(p@token_url, guid, fixed = TRUE)
  expect_match(p@issuer, guid, fixed = TRUE)
  expect_true(p@use_nonce)
  expect_true(p@id_token_validation)
  expect_true(p@id_token_required)
  expect_true(p@userinfo_id_token_match)
})

test_that("Microsoft directory GUID casing uses the canonical issuer and endpoints", {
  guid <- "12345678-9abc-4def-8123-456789abcdef"
  canonical <- oauth_provider_microsoft(
    tenant = guid,
    userinfo_required = FALSE
  )
  for (tenant in c(toupper(guid), "12345678-9aBc-4dEf-8123-456789ABCdef")) {
    provider <- oauth_provider_microsoft(
      tenant = tenant,
      userinfo_required = FALSE
    )
    expect_identical(provider@issuer, canonical@issuer)
    expect_identical(provider@auth_url, canonical@auth_url)
    expect_identical(provider@token_url, canonical@token_url)
    expect_identical(provider@issuer_match, "url")
    expect_true(provider@id_token_validation)
  }
})

test_that("uppercase Microsoft tenant configuration accepts a signed canonical issuer", {
  local_options(shinyOAuth.skip_id_sig = FALSE)
  guid <- "12345678-9abc-4def-8123-456789abcdef"
  provider <- oauth_provider_microsoft(
    tenant = toupper(guid),
    userinfo_required = FALSE
  )
  client <- oauth_client(
    provider,
    "app",
    client_secret = "secret",
    redirect_uri = "https://app.example/callback",
    scopes = "openid"
  )
  key <- openssl::read_key(mtls_pem_fixture("client-key.pem"))
  jwk <- jsonlite::fromJSON(
    write_test_jwk(key[["pubkey"]]),
    simplifyVector = FALSE
  )
  jwk[["alg"]] <- "RS256"
  local_mocked_bindings(fetch_jwks = function(...) list(keys = list(jwk)))
  sign <- function(issuer) {
    jose::jwt_encode_sig(
      jose::jwt_claim(
        iss = issuer,
        aud = "app",
        sub = "user",
        tid = guid,
        nonce = "nonce",
        iat = as.numeric(Sys.time()),
        exp = as.numeric(Sys.time()) + 120
      ),
      key = key
    )
  }
  issuer <- paste0("https://login.microsoftonline.com/", guid, "/v2.0")
  expect_identical(
    validate_id_token(client, sign(issuer), expected_nonce = "nonce")[["iss"]],
    issuer
  )
  for (wrong in c(
    paste0("https://login.microsoftonline.com/", toupper(guid), "/v2.0"),
    "https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000/v2.0"
  )) {
    expect_error(
      validate_id_token(client, sign(wrong), expected_nonce = "nonce"),
      class = "shinyOAuth_id_token_error"
    )
  }
})

test_that("Microsoft tenant inputs cannot silently disable OIDC validation", {
  for (tenant in c("contoso.onmicrosoft.com", "unknown", "Common")) {
    expect_error(
      oauth_provider_microsoft(tenant = tenant),
      "directory GUID",
      class = "shinyOAuth_input_error"
    )
    expect_error(
      oauth_provider_microsoft(tenant = tenant, id_token_validation = TRUE),
      "directory GUID",
      class = "shinyOAuth_input_error"
    )
  }
  for (value in list(NA, "TRUE", 1, logical(), c(TRUE, FALSE))) {
    expect_error(
      oauth_provider_microsoft(id_token_validation = value),
      "single non-missing logical",
      class = "shinyOAuth_input_error"
    )
  }
  provider <- oauth_provider_microsoft(
    tenant = "contoso.onmicrosoft.com",
    id_token_validation = FALSE
  )
  expect_false(provider@id_token_validation)
  expect_false(provider@use_nonce)
})

test_that("oauth_provider_microsoft respects explicit id_token_validation override", {
  # Explicitly disable for GUID tenant
  guid <- "12345678-1234-1234-1234-123456789abc"
  p <- oauth_provider_microsoft(
    tenant = guid,
    id_token_validation = FALSE
  )
  expect_false(p@id_token_validation)
  expect_match(p@issuer, guid, fixed = TRUE)

  # Explicitly disable for tenant-independent aliases should opt back into
  # OAuth + userinfo only.
  p_common <- oauth_provider_microsoft(
    tenant = "common",
    id_token_validation = FALSE
  )
  expect_true(is.na(p_common@issuer))
  expect_false(p_common@id_token_validation)
  expect_false(p_common@id_token_required)
  expect_false(p_common@use_nonce)

  # Explicitly enabling for common should preserve the tenant-independent issuer.
  p_common_oidc <- oauth_provider_microsoft(
    tenant = "common",
    id_token_validation = TRUE
  )
  expect_identical(
    p_common_oidc@issuer,
    "https://login.microsoftonline.com/common/v2.0"
  )
  expect_true(p_common_oidc@use_nonce)
})

test_that("oauth_provider_oidc builds correct endpoint URLs from base_url", {
  p <- oauth_provider_oidc(
    name = "test-oidc",
    base_url = "https://auth.example.com"
  )

  expect_true(S7::S7_inherits(p, shinyOAuth::OAuthProvider))
  expect_identical(p@name, "test-oidc")
  expect_identical(p@auth_url, "https://auth.example.com/authorize")
  expect_identical(p@token_url, "https://auth.example.com/token")
  expect_identical(p@userinfo_url, "https://auth.example.com/userinfo")
  expect_identical(p@introspection_url, "https://auth.example.com/introspect")
  expect_identical(p@issuer, "https://auth.example.com")
  expect_true(p@use_nonce)
  expect_true(p@id_token_validation)
  expect_identical(p@token_auth_style, "header")
  expect_identical(p@allowed_token_types, "Bearer")
})

test_that("oauth_provider_oidc normalizes endpoint joins and preserves its issuer", {
  p <- oauth_provider_oidc(
    name = "test-oidc-trailing-slash",
    base_url = "https://auth.example.com/"
  )

  expect_identical(p@auth_url, "https://auth.example.com/authorize")
  expect_identical(p@token_url, "https://auth.example.com/token")
  expect_identical(p@userinfo_url, "https://auth.example.com/userinfo")
  expect_identical(p@introspection_url, "https://auth.example.com/introspect")
  expect_identical(p@issuer, "https://auth.example.com/")
})

test_that("OIDC endpoint paths stay under the configured host and tenant", {
  for (base in c(
    "https://auth.example.com",
    "https://auth.example.com/tenant"
  )) {
    for (suffix in c("", "/")) {
      for (prefix in c("", "/")) {
        path <- paste0(prefix, "oauth/endpoint")
        p <- oauth_provider_oidc(
          "example",
          paste0(base, suffix),
          path,
          path,
          path,
          path
        )
        expect_identical(p@issuer, paste0(base, suffix))
        for (url in c(
          p@auth_url,
          p@token_url,
          p@userinfo_url,
          p@introspection_url
        )) {
          expect_identical(url, paste0(base, "/oauth/endpoint"))
        }
      }
    }
  }

  base <- "https://auth.example.com/"
  for (suffix in c("?tenant=example", "#fragment")) {
    expect_error(
      oauth_provider_oidc("example", paste0(base, suffix)),
      "base_url",
      class = "shinyOAuth_input_error"
    )
  }
  for (path in list(
    "",
    NA_character_,
    NULL,
    "//other",
    "https://other",
    "?x",
    "a#b",
    "a\\b",
    c("a", "b")
  )) {
    expect_error(
      oauth_provider_oidc("example", base, token_path = path),
      "token_path"
    )
  }
  p <- oauth_provider_oidc(
    "example",
    base,
    userinfo_path = NULL,
    introspection_path = NA_character_
  )
  expect_true(is.na(p@userinfo_url))
  expect_true(is.na(p@introspection_url))
})

test_that("oauth_provider_oidc accepts an issuer separate from the endpoint base", {
  p <- oauth_provider_oidc(
    name = "test-oidc-explicit-issuer",
    base_url = "https://auth.example.com/endpoints/",
    issuer = "https://auth.example.com/issuer/"
  )

  expect_identical(p@auth_url, "https://auth.example.com/endpoints/authorize")
  expect_identical(p@token_url, "https://auth.example.com/endpoints/token")
  expect_identical(
    p@userinfo_url,
    "https://auth.example.com/endpoints/userinfo"
  )
  expect_identical(
    p@introspection_url,
    "https://auth.example.com/endpoints/introspect"
  )
  expect_identical(p@issuer, "https://auth.example.com/issuer/")
})

test_that("manual OIDC providers validate signed tokens with exact issuers", {
  withr::local_options(shinyOAuth.skip_id_sig = FALSE)
  signing_key <- openssl::rsa_keygen(2048)
  jwk <- jsonlite::fromJSON(
    write_test_jwk(signing_key[["pubkey"]]),
    simplifyVector = FALSE
  )
  jwk[["alg"]] <- "RS256"
  local_mocked_bindings(
    fetch_jwks = function(...) list(keys = list(jwk)),
    .package = "shinyOAuth"
  )

  for (provider in list(
    oauth_provider_oidc(
      name = "default-issuer",
      base_url = "https://auth.example.com/",
      id_token_allowed_algs = "RS256"
    ),
    oauth_provider_oidc(
      name = "explicit-issuer",
      base_url = "https://auth.example.com/endpoints/",
      issuer = "https://auth.example.com/issuer/",
      id_token_allowed_algs = "RS256"
    )
  )) {
    client <- oauth_client(
      provider = provider,
      client_id = "test-client",
      client_secret = strrep("s", 32),
      redirect_uri = "http://localhost/callback",
      scopes = "openid"
    )
    now <- as.numeric(Sys.time())
    sign <- function(issuer) {
      jose::jwt_encode_sig(
        jose::jwt_claim(
          iss = issuer,
          aud = client@client_id,
          sub = "test-user",
          nonce = "test-nonce",
          iat = now,
          exp = now + 60
        ),
        key = signing_key
      )
    }
    claims <- validate_id_token(
      client,
      sign(provider@issuer),
      expected_nonce = "test-nonce"
    )
    expect_identical(claims[["iss"]], provider@issuer)
    expect_true(attr(claims, "signature_verified", exact = TRUE))
    expect_error(
      validate_id_token(
        client,
        sign(sub("/+$", "", provider@issuer)),
        expected_nonce = "test-nonce"
      ),
      "Issuer mismatch/invalid"
    )
  }
})

test_that("oauth_provider_oidc allows custom paths", {
  p <- oauth_provider_oidc(
    name = "custom-oidc",
    base_url = "https://auth.example.com",
    auth_path = "/oauth/authorize",
    token_path = "/oauth/token",
    userinfo_path = "/oauth/userinfo",
    introspection_path = "/oauth/introspect"
  )

  expect_identical(p@auth_url, "https://auth.example.com/oauth/authorize")
  expect_identical(p@token_url, "https://auth.example.com/oauth/token")
  expect_identical(p@userinfo_url, "https://auth.example.com/oauth/userinfo")
  expect_identical(
    p@introspection_url,
    "https://auth.example.com/oauth/introspect"
  )
})

test_that("oauth_provider_oidc passes through extra args", {
  p <- oauth_provider_oidc(
    name = "passthru",
    base_url = "https://auth.example.com",
    use_pkce = FALSE,
    use_nonce = FALSE,
    extra_auth_params = list(prompt = "consent")
  )

  expect_false(p@use_pkce)
  expect_false(p@use_nonce)
  expect_identical(p@extra_auth_params, list(prompt = "consent"))
})

test_that("oauth_provider_oidc allows token authentication overrides", {
  p <- oauth_provider_oidc(
    name = "body-auth",
    base_url = "https://auth.example.com",
    token_auth_style = "body"
  )

  expect_identical(p@token_auth_style, "body")
})

# ── Discovery-based providers (mocked) ──────────────────────────────────────

# Minimal OIDC discovery document for mocking
make_discovery_doc <- function(
  issuer,
  auth_endpoint = paste0(issuer, "/authorize"),
  token_endpoint = paste0(issuer, "/token"),
  userinfo_endpoint = paste0(issuer, "/userinfo"),
  introspection_endpoint = paste0(issuer, "/introspect"),
  jwks_uri = paste0(issuer, "/.well-known/jwks.json")
) {
  jsonlite::toJSON(
    list(
      issuer = issuer,
      authorization_endpoint = auth_endpoint,
      token_endpoint = token_endpoint,
      userinfo_endpoint = userinfo_endpoint,
      introspection_endpoint = introspection_endpoint,
      jwks_uri = jwks_uri,
      response_types_supported = list("code"),
      subject_types_supported = list("public"),
      token_endpoint_auth_methods_supported = list(
        "client_secret_basic",
        "client_secret_post"
      ),
      id_token_signing_alg_values_supported = list("RS256", "ES256")
    ),
    auto_unbox = TRUE
  )
}

test_that("oauth_provider_keycloak constructs correct issuer from base_url + realm", {
  issuer <- "http://localhost:8080/realms/myrealm"
  disc_json <- make_discovery_doc(issuer)

  local_mocked_bindings(
    req_with_retry = function(req, ...) {
      httr2::response(
        url = as.character(req[["url"]]),
        status = 200,
        headers = list("content-type" = "application/json"),
        body = charToRaw(as.character(disc_json))
      )
    },
    .package = "shinyOAuth"
  )

  # Allow non-HTTPS for localhost (Keycloak dev)
  withr::local_options(list(
    shinyOAuth.allowed_non_https_hosts = c("localhost"),
    shinyOAuth.allow_insecure_oidc_loopback = TRUE
  ))

  p <- oauth_provider_keycloak(
    base_url = "http://localhost:8080",
    realm = "myrealm"
  )

  expect_true(S7::S7_inherits(p, shinyOAuth::OAuthProvider))
  expect_identical(p@name, "keycloak-myrealm")
  expect_identical(p@issuer, issuer)
  expect_identical(p@token_auth_style, "body")
  expect_true(p@jarm_tolerate_duplicate_top_level_iss)
})

test_that("oauth_provider_keycloak lets callers override duplicate JARM iss tolerance", {
  issuer <- "http://localhost:8080/realms/myrealm"
  disc_json <- make_discovery_doc(issuer)

  local_mocked_bindings(
    req_with_retry = function(req, ...) {
      httr2::response(
        url = as.character(req[["url"]]),
        status = 200,
        headers = list("content-type" = "application/json"),
        body = charToRaw(as.character(disc_json))
      )
    },
    .package = "shinyOAuth"
  )

  withr::local_options(list(
    shinyOAuth.allowed_non_https_hosts = c("localhost"),
    shinyOAuth.allow_insecure_oidc_loopback = TRUE
  ))

  p <- oauth_provider_keycloak(
    base_url = "http://localhost:8080",
    realm = "myrealm",
    jarm_tolerate_duplicate_top_level_iss = FALSE
  )

  expect_false(p@jarm_tolerate_duplicate_top_level_iss)
})

test_that("oauth_provider_okta constructs correct issuer from domain + auth_server", {
  issuer <- "https://dev-123456.okta.com/oauth2/default"
  disc_json <- make_discovery_doc(issuer)

  local_mocked_bindings(
    req_with_retry = function(req, ...) {
      httr2::response(
        url = as.character(req[["url"]]),
        status = 200,
        headers = list("content-type" = "application/json"),
        body = charToRaw(as.character(disc_json))
      )
    },
    .package = "shinyOAuth"
  )

  p <- oauth_provider_okta(
    domain = "dev-123456.okta.com",
    auth_server = "default"
  )

  expect_true(S7::S7_inherits(p, shinyOAuth::OAuthProvider))
  expect_identical(p@name, "okta")
  expect_identical(p@issuer, issuer)
})

test_that("oauth_provider_okta can target the org authorization server", {
  issuer <- "https://dev-123456.okta.com"
  disc_json <- make_discovery_doc(issuer)

  local_mocked_bindings(
    req_with_retry = function(req, ...) {
      httr2::response(
        url = as.character(req[["url"]]),
        status = 200,
        headers = list("content-type" = "application/json"),
        body = charToRaw(as.character(disc_json))
      )
    },
    .package = "shinyOAuth"
  )

  p <- oauth_provider_okta(
    domain = "dev-123456.okta.com",
    auth_server = NULL
  )

  expect_true(S7::S7_inherits(p, shinyOAuth::OAuthProvider))
  expect_identical(p@name, "okta")
  expect_identical(p@issuer, issuer)
})

test_that("oauth_provider_auth0 constructs correct issuer from domain", {
  issuer <- "https://my-domain.auth0.com/"
  disc_json <- make_discovery_doc(issuer)

  local_mocked_bindings(
    req_with_retry = function(req, ...) {
      httr2::response(
        url = as.character(req[["url"]]),
        status = 200,
        headers = list("content-type" = "application/json"),
        body = charToRaw(as.character(disc_json))
      )
    },
    .package = "shinyOAuth"
  )

  p <- oauth_provider_auth0(domain = "my-domain.auth0.com")

  expect_true(S7::S7_inherits(p, shinyOAuth::OAuthProvider))
  expect_identical(p@name, "auth0")
  expect_identical(p@issuer, issuer)
})

test_that("oauth_provider_auth0 rejects a discovered issuer without its trailing slash", {
  issuer <- "https://my-domain.auth0.com"
  disc_json <- make_discovery_doc(issuer)

  local_mocked_bindings(
    req_with_retry = function(req, ...) {
      httr2::response(
        url = as.character(req[["url"]]),
        status = 200,
        headers = list("content-type" = "application/json"),
        body = charToRaw(as.character(disc_json))
      )
    },
    .package = "shinyOAuth"
  )

  expect_error(
    oauth_provider_auth0(domain = "my-domain.auth0.com"),
    class = "shinyOAuth_config_error",
    regexp = "issuer mismatch"
  )
})

test_that("oauth_provider_auth0 includes audience in extra_auth_params", {
  issuer <- "https://my-domain.auth0.com/"
  disc_json <- make_discovery_doc(issuer)

  local_mocked_bindings(
    req_with_retry = function(req, ...) {
      httr2::response(
        url = as.character(req[["url"]]),
        status = 200,
        headers = list("content-type" = "application/json"),
        body = charToRaw(as.character(disc_json))
      )
    },
    .package = "shinyOAuth"
  )

  p <- oauth_provider_auth0(
    domain = "my-domain.auth0.com",
    audience = "https://my-api.example.com"
  )

  expect_identical(
    p@extra_auth_params[["audience"]],
    "https://my-api.example.com"
  )
})

test_that("oauth_provider_slack constructs correct issuer", {
  issuer <- "https://slack.com"
  disc_json <- make_discovery_doc(issuer)

  local_mocked_bindings(
    req_with_retry = function(req, ...) {
      httr2::response(
        url = as.character(req[["url"]]),
        status = 200,
        headers = list("content-type" = "application/json"),
        body = charToRaw(as.character(disc_json))
      )
    },
    .package = "shinyOAuth"
  )

  p <- oauth_provider_slack()

  expect_true(S7::S7_inherits(p, shinyOAuth::OAuthProvider))
  expect_identical(p@name, "slack")
  expect_identical(p@issuer, issuer)
})

# ── Input validation for discovery-based providers ──────────────────────────

test_that("oauth_provider_keycloak rejects empty base_url and realm", {
  expect_error(
    oauth_provider_keycloak(base_url = "", realm = "r"),
    "base_url must be a non-empty string",
    class = "shinyOAuth_input_error"
  )
  expect_error(
    oauth_provider_keycloak(
      base_url = "http://localhost",
      realm = ""
    ),
    "realm must be a non-empty string",
    class = "shinyOAuth_input_error"
  )
})

test_that("oauth_provider_okta rejects empty domain", {
  expect_error(
    oauth_provider_okta(domain = ""),
    "domain must be a non-empty string",
    class = "shinyOAuth_input_error"
  )
})

test_that("oauth_provider_okta rejects empty auth_server", {
  expect_error(
    oauth_provider_okta(domain = "dev-123456.okta.com", auth_server = ""),
    "auth_server must be NULL or a non-empty string",
    class = "shinyOAuth_input_error"
  )
})

test_that("oauth_provider_auth0 rejects empty domain", {
  expect_error(
    oauth_provider_auth0(domain = ""),
    "domain must be a non-empty string",
    class = "shinyOAuth_input_error"
  )
})

test_that("oauth_provider_microsoft rejects empty tenant with typed error", {
  expect_error(
    oauth_provider_microsoft(tenant = ""),
    "tenant must be a non-empty string",
    class = "shinyOAuth_input_error"
  )
})

test_that("Apple revocation sends client credentials in the form unless advertised otherwise", {
  for (basic in c(FALSE, TRUE)) {
    doc <- jsonlite::parse_json(
      make_apple_discovery_doc(),
      simplifyVector = FALSE
    )
    if (basic) {
      doc[["revocation_endpoint_auth_methods_supported"]] <- list(
        "client_secret_basic"
      )
    }
    mock_apple_discovery(jsonlite::toJSON(doc, auto_unbox = TRUE))
    client <- oauth_client(
      oauth_provider_apple(),
      "apple-app",
      "apple-secret",
      "https://app.example/callback",
      scopes = "openid"
    )
    sent <- NULL
    local_mocked_bindings(req_with_retry = function(req, ...) {
      sent <<- req
      httr2::response(status = 200L)
    })
    revoke_token(client, manager_test_token())
    form <- sent[["body"]][["data"]]
    expect_identical(
      "authorization" %in% tolower(names(sent[["headers"]])),
      basic
    )
    if (!basic) {
      expect_identical(as.character(form[["client_id"]]), "apple-app")
      expect_identical(as.character(form[["client_secret"]]), "apple-secret")
    }
  }
})
