oauth_metadata <- function(issuer = "https://issuer.example.com/tenant/") {
  list(
    issuer = issuer,
    authorization_endpoint = paste0(issuer, "auth"),
    token_endpoint = paste0(issuer, "token"),
    response_types_supported = list("code"),
    code_challenge_methods_supported = list("S256")
  )
}

test_that("OAuth discovery uses RFC 8414 paths and preserves the exact issuer", {
  metadata <- oauth_metadata()
  requested <- NULL
  local_mocked_bindings(
    .discover_fetch_response = function(req, issuer) {
      requested <<- req[["url"]]
      list()
    },
    .discover_parse_json = function(resp) metadata,
    .package = "shinyOAuth"
  )
  inputs <- c(
    "https://issuer.example.com",
    "https://issuer.example.com/",
    "https://issuer.example.com/tenant/",
    "https://issuer.example.com/a%2Fb//c/",
    "https://issuer.example.com:8443/tenant/"
  )
  paths <- c("", "", "/tenant", "/a%2Fb//c", "/tenant")
  origins <- c(
    rep("https://issuer.example.com", 4L),
    "https://issuer.example.com:8443"
  )
  for (i in seq_along(inputs)) {
    metadata <- oauth_metadata(inputs[[i]])
    provider <- oauth_provider_oauth_discover(inputs[[i]])
    expect_identical(
      requested,
      paste0(
        origins[[i]],
        "/.well-known/oauth-authorization-server",
        paths[[i]]
      )
    )
    expect_identical(provider@issuer, inputs[[i]])
    for (field in c(
      "infer_oidc_from_issuer",
      "use_nonce",
      "id_token_required",
      "id_token_validation",
      "userinfo_required",
      "userinfo_id_token_match"
    )) {
      expect_false(S7::prop(provider, field))
    }
    expect_identical(
      oauth_client(
        provider,
        "client",
        client_secret = "secret",
        redirect_uri = "https://app.example.com/callback",
        scopes = "accounts"
      )@scopes,
      "accounts"
    )
  }
  metadata <- oauth_metadata("https://issuer.example.com/tenant")
  expect_error(
    oauth_provider_oauth_discover("https://issuer.example.com/tenant/"),
    class = "shinyOAuth_config_error"
  )
})

test_that("OAuth discovery requires usable code metadata and exact issuer matching", {
  metadata <- oauth_metadata()
  local_mocked_bindings(
    .discover_fetch_response = function(req, issuer) list(),
    .discover_parse_json = function(resp) metadata,
    .package = "shinyOAuth"
  )
  base <- metadata
  for (field in c(
    "issuer",
    "authorization_endpoint",
    "token_endpoint",
    "response_types_supported"
  )) {
    metadata <- base
    metadata[[field]] <- NULL
    expect_error(
      oauth_provider_oauth_discover(base[["issuer"]]),
      class = "shinyOAuth_parse_error"
    )
  }
  for (value in list("code", list(), list("token"), list("code", 1))) {
    metadata <- base
    metadata[["response_types_supported"]] <- value
    expect_error(
      oauth_provider_oauth_discover(base[["issuer"]]),
      class = "shinyOAuth_parse_error"
    )
  }
  metadata <- base
  metadata[["issuer"]] <- "https://issuer.example.com/other/"
  expect_error(
    oauth_provider_oauth_discover(base[["issuer"]]),
    class = "shinyOAuth_config_error"
  )
  for (field in c(
    "issuer_match",
    "infer_oidc_from_issuer",
    "id_token_validation",
    "userinfo_required",
    ".oauth_only"
  )) {
    args <- list(issuer = base[["issuer"]])
    args[[field]] <- FALSE
    expect_error(
      do.call(oauth_provider_oauth_discover, args),
      class = "shinyOAuth_input_error"
    )
  }
  expect_error(
    oauth_provider_oidc_discover(base[["issuer"]], .oauth_only = TRUE),
    class = "shinyOAuth_input_error"
  )
})

test_that("OAuth discovery retains endpoint, JWT client auth and PAR checks", {
  metadata <- oauth_metadata()
  local_mocked_bindings(
    .discover_fetch_response = function(req, issuer) list(),
    .discover_parse_json = function(resp) metadata,
    .package = "shinyOAuth"
  )
  base <- metadata
  metadata[["token_endpoint_auth_methods_supported"]] <- list("private_key_jwt")
  provider <- oauth_provider_oauth_discover(
    base[["issuer"]],
    token_auth_style = "private_key_jwt"
  )
  signing_key <- openssl::ec_keygen("P-256")
  expect_error(
    oauth_client(
      provider = provider,
      client_id = "client",
      redirect_uri = "https://app.example.com/callback",
      client_assertion_private_key = signing_key
    ),
    "token_endpoint_auth_signing_alg_values_supported"
  )
  metadata[["token_endpoint_auth_signing_alg_values_supported"]] <- list(
    "ES256"
  )
  provider <- oauth_provider_oauth_discover(
    base[["issuer"]],
    token_auth_style = "private_key_jwt"
  )
  expect_s7_class(
    oauth_client(
      provider = provider,
      client_id = "client",
      redirect_uri = "https://app.example.com/callback",
      client_assertion_private_key = signing_key
    ),
    OAuthClient
  )
  metadata[["pushed_authorization_request_endpoint"]] <- paste0(
    base[["issuer"]],
    "par"
  )
  metadata[["require_pushed_authorization_requests"]] <- TRUE
  metadata[["dpop_signing_alg_values_supported"]] <- list("ES256")
  provider <- oauth_provider_oauth_discover(
    base[["issuer"]],
    token_auth_style = "private_key_jwt",
    allowed_token_types = "DPoP"
  )
  expect_identical(provider@token_auth_style, "private_key_jwt")
  expect_true(provider@par_required)
  expect_identical(provider@dpop_signing_alg_values_supported, "ES256")
  expect_identical(provider@allowed_token_types, "DPoP")
  metadata[["token_endpoint_auth_signing_alg_values_supported"]] <- list("none")
  expect_error(
    oauth_provider_oauth_discover(base[["issuer"]]),
    class = "shinyOAuth_parse_error"
  )
  metadata[["token_endpoint_auth_signing_alg_values_supported"]] <- list(
    "ES256"
  )
  metadata[["pushed_authorization_request_endpoint"]] <- NULL
  expect_error(
    oauth_provider_oauth_discover(base[["issuer"]]),
    class = "shinyOAuth_parse_error"
  )
  for (field in c("authorization_endpoint", "token_endpoint", "jwks_uri")) {
    metadata <- base
    metadata[[field]] <- "http://issuer.example.com/insecure"
    expect_error(
      oauth_provider_oauth_discover(base[["issuer"]]),
      class = "shinyOAuth_error"
    )
  }
  for (value in list(NULL, character(), c("a", "b"), 42)) {
    metadata <- base
    metadata["jwks_uri"] <- list(value)
    expect_error(
      oauth_provider_oauth_discover(base[["issuer"]]),
      class = "shinyOAuth_parse_error"
    )
  }
  local_options(shinyOAuth.allow_insecure_http = FALSE)
  expect_error(
    oauth_provider_oauth_discover("http://issuer.example.com"),
    class = "shinyOAuth_input_error"
  )
  expect_error(
    oauth_provider_oauth_discover("https://issuer.example.com?query=value"),
    class = "shinyOAuth_input_error"
  )
  expect_error(
    oauth_provider_oauth_discover("https://issuer.example.com#fragment"),
    class = "shinyOAuth_input_error"
  )
  expect_error(
    oauth_provider_oauth_discover(
      "https://private-user:private-password@issuer.example.com"
    ),
    class = "shinyOAuth_input_error"
  )
})

test_that("discovery flags missing OAuth PKCE evidence and incompatible code grants", {
  doc <- oauth_metadata()
  doc[["token_endpoint_auth_methods_supported"]] <- list("none")
  doc[["code_challenge_methods_supported"]] <- NULL
  doc[["jwks_uri"]] <- paste0(doc[["issuer"]], "keys")
  doc[["subject_types_supported"]] <- list("public")
  doc[["id_token_signing_alg_values_supported"]] <- list("RS256")
  local_mocked_bindings(
    .discover_fetch_response = function(...) list(),
    .discover_parse_json = function(...) doc
  )
  expect_warning(
    provider <- oauth_provider_oauth_discover(doc[["issuer"]]),
    class = "shinyOAuth_pkce_not_advertised"
  )
  expect_identical(provider@pkce_method, "S256")
  expect_true(provider@use_pkce)
  expect_silent(oauth_provider_oauth_discover(
    doc[["issuer"]],
    pkce_method = "S256"
  ))
  expect_silent(oauth_provider_oidc_discover(doc[["issuer"]]))
  doc[["grant_types_supported"]] <- list("client_credentials")
  for (discover in list(
    oauth_provider_oauth_discover,
    oauth_provider_oidc_discover
  )) {
    expect_error(discover(doc[["issuer"]]), "must include authorization_code")
  }
})

test_that("OAuth discovery accepts either spelling of the algorithm policy", {
  metadata <- oauth_metadata()
  local_mocked_bindings(
    .discover_fetch_response = function(req, issuer) list(),
    .discover_parse_json = function(resp) metadata,
    .package = "shinyOAuth"
  )
  issuer <- metadata[["issuer"]]
  current <- oauth_provider_oauth_discover(
    issuer,
    id_token_allowed_algs = "RS256"
  )
  legacy <- oauth_provider_oauth_discover(issuer, allowed_algs = "RS256")
  expect_identical(current@allowed_algs, "RS256")
  expect_identical(legacy@allowed_algs, current@allowed_algs)
  expect_error(
    oauth_provider_oauth_discover(
      issuer,
      id_token_allowed_algs = "RS256",
      allowed_algs = "ES256"
    ),
    class = "shinyOAuth_input_error"
  )
})

test_that("OAuth endpoint overrides preserve unrelated discovery capabilities", {
  metadata <- oauth_metadata()
  metadata[["userinfo_endpoint"]] <- "https://issuer.example.com/profile"
  metadata[["response_modes_supported"]] <- list("query", "form_post")
  metadata[["dpop_signing_alg_values_supported"]] <- list("ES256")
  local_mocked_bindings(
    .discover_fetch_response = function(req, issuer) list(),
    .discover_parse_json = function(resp) metadata,
    .package = "shinyOAuth"
  )

  provider <- oauth_provider_oauth_discover(
    metadata[["issuer"]],
    token_url = "https://issuer.example.com/custom-token",
    response_modes_supported = "query"
  )
  expect_identical(
    provider@token_url,
    "https://issuer.example.com/custom-token"
  )
  expect_identical(provider@auth_url, metadata[["authorization_endpoint"]])
  expect_identical(provider@response_modes_supported, "query")
  expect_identical(provider@dpop_signing_alg_values_supported, "ES256")
  expect_identical(provider@userinfo_url, metadata[["userinfo_endpoint"]])
  expect_false(provider@userinfo_required)
  expect_false(provider@infer_oidc_from_issuer)
  expect_false(provider@id_token_required)
})

test_that("discovery defaults distinguish absent flags from false and malformed values", {
  metadata <- oauth_metadata()
  local_mocked_bindings(
    .discover_fetch_response = function(req, issuer) list(),
    .discover_parse_json = function(resp) metadata,
    .package = "shinyOAuth"
  )
  issuer <- metadata[["issuer"]]
  provider <- oauth_provider_oauth_discover(issuer)
  expect_true(provider@request_uri_parameter_supported)
  expect_false(provider@request_parameter_supported)

  metadata[["request_uri_parameter_supported"]] <- FALSE
  expect_false(
    oauth_provider_oauth_discover(issuer)@request_uri_parameter_supported
  )
  for (field in c(
    "request_uri_parameter_supported",
    "require_pushed_authorization_requests"
  )) {
    metadata[[field]] <- "false"
    expect_error(
      oauth_provider_oauth_discover(issuer),
      field,
      class = "shinyOAuth_parse_error"
    )
    metadata[[field]] <- NULL
  }
})
