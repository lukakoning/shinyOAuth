withr::local_options(
  shinyOAuth.allow_insecure_oidc_loopback = TRUE,
  .local_envir = environment()
)

test_that("only HTTP 200 supplies a new discovery document", {
  issuer <- "https://issuer.example"
  doc <- list(
    issuer = issuer,
    authorization_endpoint = paste0(issuer, "/auth"),
    token_endpoint = paste0(issuer, "/token"),
    jwks_uri = paste0(issuer, "/keys"),
    response_types_supported = list("code"),
    subject_types_supported = list("public"),
    id_token_signing_alg_values_supported = list("RS256"),
    code_challenge_methods_supported = list("S256")
  )
  local_mocked_bindings(req_with_retry = function(req, ...) {
    calls <<- calls + 1L
    httr2::response(
      url = req[["url"]],
      status_code = if (calls > 1L && fallback) 200L else status,
      headers = list("content-type" = "application/json"),
      body = charToRaw(jsonlite::toJSON(doc, auto_unbox = TRUE))
    )
  })
  fallback <- FALSE
  for (status in c(200L, 202L, 206L)) {
    for (discover in list(
      oauth_provider_oidc_discover,
      oauth_provider_oauth_discover,
      fetch_authorization_server_metadata
    )) {
      calls <- 0L
      if (status == 200L) {
        expect_no_error(discover(issuer))
      } else {
        expect_error(discover(issuer), class = "shinyOAuth_http_error")
      }
    }
  }
  fallback <- TRUE
  calls <- 0L
  result <- fetch_authorization_server_metadata(issuer)
  expect_identical(result[["document"]][["jwks_uri"]], doc[["jwks_uri"]])
  expect_identical(calls, 2L)
})

test_that("discovery allows loopback HTTP with development opt-in", {
  skip_if_not_installed("webfakes")
  skip_on_cran() # webfakes subprocess can timeout on slow CRAN machines
  app <- webfakes::new_app()

  app[["get"]]("/.well-known/openid-configuration", function(req, res) {
    # issuer host for this test is 127.0.0.1 (no need to match port; validation uses hostname)
    issuer_url <- paste0("http://", req[["get_header"]]("host"))
    res[["set_status"]](200)[["set_type"]]("application/json")[["send"]](
      jsonlite::toJSON(
        list(
          issuer = issuer_url,
          authorization_endpoint = "https://127.0.0.1/auth",
          token_endpoint = "http://127.0.0.1/token",
          jwks_uri = "https://127.0.0.1/jwks",
          response_types_supported = list("code"),
          subject_types_supported = list("public"),
          id_token_signing_alg_values_supported = list("RS256")
        ),
        auto_unbox = TRUE
      )
    )
  })

  srv <- webfakes::local_app_process(app)
  issuer <- sub("/$", "", srv[["url"]]())

  prov <- NULL
  expect_no_error({
    prov <- oauth_provider_oidc_discover(issuer = issuer)
  })
  expect_true(S7::S7_inherits(prov, shinyOAuth::OAuthProvider))
  expect_true(grepl("^http://127.0.0.1/token", prov@token_url))

  # Relative endpoint should be rejected
  app2 <- webfakes::new_app()
  app2[["get"]]("/.well-known/openid-configuration", function(req, res) {
    issuer_url <- paste0("http://", req[["get_header"]]("host"))
    res[["set_status"]](200)[["set_type"]]("application/json")[["send"]](
      jsonlite::toJSON(
        list(
          issuer = issuer_url,
          authorization_endpoint = "token", # relative -> invalid
          token_endpoint = "token",
          jwks_uri = "https://127.0.0.1/jwks",
          response_types_supported = list("code"),
          subject_types_supported = list("public"),
          id_token_signing_alg_values_supported = list("RS256")
        ),
        auto_unbox = TRUE
      )
    )
  })
  srv2 <- webfakes::local_app_process(app2)
  issuer2 <- sub("/$", "", srv2[["url"]]())
  expect_error(
    oauth_provider_oidc_discover(issuer = issuer2),
    class = "shinyOAuth_config_error"
  )

  # Secure endpoints on another host are valid distributed-provider metadata.
  app3 <- webfakes::new_app()
  app3[["get"]]("/.well-known/openid-configuration", function(req, res) {
    issuer_url <- paste0("http://", req[["get_header"]]("host"))
    res[["set_status"]](200)[["set_type"]]("application/json")[["send"]](
      jsonlite::toJSON(
        list(
          issuer = issuer_url,
          authorization_endpoint = "https://127.0.0.1/auth",
          token_endpoint = "https://tokens.example.com/token",
          jwks_uri = "https://127.0.0.1/jwks",
          response_types_supported = list("code"),
          subject_types_supported = list("public"),
          id_token_signing_alg_values_supported = list("RS256")
        ),
        auto_unbox = TRUE
      )
    )
  })
  srv3 <- webfakes::local_app_process(app3)
  issuer3 <- sub("/$", "", srv3[["url"]]())
  distributed_provider <- oauth_provider_oidc_discover(issuer = issuer3)
  expect_identical(
    distributed_provider@token_url,
    "https://tokens.example.com/token"
  )
})

test_that("discovery accepts standard endpoints on distinct secure hosts", {
  local_mocked_bindings(
    .discover_fetch_response = function(req, issuer) {
      structure(list(), class = "mock_discovery_response")
    },
    .discover_parse_json = function(resp) {
      list(
        issuer = "https://issuer.example.com",
        authorization_endpoint = "https://login.example.net/authorize",
        token_endpoint = "https://tokens.example.org/token",
        userinfo_endpoint = "https://profile.example.net/userinfo",
        introspection_endpoint = "https://tokens.example.org/introspect",
        revocation_endpoint = "https://tokens.example.org/revoke",
        pushed_authorization_request_endpoint = "https://par.example.net/par",
        jwks_uri = "https://issuer.example.com/jwks",
        response_types_supported = list("code"),
        subject_types_supported = list("public"),
        id_token_signing_alg_values_supported = list("RS256")
      )
    },
    .package = "shinyOAuth"
  )

  provider <- oauth_provider_oidc_discover(
    issuer = "https://issuer.example.com"
  )

  expect_identical(
    unname(c(
      provider@auth_url,
      provider@token_url,
      provider@userinfo_url,
      provider@introspection_url,
      provider@revocation_url,
      provider@par_url
    )),
    c(
      "https://login.example.net/authorize",
      "https://tokens.example.org/token",
      "https://profile.example.net/userinfo",
      "https://tokens.example.org/introspect",
      "https://tokens.example.org/revoke",
      "https://par.example.net/par"
    )
  )
})

test_that("explicit allowed_hosts still restricts discovered endpoints", {
  local_mocked_bindings(
    .discover_fetch_response = function(req, issuer) {
      structure(list(), class = "mock_discovery_response")
    },
    .discover_parse_json = function(resp) {
      list(
        issuer = "https://issuer.example.com",
        authorization_endpoint = "https://login.example.net/authorize",
        token_endpoint = "https://tokens.example.org/token",
        jwks_uri = "https://issuer.example.com/jwks",
        response_types_supported = list("code"),
        subject_types_supported = list("public"),
        id_token_signing_alg_values_supported = list("RS256")
      )
    },
    .package = "shinyOAuth"
  )
  withr::local_options(list(
    shinyOAuth.allowed_hosts = c(
      "issuer.example.com",
      "login.example.net"
    )
  ))

  expect_error(
    oauth_provider_oidc_discover(issuer = "https://issuer.example.com"),
    class = "shinyOAuth_config_error",
    regexp = "Endpoint host or scheme not allowed"
  )
})

test_that("discovery enforces JWKS host pinning early", {
  skip_if_not_installed("webfakes")
  skip_on_cran() # webfakes subprocess can timeout on slow CRAN machines
  app <- webfakes::new_app()
  app[["get"]]("/.well-known/openid-configuration", function(req, res) {
    issuer_url <- paste0("http://", req[["get_header"]]("host"))
    res[["set_status"]](200)[["set_type"]]("application/json")[["send"]](
      jsonlite::toJSON(
        list(
          issuer = issuer_url,
          authorization_endpoint = "https://127.0.0.1/auth",
          token_endpoint = "https://127.0.0.1/token",
          jwks_uri = "https://evil.example.com/jwks.json",
          response_types_supported = list("code"),
          subject_types_supported = list("public"),
          id_token_signing_alg_values_supported = list("RS256")
        ),
        auto_unbox = TRUE
      )
    )
  })
  srv <- webfakes::local_app_process(app)
  issuer <- sub("/$", "", srv[["url"]]())

  expect_error(
    oauth_provider_oidc_discover(
      issuer = issuer,
      jwks_host_issuer_match = TRUE
    ),
    class = "shinyOAuth_config_error"
  )
})

test_that("discovery rejects JWKS issuer subdomains by default", {
  local_mocked_bindings(
    .discover_fetch_response = function(req, issuer) {
      structure(list(), class = "mock_discovery_response")
    },
    .discover_parse_json = function(resp) {
      list(
        issuer = "https://issuer.example.com",
        authorization_endpoint = "https://issuer.example.com/auth",
        token_endpoint = "https://issuer.example.com/token",
        jwks_uri = "https://sub.issuer.example.com/jwks.json",
        response_types_supported = list("code"),
        subject_types_supported = list("public"),
        id_token_signing_alg_values_supported = list("RS256")
      )
    },
    .package = "shinyOAuth"
  )

  expect_error(
    oauth_provider_oidc_discover(
      issuer = "https://issuer.example.com",
      jwks_host_issuer_match = TRUE
    ),
    class = "shinyOAuth_config_error"
  )
})

test_that("discovery rejects non-compliant jwks_uri before JWKS fetch", {
  local_mocked_bindings(
    .discover_fetch_response = function(req, issuer) {
      structure(list(), class = "mock_discovery_response")
    },
    .discover_parse_json = function(resp) {
      list(
        issuer = "https://issuer.example.com",
        authorization_endpoint = "https://issuer.example.com/auth",
        token_endpoint = "https://issuer.example.com/token",
        jwks_uri = "http://issuer.example.com/jwks.json",
        response_types_supported = list("code"),
        subject_types_supported = list("public"),
        id_token_signing_alg_values_supported = list("RS256")
      )
    },
    .package = "shinyOAuth"
  )

  expect_error(
    oauth_provider_oidc_discover(
      issuer = "https://issuer.example.com",
      jwks_host_issuer_match = TRUE
    ),
    class = "shinyOAuth_config_error"
  )
})

test_that("discovery honors jwks_host_allow_only during early JWKS checks", {
  local_mocked_bindings(
    .discover_fetch_response = function(req, issuer) {
      structure(list(), class = "mock_discovery_response")
    },
    .discover_parse_json = function(resp) {
      list(
        issuer = "https://issuer.example.com",
        authorization_endpoint = "https://issuer.example.com/auth",
        token_endpoint = "https://issuer.example.com/token",
        jwks_uri = "https://keys.example.com/jwks.json",
        response_types_supported = list("code"),
        subject_types_supported = list("public"),
        id_token_signing_alg_values_supported = list("RS256")
      )
    },
    .package = "shinyOAuth"
  )

  prov <- oauth_provider_oidc_discover(
    issuer = "https://issuer.example.com",
    jwks_host_issuer_match = TRUE,
    jwks_host_allow_only = "keys.example.com"
  )

  expect_identical(prov@jwks_host_allow_only, "keys.example.com")
  expect_identical(prov@jwks_host_issuer_match, TRUE)
})

test_that("discovery always requires jwks_uri", {
  skip_if_not_installed("webfakes")
  skip_on_cran() # webfakes subprocess can timeout on slow CRAN machines
  app <- webfakes::new_app()
  app[["get"]]("/.well-known/openid-configuration", function(req, res) {
    issuer_url <- paste0("http://", req[["get_header"]]("host"))
    res[["set_status"]](200)[["set_type"]]("application/json")[["send"]](
      jsonlite::toJSON(
        list(
          issuer = issuer_url,
          authorization_endpoint = "https://127.0.0.1/auth",
          token_endpoint = "https://127.0.0.1/token",
          response_types_supported = list("code"),
          subject_types_supported = list("public"),
          id_token_signing_alg_values_supported = list("RS256")
        ),
        auto_unbox = TRUE
      )
    )
  })

  srv <- webfakes::local_app_process(app)
  issuer <- sub("/$", "", srv[["url"]]())

  expect_error(
    oauth_provider_oidc_discover(issuer = issuer),
    class = "shinyOAuth_parse_error",
    regexp = "jwks_uri"
  )

  expect_error(
    oauth_provider_oidc_discover(
      issuer = issuer,
      id_token_validation = FALSE,
      use_nonce = FALSE,
      userinfo_signed_jwt_required = FALSE
    ),
    class = "shinyOAuth_parse_error",
    regexp = "jwks_uri"
  )
})

test_that("allowed_hosts option allows cross-host endpoints", {
  skip_if_not_installed("webfakes")
  skip_on_cran() # webfakes subprocess can timeout on slow CRAN machines
  app <- webfakes::new_app()
  app[["get"]]("/.well-known/openid-configuration", function(req, res) {
    issuer_url <- paste0("http://", req[["get_header"]]("host"))
    res[["set_status"]](200)[["set_type"]]("application/json")[["send"]](
      jsonlite::toJSON(
        list(
          issuer = issuer_url,
          authorization_endpoint = "https://api.example.com/auth",
          token_endpoint = "https://api.example.com/token",
          jwks_uri = "https://api.example.com/jwks",
          response_types_supported = list("code"),
          subject_types_supported = list("public"),
          id_token_signing_alg_values_supported = list("RS256")
        ),
        auto_unbox = TRUE
      )
    )
  })
  srv <- webfakes::local_app_process(app)
  issuer <- sub("/$", "", srv[["url"]]())

  withr::local_options(list(
    shinyOAuth.allowed_hosts = c("127.0.0.1", "api.example.com")
  ))
  prov <- oauth_provider_oidc_discover(
    issuer = issuer,
    jwks_host_allow_only = "api.example.com"
  )
  expect_true(S7::S7_inherits(prov, shinyOAuth::OAuthProvider))
  expect_true(grepl("^https://api.example.com/token", prov@token_url))
})

test_that("discovery allows separate-host mTLS aliases by default", {
  local_mocked_bindings(
    .discover_fetch_response = function(req, issuer) {
      structure(list(), class = "mock_discovery_response")
    },
    .discover_parse_json = function(resp) {
      list(
        issuer = "https://issuer.example.com",
        authorization_endpoint = "https://issuer.example.com/auth",
        token_endpoint = "https://issuer.example.com/token",
        jwks_uri = "https://issuer.example.com/jwks",
        response_types_supported = list("code"),
        subject_types_supported = list("public"),
        id_token_signing_alg_values_supported = list("RS256"),
        token_endpoint_auth_methods_supported = list("tls_client_auth"),
        mtls_endpoint_aliases = list(
          token_endpoint = "https://mtls.example.com/token",
          introspection_endpoint = "https://mtls.example.com/introspect",
          revocation_endpoint = "https://mtls.example.com/revoke"
        )
      )
    },
    .package = "shinyOAuth"
  )

  prov <- oauth_provider_oidc_discover(
    issuer = "https://issuer.example.com",
    token_auth_style = "tls_client_auth"
  )

  expect_identical(
    prov@mtls_endpoint_aliases[["token_endpoint"]],
    "https://mtls.example.com/token"
  )
  expect_identical(
    prov@mtls_endpoint_aliases[["introspection_endpoint"]],
    "https://mtls.example.com/introspect"
  )
  expect_identical(
    prov@mtls_endpoint_aliases[["revocation_endpoint"]],
    "https://mtls.example.com/revoke"
  )
})

test_that("discovery allows separate-host mTLS aliases when allowed_hosts permits them", {
  local_mocked_bindings(
    .discover_fetch_response = function(req, issuer) {
      structure(list(), class = "mock_discovery_response")
    },
    .discover_parse_json = function(resp) {
      list(
        issuer = "https://issuer.example.com",
        authorization_endpoint = "https://issuer.example.com/auth",
        token_endpoint = "https://issuer.example.com/token",
        jwks_uri = "https://issuer.example.com/jwks",
        response_types_supported = list("code"),
        subject_types_supported = list("public"),
        id_token_signing_alg_values_supported = list("RS256"),
        token_endpoint_auth_methods_supported = list("tls_client_auth"),
        mtls_endpoint_aliases = list(
          token_endpoint = "https://mtls.example.com/token",
          introspection_endpoint = "https://mtls.example.com/introspect",
          revocation_endpoint = "https://mtls.example.com/revoke"
        )
      )
    },
    .package = "shinyOAuth"
  )
  withr::local_options(list(
    shinyOAuth.allowed_hosts = c("issuer.example.com", "mtls.example.com")
  ))

  prov <- oauth_provider_oidc_discover(
    issuer = "https://issuer.example.com",
    token_auth_style = "tls_client_auth"
  )

  expect_identical(
    prov@mtls_endpoint_aliases[["token_endpoint"]],
    "https://mtls.example.com/token"
  )
  expect_identical(
    prov@mtls_endpoint_aliases[["introspection_endpoint"]],
    "https://mtls.example.com/introspect"
  )
  expect_identical(
    prov@mtls_endpoint_aliases[["revocation_endpoint"]],
    "https://mtls.example.com/revoke"
  )
})

test_that("an untrusted mTLS alias only blocks clients that use it", {
  local_mocked_bindings(
    .discover_fetch_response = function(req, issuer) {
      structure(list(), class = "mock_discovery_response")
    },
    .discover_parse_json = function(resp) {
      list(
        issuer = "https://issuer.example.com",
        authorization_endpoint = "https://issuer.example.com/auth",
        token_endpoint = "https://issuer.example.com/token",
        jwks_uri = "https://issuer.example.com/jwks",
        response_types_supported = list("code"),
        subject_types_supported = list("public"),
        id_token_signing_alg_values_supported = list("RS256"),
        token_endpoint_auth_methods_supported = list(
          "client_secret_basic",
          "tls_client_auth"
        ),
        mtls_endpoint_aliases = list(
          token_endpoint = "https://mtls.example.com/token"
        )
      )
    },
    .package = "shinyOAuth"
  )
  withr::local_options(list(shinyOAuth.allowed_hosts = "issuer.example.com"))

  issuer <- "https://issuer.example.com"
  provider <- oauth_provider_oidc_discover(issuer)
  expect_s7_class(
    oauth_client(
      provider,
      "client",
      "secret",
      "https://issuer.example.com/callback"
    ),
    OAuthClient
  )
  expect_identical(
    resolve_provider_endpoint_url(provider, "token_endpoint"),
    provider@token_url
  )
  expect_error(
    resolve_provider_endpoint_url(
      provider,
      "token_endpoint",
      prefer_mtls = TRUE
    ),
    class = "shinyOAuth_config_error",
    regexp = "outside the allowed hosts"
  )
  mtls_provider <- oauth_provider_oidc_discover(
    issuer,
    token_auth_style = "tls_client_auth"
  )
  expect_error(
    oauth_client(
      mtls_provider,
      "client",
      redirect_uri = "https://issuer.example.com/callback"
    ),
    "outside the allowed hosts"
  )
})

test_that("discovery rejects non-JSON content-type", {
  skip_if_not_installed("webfakes")
  skip_on_cran() # webfakes subprocess can timeout on slow CRAN machines
  app <- webfakes::new_app()
  app[["get"]]("/.well-known/openid-configuration", function(req, res) {
    res[["set_status"]](200)[["set_header"]]("content-type", "text/plain")[[
      "send"
    ]]("ok")
  })
  srv <- webfakes::local_app_process(app)
  issuer <- sub("/$", "", srv[["url"]]())

  expect_error(
    oauth_provider_oidc_discover(issuer = issuer),
    class = "shinyOAuth_parse_error"
  )
})

test_that("discovery rejects JSON-like but invalid content-types", {
  skip_if_not_installed("webfakes")
  skip_on_cran()

  app <- webfakes::new_app()
  app[["get"]]("/.well-known/openid-configuration", function(req, res) {
    issuer_url <- paste0("http://", req[["get_header"]]("host"))
    res[["set_status"]](200)[["set_header"]](
      "content-type",
      "application/jsonp"
    )[["send"]](
      paste0(
        '{"issuer":"',
        issuer_url,
        '","authorization_endpoint":"https://127.0.0.1/auth"',
        ',"token_endpoint":"https://127.0.0.1/token"',
        ',"jwks_uri":"https://127.0.0.1/jwks"}'
      )
    )
  })
  srv <- webfakes::local_app_process(app)

  expect_error(
    oauth_provider_oidc_discover(issuer = sub("/$", "", srv[["url"]]())),
    class = "shinyOAuth_parse_error",
    regexp = "not JSON"
  )
})

test_that("discovery rejects duplicate issuer members", {
  skip_if_not_installed("webfakes")
  skip_on_cran()

  app <- webfakes::new_app()
  app[["get"]]("/.well-known/openid-configuration", function(req, res) {
    issuer_url <- paste0("http://", req[["get_header"]]("host"))
    res[["set_status"]](200)[["set_type"]]("application/json")[["send"]](
      paste0(
        '{"issuer":"',
        issuer_url,
        '","issuer":"',
        issuer_url,
        '","authorization_endpoint":"https://127.0.0.1/auth"',
        ',"token_endpoint":"https://127.0.0.1/token"',
        ',"jwks_uri":"https://127.0.0.1/jwks"}'
      )
    )
  })
  srv <- webfakes::local_app_process(app)

  expect_error(
    oauth_provider_oidc_discover(issuer = sub("/$", "", srv[["url"]]())),
    class = "shinyOAuth_parse_error",
    regexp = "duplicate member name"
  )
})

test_that("discovery errors when S256 is not advertised and plain is not explicit", {
  skip_if_not_installed("webfakes")
  skip_on_cran() # webfakes subprocess can timeout on slow CRAN machines
  app <- webfakes::new_app()
  app[["get"]]("/.well-known/openid-configuration", function(req, res) {
    issuer_url <- paste0("http://", req[["get_header"]]("host"))
    res[["set_status"]](200)[["set_type"]]("application/json")[["send"]](
      jsonlite::toJSON(
        list(
          issuer = issuer_url,
          authorization_endpoint = "https://127.0.0.1/auth",
          token_endpoint = "https://127.0.0.1/token",
          jwks_uri = "https://127.0.0.1/jwks",
          response_types_supported = list("code"),
          subject_types_supported = list("public"),
          id_token_signing_alg_values_supported = list("RS256"),
          code_challenge_methods_supported = list("plain")
        ),
        auto_unbox = TRUE
      )
    )
  })
  srv <- webfakes::local_app_process(app)
  issuer <- sub("/$", "", srv[["url"]]())

  expect_error(
    oauth_provider_oidc_discover(issuer = issuer, use_pkce = TRUE),
    class = "shinyOAuth_config_error",
    regexp = "does not advertise PKCE S256 support|pkce_method = 'plain'"
  )
})

test_that("discovery rejects invalid explicit pkce_method values", {
  skip_if_not_installed("webfakes")
  skip_on_cran() # webfakes subprocess can timeout on slow CRAN machines
  app <- webfakes::new_app()
  app[["get"]]("/.well-known/openid-configuration", function(req, res) {
    issuer_url <- paste0("http://", req[["get_header"]]("host"))
    res[["set_status"]](200)[["set_type"]]("application/json")[["send"]](
      jsonlite::toJSON(
        list(
          issuer = issuer_url,
          authorization_endpoint = "https://127.0.0.1/auth",
          token_endpoint = "https://127.0.0.1/token",
          jwks_uri = "https://127.0.0.1/jwks",
          response_types_supported = list("code"),
          subject_types_supported = list("public"),
          id_token_signing_alg_values_supported = list("RS256"),
          code_challenge_methods_supported = list("S256", "plain")
        ),
        auto_unbox = TRUE
      )
    )
  })
  srv <- webfakes::local_app_process(app)
  issuer <- sub("/$", "", srv[["url"]]())

  expect_error(
    oauth_provider_oidc_discover(
      issuer = issuer,
      use_pkce = TRUE,
      pkce_method = "s512"
    ),
    class = "shinyOAuth_config_error",
    regexp = "pkce_method must be 'S256' or 'plain'"
  )
})

test_that("discovery allows explicit plain PKCE downgrade when advertised", {
  skip_if_not_installed("webfakes")
  skip_on_cran() # webfakes subprocess can timeout on slow CRAN machines
  app <- webfakes::new_app()
  app[["get"]]("/.well-known/openid-configuration", function(req, res) {
    issuer_url <- paste0("http://", req[["get_header"]]("host"))
    res[["set_status"]](200)[["set_type"]]("application/json")[["send"]](
      jsonlite::toJSON(
        list(
          issuer = issuer_url,
          authorization_endpoint = "https://127.0.0.1/auth",
          token_endpoint = "https://127.0.0.1/token",
          jwks_uri = "https://127.0.0.1/jwks",
          response_types_supported = list("code"),
          subject_types_supported = list("public"),
          id_token_signing_alg_values_supported = list("RS256"),
          code_challenge_methods_supported = list("plain")
        ),
        auto_unbox = TRUE
      )
    )
  })
  srv <- webfakes::local_app_process(app)
  issuer <- sub("/$", "", srv[["url"]]())

  prov <- oauth_provider_oidc_discover(
    issuer = issuer,
    use_pkce = TRUE,
    pkce_method = "plain"
  )

  expect_identical(prov@pkce_method, "plain")
})

test_that("discovery does NOT auto-enable userinfo_signed_jwt_required from signing algs (capability != requirement)", {
  skip_if_not_installed("webfakes")
  skip_on_cran()
  app <- webfakes::new_app()
  app[["get"]]("/.well-known/openid-configuration", function(req, res) {
    issuer_url <- paste0("http://", req[["get_header"]]("host"))
    res[["set_status"]](200)[["set_type"]]("application/json")[["send"]](
      jsonlite::toJSON(
        list(
          issuer = issuer_url,
          authorization_endpoint = "https://127.0.0.1/auth",
          token_endpoint = "https://127.0.0.1/token",
          userinfo_endpoint = "https://127.0.0.1/userinfo",
          jwks_uri = "https://127.0.0.1/jwks",
          response_types_supported = list("code"),
          subject_types_supported = list("public"),
          id_token_signing_alg_values_supported = list("RS256"),
          userinfo_signing_alg_values_supported = list("RS256", "ES256")
        ),
        auto_unbox = TRUE
      )
    )
  })
  srv <- webfakes::local_app_process(app)
  issuer <- sub("/$", "", srv[["url"]]())

  # userinfo_signing_alg_values_supported advertises provider *capability*,
  # not that every client receives signed JWTs. Discovery must not auto-enable.
  prov <- oauth_provider_oidc_discover(issuer = issuer)
  expect_false(prov@userinfo_signed_jwt_required)
})

test_that("discovery does NOT auto-enable userinfo_signed_jwt_required when no overlap", {
  skip_if_not_installed("webfakes")
  skip_on_cran()
  app <- webfakes::new_app()
  app[["get"]]("/.well-known/openid-configuration", function(req, res) {
    issuer_url <- paste0("http://", req[["get_header"]]("host"))
    res[["set_status"]](200)[["set_type"]]("application/json")[["send"]](
      jsonlite::toJSON(
        list(
          issuer = issuer_url,
          authorization_endpoint = "https://127.0.0.1/auth",
          token_endpoint = "https://127.0.0.1/token",
          userinfo_endpoint = "https://127.0.0.1/userinfo",
          jwks_uri = "https://127.0.0.1/jwks",
          response_types_supported = list("code"),
          subject_types_supported = list("public"),
          id_token_signing_alg_values_supported = list("RS256"),
          userinfo_signing_alg_values_supported = list("none")
        ),
        auto_unbox = TRUE
      )
    )
  })
  srv <- webfakes::local_app_process(app)
  issuer <- sub("/$", "", srv[["url"]]())

  prov <- oauth_provider_oidc_discover(issuer = issuer)
  expect_false(prov@userinfo_signed_jwt_required)
})

test_that("discovery does NOT auto-enable when field absent", {
  skip_if_not_installed("webfakes")
  skip_on_cran()
  app <- webfakes::new_app()
  app[["get"]]("/.well-known/openid-configuration", function(req, res) {
    issuer_url <- paste0("http://", req[["get_header"]]("host"))
    res[["set_status"]](200)[["set_type"]]("application/json")[["send"]](
      jsonlite::toJSON(
        list(
          issuer = issuer_url,
          authorization_endpoint = "https://127.0.0.1/auth",
          token_endpoint = "https://127.0.0.1/token",
          userinfo_endpoint = "https://127.0.0.1/userinfo",
          jwks_uri = "https://127.0.0.1/jwks",
          response_types_supported = list("code"),
          subject_types_supported = list("public"),
          id_token_signing_alg_values_supported = list("RS256")
        ),
        auto_unbox = TRUE
      )
    )
  })
  srv <- webfakes::local_app_process(app)
  issuer <- sub("/$", "", srv[["url"]]())

  prov <- oauth_provider_oidc_discover(issuer = issuer)
  expect_false(prov@userinfo_signed_jwt_required)
})

test_that("discovery respects explicit userinfo_signed_jwt_required = TRUE override", {
  skip_if_not_installed("webfakes")
  skip_on_cran()
  app <- webfakes::new_app()
  app[["get"]]("/.well-known/openid-configuration", function(req, res) {
    issuer_url <- paste0("http://", req[["get_header"]]("host"))
    res[["set_status"]](200)[["set_type"]]("application/json")[["send"]](
      jsonlite::toJSON(
        list(
          issuer = issuer_url,
          authorization_endpoint = "https://127.0.0.1/auth",
          token_endpoint = "https://127.0.0.1/token",
          userinfo_endpoint = "https://127.0.0.1/userinfo",
          jwks_uri = "https://127.0.0.1/jwks",
          response_types_supported = list("code"),
          subject_types_supported = list("public"),
          id_token_signing_alg_values_supported = list("RS256"),
          userinfo_signing_alg_values_supported = list("RS256")
        ),
        auto_unbox = TRUE
      )
    )
  })
  srv <- webfakes::local_app_process(app)
  issuer <- sub("/$", "", srv[["url"]]())

  prov <- oauth_provider_oidc_discover(
    issuer = issuer,
    userinfo_signed_jwt_required = TRUE
  )
  expect_true(prov@userinfo_signed_jwt_required)
})
test_that("global host allowlist does not override strict JWKS pinning", {
  withr::local_options(list(shinyOAuth.allowed_hosts = ".example.com"))
  issuer <- "https://issuer.example.com"
  disc <- list(jwks_uri = "https://keys.example.com/jwks")
  expect_error(
    shinyOAuth:::.discover_enforce_jwks_pinning(
      disc,
      issuer,
      "issuer.example.com",
      ".example.com"
    ),
    "jwks_uri host does not match issuer"
  )
  expect_silent(shinyOAuth:::.discover_enforce_jwks_pinning(
    disc,
    issuer,
    "issuer.example.com",
    ".example.com",
    jwks_host_allow_only = "keys.example.com"
  ))
})
