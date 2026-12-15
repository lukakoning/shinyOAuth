test_that("async parent and PAR spans describe resolved endpoint authentication", {
  client <- make_test_client()
  client@provider@introspection_url <- "https://example.com/introspect"
  client@provider@revocation_url <- "https://example.com/revoke"
  client@provider@par_url <- "https://example.com/par"
  client@provider@extra_token_headers <- c("X-Token" = "token-only")
  client@endpoint_auth <- list(
    introspection = list(token_auth_style = "body"),
    revocation = list(token_auth_style = "body"),
    par = list(token_auth_style = "body")
  )
  captured <- NULL
  local_mocked_bindings(
    dispatch_token_async = function(parent_extra, ...) parent_extra,
    with_otel_span = function(name, code, attributes = list(), ...) {
      if (name == "shinyOAuth.login.par") {
        captured <<- attributes
      }
      force(code)
    },
    req_with_retry = function(req, ...) {
      expect_null(req[["headers"]][["X-Token"]])
      httr2::response(
        status = 201,
        headers = list("content-type" = "application/json"),
        body = charToRaw('{"request_uri":"urn:example:par","expires_in":60}')
      )
    },
    .package = "shinyOAuth"
  )
  token <- OAuthToken(access_token = "access", refresh_token = "refresh")
  for (attrs in list(
    introspect_token(client, token, async = TRUE),
    revoke_token(client, token, async = TRUE)
  )) {
    expect_identical(attrs[["oauth.client_auth_style"]], "public")
    expect_identical(attrs[["oauth.extra_token_headers_count"]], 0L)
  }
  push_authorization_request(client, list(client_id = client@client_id))
  expect_identical(captured[["oauth.client_auth_style"]], "public")
  expect_identical(captured[["oauth.extra_token_headers_count"]], 0L)
})

test_that("endpoint metadata order cannot overwrite explicit assertion policy", {
  client <- make_test_client()
  client@client_secret <- strrep("s", 64)
  client@provider@token_auth_style <- "client_secret_jwt"
  client@client_assertion_alg <- "HS384"
  client@provider@introspection_url <- "https://example.com/introspect"
  client@provider@revocation_url <- "https://example.com/revoke"
  for (endpoint in c("introspection", "revocation")) {
    client@provider@endpoint_auth_metadata <- setNames(
      list(list(
        methods = "client_secret_jwt",
        signing_algs = c("HS256", "HS384")
      )),
      endpoint
    )
    auth <- endpoint_auth_client(client, endpoint)
    jwt <- build_client_assertion(auth, "https://example.com/audience")
    expect_identical(parse_jwt_header(jwt)[["alg"]], "HS384")
    client@provider@endpoint_auth_metadata <- setNames(
      list(list(
        methods = "client_secret_jwt",
        signing_algs = "HS256"
      )),
      endpoint
    )
    expect_error(endpoint_auth_client(client, endpoint), "not supported")
  }
})

test_that("private-key endpoint policy checks the explicitly selected algorithm", {
  client <- make_test_client()
  client@client_assertion_private_key <- openssl::ec_keygen("P-384")
  client@provider@token_auth_style <- "private_key_jwt"
  client@client_assertion_alg <- "ES384"
  client@provider@introspection_url <- "https://example.com/introspect"
  client@provider@endpoint_auth_metadata <- list(
    introspection = list(
      methods = "private_key_jwt",
      signing_algs = c("RS256", "ES384")
    )
  )
  auth <- endpoint_auth_client(client, "introspection")
  expect_identical(
    parse_jwt_header(build_client_assertion(auth, "https://example.com"))[[
      "alg"
    ]],
    "ES384"
  )
  client@provider@endpoint_auth_metadata <- list(
    introspection = list(
      methods = "private_key_jwt",
      signing_algs = "RS256"
    )
  )
  expect_error(endpoint_auth_client(client, "introspection"), "not supported")
})

test_that("discovery preserves independent authentication metadata and omission semantics", {
  issuer <- "https://example.com"
  doc <- list(
    issuer = issuer,
    authorization_endpoint = paste0(issuer, "/auth"),
    token_endpoint = paste0(issuer, "/token"),
    jwks_uri = paste0(issuer, "/jwks"),
    response_types_supported = list("code"),
    subject_types_supported = list("public"),
    id_token_signing_alg_values_supported = list("RS256")
  )
  doc[["introspection_endpoint"]] <- paste0(issuer, "/introspect")
  doc[["revocation_endpoint"]] <- paste0(issuer, "/revoke")
  doc[["token_endpoint_auth_methods_supported"]] <- list("private_key_jwt")
  doc[["token_endpoint_auth_signing_alg_values_supported"]] <- list("RS256")
  doc[["introspection_endpoint_auth_methods_supported"]] <- list(
    "client_secret_jwt"
  )
  doc[["introspection_endpoint_auth_signing_alg_values_supported"]] <- list(
    "HS512"
  )
  local_mocked_bindings(
    req_with_retry = function(req, ...) {
      httr2::response(
        url = req[["url"]],
        status = 200,
        headers = list("content-type" = "application/json"),
        body = charToRaw(jsonlite::toJSON(doc, auto_unbox = TRUE))
      )
    },
    .package = "shinyOAuth"
  )
  provider <- oauth_provider_oidc_discover(
    issuer,
    token_auth_style = "private_key_jwt"
  )
  expect_identical(
    provider@endpoint_auth_metadata[["introspection"]],
    list(methods = "client_secret_jwt", signing_algs = "HS512")
  )
  expect_identical(
    provider@endpoint_auth_metadata[["revocation"]][["methods"]],
    "client_secret_basic"
  )
  omitted <- discover_endpoint_auth_metadata(list())
  expect_null(omitted[["introspection"]][["methods"]])
  expect_null(omitted[["introspection"]][["signing_algs"]])
})

test_that("incomplete JWT metadata only blocks endpoints using JWT authentication", {
  issuer <- "https://issuer.example.com"
  methods <- as.list(c(
    "client_secret_basic",
    "client_secret_post",
    "client_secret_jwt",
    "private_key_jwt",
    "none"
  ))
  doc <- list(
    issuer = issuer,
    authorization_endpoint = paste0(issuer, "/oauth2/v1/authorize"),
    token_endpoint = paste0(issuer, "/oauth2/v1/token"),
    jwks_uri = paste0(issuer, "/oauth2/v1/keys"),
    introspection_endpoint = paste0(issuer, "/oauth2/v1/introspect"),
    revocation_endpoint = paste0(issuer, "/oauth2/v1/revoke"),
    response_types_supported = list("code"),
    subject_types_supported = list("public"),
    id_token_signing_alg_values_supported = list("RS256"),
    code_challenge_methods_supported = list("S256"),
    token_endpoint_auth_methods_supported = methods,
    introspection_endpoint_auth_methods_supported = methods,
    revocation_endpoint_auth_methods_supported = methods
  )
  requests <- 0L
  local_mocked_bindings(
    .discover_fetch_response = function(req, issuer) {
      httr2::response(
        url = req[["url"]],
        status = 200,
        headers = list("content-type" = "application/json"),
        body = charToRaw(jsonlite::toJSON(doc, auto_unbox = TRUE))
      )
    },
    req_with_retry = function(req, ...) {
      requests <<- requests + 1L
      httr2::response(
        url = req[["url"]],
        status = 200,
        headers = list("content-type" = "application/json"),
        body = charToRaw('{"active":true}')
      )
    },
    .package = "shinyOAuth"
  )
  token <- OAuthToken(
    access_token = "access",
    refresh_token = "refresh",
    expires_at = as.numeric(Sys.time()) + 60
  )
  new_client <- function(provider, endpoint_auth = list()) {
    oauth_client(
      provider = provider,
      client_id = "client",
      client_secret = strrep("s", 32),
      redirect_uri = "https://app.example.com/callback",
      endpoint_auth = endpoint_auth
    )
  }

  for (discover in list(
    oauth_provider_oidc_discover,
    oauth_provider_oauth_discover
  )) {
    for (style in c("header", "body")) {
      provider <- discover(issuer, token_auth_style = style)
      expect_identical(provider@token_auth_style, style)
      client <- new_client(provider)
      expect_true(introspect_token(client, token)[["active"]])
      expect_true(revoke_token(client, token)[["revoked"]])
    }
  }
  expect_s7_class(
    new_client(oauth_provider_oidc_discover(
      issuer,
      token_auth_style = "client_secret_jwt"
    )),
    OAuthClient
  )

  overrides <- list(
    introspection = list(token_auth_style = "client_secret_jwt"),
    revocation = list(
      token_auth_style = "private_key_jwt",
      client_assertion_private_key = openssl::ec_keygen("P-256")
    )
  )
  client <- new_client(oauth_provider_oidc_discover(issuer), overrides)
  expect_error(
    introspect_token(client, token),
    "introspection_endpoint_auth_signing_alg_values_supported",
    class = "shinyOAuth_config_error"
  )
  expect_error(
    revoke_token(client, token),
    "revocation_endpoint_auth_signing_alg_values_supported",
    class = "shinyOAuth_config_error"
  )
  expect_identical(requests, 8L)

  doc[["introspection_endpoint_auth_signing_alg_values_supported"]] <- list(
    "HS256"
  )
  client <- new_client(oauth_provider_oidc_discover(issuer), overrides)
  expect_true(introspect_token(client, token)[["active"]])
  expect_error(
    revoke_token(client, token),
    "revocation_endpoint_auth_signing_alg_values_supported",
    class = "shinyOAuth_config_error"
  )
  expect_identical(requests, 9L)

  doc[["revocation_endpoint_auth_signing_alg_values_supported"]] <- list(
    "ES256"
  )
  client <- new_client(oauth_provider_oidc_discover(issuer), overrides)
  expect_true(revoke_token(client, token)[["revoked"]])
  expect_identical(requests, 10L)
})

test_that("only endpoints with their own secret can select secret authentication", {
  client <- make_test_client()
  client@provider@token_auth_style <- "public"
  client@provider@revocation_url <- "https://example.com/revoke"
  client@provider@endpoint_auth_metadata <- list(
    token = list(methods = "none"),
    revocation = list(methods = "client_secret_post")
  )
  expect_error(endpoint_auth_client(client, "revocation"), "not advertised")
  client@endpoint_auth <- list(
    revocation = list(client_secret = "revocation-only")
  )
  auth <- endpoint_auth_client(client, "revocation")
  expect_identical(effective_client_auth_style(auth), "body")
  expect_identical(effective_client_auth_style(client), "public")
  expect_identical(
    oauth21_endpoint_settings(client, client@provider, "revocation")[["style"]],
    "body"
  )
})

test_that("JWT token clients use independent Basic credentials and headers at other endpoints", {
  client <- make_test_client()
  client@client_assertion_private_key <- openssl::rsa_keygen()
  client@provider@token_auth_style <- "private_key_jwt"
  client@provider@revocation_url <- "https://revoke.example.com/revoke"
  client@provider@introspection_url <- "https://inspect.example.com/introspect"
  client@provider@extra_token_headers <- c("X-Token-Secret" = "token-only")
  client@provider@endpoint_auth_metadata <- list(
    introspection = list(methods = "client_secret_basic"),
    revocation = list(methods = "client_secret_basic")
  )
  client@endpoint_auth <- list(
    introspection = list(
      client_id = "inspector",
      client_secret = "inspect-secret",
      extra_headers = c("X-Inspect" = "inspect-only")
    ),
    revocation = list(client_secret = "revoke-secret")
  )
  requests <- list()
  spans <- list()
  local_mocked_bindings(
    with_otel_span = function(name, code, attributes = list(), ...) {
      spans[[name]] <<- attributes
      force(code)
    },
    req_with_retry = function(req, ...) {
      requests[[req[["url"]]]] <<- req
      httr2::response(
        url = req[["url"]],
        status = 200,
        headers = list("content-type" = "application/json"),
        body = charToRaw('{"active":true}')
      )
    },
    .package = "shinyOAuth"
  )
  token <- OAuthToken(
    access_token = "access",
    refresh_token = "refresh",
    expires_at = as.numeric(Sys.time()) + 60
  )
  expect_true(introspect_token(client, token)[["active"]])
  expect_true(revoke_token(client, token)[["revoked"]])
  expect_identical(
    spans[["shinyOAuth.token.introspect"]][["oauth.client_auth_style"]],
    "header"
  )
  expect_identical(
    spans[["shinyOAuth.token.introspect"]][["oauth.extra_token_headers_count"]],
    1L
  )
  expect_identical(
    spans[["shinyOAuth.token.revoke"]][["oauth.client_auth_style"]],
    "header"
  )
  expect_identical(
    spans[["shinyOAuth.token.revoke"]][["oauth.extra_token_headers_count"]],
    0L
  )
  inspect <- requests[[client@provider@introspection_url]]
  revoke <- requests[[client@provider@revocation_url]]
  expect_null(inspect[["headers"]][["X-Token-Secret"]])
  expect_null(revoke[["headers"]][["X-Token-Secret"]])
  expect_identical(inspect[["headers"]][["X-Inspect"]], "inspect-only")
  expect_null(revoke[["headers"]][["X-Inspect"]])
  authorization <- test_request_authorization(inspect)
  expect_identical(
    authorization,
    paste0(
      "Basic ",
      openssl::base64_encode(charToRaw("inspector:inspect-secret"))
    )
  )
  expect_identical(client@provider@token_auth_style, "private_key_jwt")
  expect_identical(
    endpoint_auth_client(client, "token")@provider@extra_token_headers,
    c("X-Token-Secret" = "token-only")
  )
})

test_that("Basic endpoint credentials are independent of ID-token HMAC secrets", {
  local_options(shinyOAuth.allow_hs = TRUE)
  client <- make_test_client(use_nonce = TRUE)
  client@client_secret <- strrep("s", 32)
  client@provider@id_token_allowed_algs <- "HS256"
  client@provider@introspection_url <- "https://example.com/introspect"
  client@endpoint_auth <- list(
    introspection = list(
      token_auth_style = "header",
      client_id = "inspector",
      client_secret = "inspect-secret"
    )
  )
  original <- S7::props(client)
  requests <- list()
  local_mocked_bindings(
    req_with_retry = function(req, ...) {
      requests[[length(requests) + 1L]] <<- req
      httr2::response(
        status = 200,
        headers = list("content-type" = "application/json"),
        body = charToRaw('{"active":true}')
      )
    },
    .package = "shinyOAuth"
  )
  expect_true(introspect_token(client, OAuthToken(access_token = "access"))[[
    "active"
  ]])
  expect_length(requests, 1L)
  authorization <- test_request_authorization(requests[[1L]])
  expect_identical(
    authorization,
    paste0(
      "Basic ",
      openssl::base64_encode(charToRaw("inspector:inspect-secret"))
    )
  )
  expect_identical(S7::props(client), original)

  # Login still requires the original HMAC-strength secret.
  expect_error(
    {
      client@client_secret <- "short"
    },
    "HS\\* ID token validation"
  )
})

test_that("endpoint assertion keys are independent of Request Object signing keys", {
  client <- make_test_client()
  client@provider@issuer <- "https://example.com"
  client@provider@revocation_url <- "https://example.com/revoke"
  client@client_assertion_private_key <- openssl::rsa_keygen()
  client@request_object_signing_alg <- "RS256"
  client@request_object_mode <- "request"
  client@provider@require_signed_request_object <- TRUE
  endpoint_key <- openssl::ec_keygen("P-256")
  client@provider@endpoint_auth_metadata <- list(
    revocation = list(methods = "private_key_jwt", signing_algs = "ES256")
  )
  client@endpoint_auth <- list(
    revocation = list(
      token_auth_style = "private_key_jwt",
      client_assertion_private_key = endpoint_key,
      client_assertion_alg = "ES256"
    )
  )
  original <- S7::props(client)
  requests <- list()
  local_mocked_bindings(
    req_with_retry = function(req, ...) {
      requests[[length(requests) + 1L]] <<- req
      httr2::response(status = 200)
    },
    .package = "shinyOAuth"
  )
  token <- OAuthToken(access_token = "access", refresh_token = "refresh")
  expect_true(revoke_token(client, token)[[
    "revoked"
  ]])
  expect_length(requests, 1L)
  assertion <- requests[[1L]][["body"]][["data"]][["client_assertion"]]
  expect_identical(parse_jwt_header(assertion)[["alg"]], "ES256")
  expect_silent(jose::jwt_decode_sig(assertion, endpoint_key[["pubkey"]]))
  expect_identical(S7::props(client), original)

  # The independent credentials still have to satisfy their own algorithm policy.
  client@endpoint_auth[["revocation"]][["client_assertion_private_key"]] <-
    client@client_assertion_private_key
  expect_error(revoke_token(client, token), "incompatible")
  expect_length(requests, 1L)
})

test_that("endpoint JWT algorithms, audiences and retry assertions are independently resolved", {
  client <- make_test_client()
  client@client_secret <- strrep("t", 32)
  client@provider@token_auth_style <- "client_secret_jwt"
  client@provider@token_endpoint_auth_signing_alg_values_supported <- "HS256"
  client@provider@introspection_url <- "https://example.com/introspect"
  client@provider@endpoint_auth_metadata <- list(
    introspection = list(
      methods = "client_secret_jwt",
      signing_algs = "HS512"
    )
  )
  client@endpoint_auth <- list(
    introspection = list(
      client_secret = strrep("i", 64),
      client_assertion_audience = "https://example.com/inspect-audience"
    )
  )
  auth <- endpoint_auth_client(client, "introspection")
  prepared <- apply_direct_client_auth(
    httr2::request(auth@provider@introspection_url),
    list(token = "access"),
    auth,
    "introspect_token"
  )
  jwt <- prepared[["params"]][["client_assertion"]]
  expect_identical(parse_jwt_header(jwt)[["alg"]], "HS512")
  expect_identical(
    parse_jwt_payload(jwt)[["aud"]],
    "https://example.com/inspect-audience"
  )
  expect_silent(jose::jwt_decode_hmac(jwt, secret = strrep("i", 64)))
  req <- req_refresh_jwt_client_assertion_on_retry(
    prepared[["req"]],
    prepared[["params"]],
    auth,
    "introspect_token",
    body_mode = "form"
  )
  retried <- req[["shinyOAuth_prepare_attempt"]](req, 2L)
  expect_false(identical(
    retried[["body"]][["data"]][["client_assertion"]],
    jwt
  ))
  expect_identical(
    parse_jwt_payload(retried[["body"]][["data"]][["client_assertion"]])[[
      "aud"
    ]],
    "https://example.com/inspect-audience"
  )
  expect_identical(
    client@provider@token_endpoint_auth_signing_alg_values_supported,
    "HS256"
  )
  expect_error(
    {
      client@endpoint_auth[["introspection"]][[
        "client_assertion_alg"
      ]] <- "HS256"
      endpoint_auth_client(client, "introspection")
    },
    "not supported"
  )
})

test_that("endpoint RSA defaults are stable as advertised algorithms expand", {
  client <- make_test_client()
  client@client_assertion_private_key <- openssl::rsa_keygen()
  client@provider@token_auth_style <- "private_key_jwt"
  client@provider@introspection_url <- "https://example.com/introspect"
  client@provider@revocation_url <- "https://example.com/revoke"
  # Each endpoint can negotiate a different algorithm when its RSA material is
  # independent of the token endpoint and the other endpoint's key.
  client@endpoint_auth <- list(
    introspection = list(client_assertion_private_key = openssl::rsa_keygen()),
    revocation = list(client_assertion_private_key = openssl::rsa_keygen())
  )
  for (endpoint in c("introspection", "revocation")) {
    for (algs in list(c("RS384", "RS256"), c("RS256", "RS384"), "RS384")) {
      client@provider@endpoint_auth_metadata <- setNames(
        list(list(
          methods = "private_key_jwt",
          signing_algs = algs
        )),
        endpoint
      )
      auth <- endpoint_auth_client(client, endpoint)
      expected <- if ("RS256" %in% algs) "RS256" else "RS384"
      jwt <- build_client_assertion(auth, "https://example.com")
      expect_identical(parse_jwt_header(jwt)[["alg"]], expected)
      expect_true(is.na(client@client_assertion_alg))
    }
    client@endpoint_auth[[endpoint]][["client_assertion_alg"]] <- "RS384"
    expect_identical(
      endpoint_auth_client(client, endpoint)@client_assertion_alg,
      "RS384"
    )
    client@endpoint_auth[[endpoint]][["client_assertion_alg"]] <- NULL
  }
})

test_that("endpoint authentication changes are bound to pending login policy", {
  client <- make_test_client()
  initial <- state_client_policy_fingerprint(client)
  client@endpoint_auth <- list(
    par = list(
      client_assertion_private_key = openssl::rsa_keygen(),
      extra_headers = c("X-App" = "registered-app")
    )
  )
  configured <- state_client_policy_fingerprint(client)
  expect_false(identical(initial, configured))
  expect_identical(configured, state_client_policy_fingerprint(client))
  expect_error(
    {
      client@endpoint_auth <- list(par = list(client_id = "different"))
    },
    "cannot change"
  )
  expect_error(
    {
      client@endpoint_auth <- list(
        revocation = list(extra_headers = c(Authorization = "credential"))
      )
    },
    "configure credentials separately"
  )
  expect_error(
    {
      client@endpoint_auth <- list(
        introspection = list(
          extra_headers = c("X-Injected" = "value\r\nOther: secret")
        )
      )
    },
    "safe headers"
  )
})

test_that("PAR uses the token authentication methods from OAuth and OIDC discovery", {
  issuer <- "https://issuer.example"
  doc <- list(
    issuer = issuer,
    authorization_endpoint = paste0(issuer, "/auth"),
    token_endpoint = paste0(issuer, "/token"),
    jwks_uri = paste0(issuer, "/keys"),
    pushed_authorization_request_endpoint = paste0(issuer, "/par"),
    response_types_supported = list("code"),
    subject_types_supported = list("public"),
    id_token_signing_alg_values_supported = list("RS256"),
    code_challenge_methods_supported = list("S256")
  )
  local_mocked_bindings(
    .discover_fetch_response = function(...) list(),
    .discover_parse_json = function(...) doc
  )
  override <- list(par = list(token_auth_style = "body"))
  for (discover in list(
    oauth_provider_oidc_discover,
    oauth_provider_oauth_discover
  )) {
    for (methods in list(
      "none",
      "client_secret_post",
      c("none", "client_secret_post")
    )) {
      doc[["token_endpoint_auth_methods_supported"]] <- as.list(methods)
      for (style in if ("client_secret_post" %in% methods) {
        list(NULL, "body")
      } else {
        list(NULL)
      }) {
        provider <- discover(issuer, token_auth_style = style)
        make_public <- function(par = list()) {
          oauth_client(
            provider,
            "app",
            "",
            redirect_uri = "https://app.example/callback",
            endpoint_auth = par
          )
        }
        par_secret <- list(
          par = list(token_auth_style = "body", client_secret = "par-secret")
        )
        if (!"none" %in% methods) {
          expect_error(
            make_public(),
            "public authentication method is not advertised"
          )
          expect_error(
            make_public(par_secret),
            "public authentication method is not advertised"
          )
          next
        }
        client <- make_public()
        for (endpoint in c("token", "par")) {
          auth <- endpoint_auth_client(client, endpoint)
          fields <- apply_direct_client_auth(
            httr2::request(issuer),
            list(),
            auth,
            endpoint
          )[["params"]]
          expect_identical(fields, list(client_id = "app"))
          expect_identical(
            oauth21_endpoint_settings(client, provider, endpoint)[["style"]],
            "public"
          )
        }
        if ("client_secret_post" %in% methods) {
          client <- make_public(par_secret)
          auth <- endpoint_auth_client(client, "par")
          fields <- apply_direct_client_auth(
            httr2::request(issuer),
            list(),
            auth,
            "par"
          )[["params"]]
          expect_identical(
            fields,
            list(client_id = "app", client_secret = "par-secret")
          )
          expect_identical(
            oauth21_endpoint_settings(client, provider, "par")[["style"]],
            "body"
          )
          expect_identical(effective_client_auth_style(client), "public")
        }
      }
    }
    for (methods in list(
      NULL,
      "client_secret_basic",
      c("client_secret_basic", "client_secret_post")
    )) {
      doc[["token_endpoint_auth_methods_supported"]] <- if (length(methods)) {
        as.list(methods)
      }
      provider <- discover(issuer)
      make <- function() {
        oauth_client(
          provider,
          "app",
          "secret",
          redirect_uri = "https://app.example/callback",
          endpoint_auth = override
        )
      }
      resolved <- resolve_endpoint_auth_method(
        provider,
        "par",
        override[["par"]]
      )
      if (length(methods) < 2L) {
        expect_match(resolved[["problem"]], "not advertised")
        expect_error(make(), "not advertised")
      } else {
        expect_null(resolved[["problem"]])
        client <- make()
        expect_identical(
          endpoint_auth_client(client, "par")@provider@token_auth_style,
          "body"
        )
        expect_identical(
          oauth21_endpoint_settings(client, provider, "par")[["style"]],
          "body"
        )
      }
    }
  }
})
