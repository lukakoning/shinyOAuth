oauth21_test_client <- function(provider_args = list(), ...) {
  provider <- do.call(
    oauth_provider,
    utils::modifyList(
      list(
        name = "Assessment",
        auth_url = "https://issuer.example/auth",
        token_url = "https://issuer.example/token",
        token_auth_style = "public",
        use_pkce = TRUE,
        pkce_method = "S256"
      ),
      provider_args
    )
  )
  oauth_client(
    provider,
    client_id = "client",
    redirect_uri = "https://app.example/callback",
    state_key = strrep("k", 64),
    ...
  )
}

oauth21_finding <- function(report, id) {
  report[["checks"]][report[["checks"]][["id"]] == id, , drop = FALSE]
}

test_that("authorization assessment rejects PAR and specific acr conflicts", {
  local_options(shinyOAuth.tls_min_version = "1.2")
  published <- oauth21_test_client(
    list(
      issuer = "https://issuer.example",
      infer_oidc_from_issuer = FALSE,
      par_url = "https://issuer.example/par"
    ),
    request_object_mode = "request_uri",
    client_assertion_private_key = openssl::rsa_keygen()
  )
  claims <- oauth21_test_client(
    list(
      issuer = "https://issuer.example",
      id_token_validation = TRUE,
      jwks_uri = "https://issuer.example/jwks"
    ),
    scopes = "openid",
    claims = list(id_token = list(acr = list(value = "mfa")))
  )
  for (client in list(published, claims)) {
    report <- check_oauth21(client)
    expect_identical(
      oauth21_finding(report, "parameters.authorization")[["status"]],
      "pass"
    )
    expect_true(report[["configuration_compliant"]])
  }
  published@provider@par_required <- TRUE
  claims@provider@extra_auth_params <- list(acr_values = "mfa")
  for (client in list(published, claims)) {
    report <- check_oauth21(client)
    expect_identical(
      oauth21_finding(report, "parameters.authorization")[["status"]],
      "fail"
    )
    expect_false(report[["configuration_compliant"]])
    expect_error(prepare_call(client, valid_browser_token()), "PAR|acr_values")
  }
})

test_that("token assessment never substitutes basic authentication for a JWT", {
  local_options(shinyOAuth.tls_min_version = "1.2")
  client <- oauth21_test_client(
    list(
      issuer = "https://issuer.example",
      infer_oidc_from_issuer = FALSE,
      token_auth_style = "private_key_jwt"
    ),
    client_secret = "unused",
    client_assertion_private_key = openssl::ec_keygen(),
    client_assertion_audience = "https://issuer.example",
    client_assertion_typ = "client-authentication+jwt"
  )
  for (method in c("private_key_jwt", "client_secret_basic")) {
    client@provider@endpoint_auth_metadata <- list(
      token = list(methods = method)
    )
    report <- check_oauth21(client)
    ok <- method == "private_key_jwt"
    expect_identical(
      oauth21_finding(report, "client_auth.token")[["status"]],
      if (ok) "pass" else "fail"
    )
    expect_identical(
      oauth21_finding(report, "jwt_audience.token")[["status"]],
      "pass"
    )
    expect_identical(report[["configuration_compliant"]], ok)
  }
})

test_that("EdDSA and Ed25519 token and PAR assessments agree with actual signing", {
  withr::local_options(shinyOAuth.tls_min_version = "1.2")
  key <- openssl::ed25519_keygen()
  for (alg in c("EdDSA", "Ed25519")) {
    # Runtime defaults to EdDSA; Ed25519-only metadata requires an explicit
    # algorithm and the constructor rejects an incompatible inferred default.
    for (explicit in if (alg == "EdDSA") c(FALSE, TRUE) else TRUE) {
      client <- oauth21_test_client(
        list(
          token_auth_style = "private_key_jwt",
          issuer = "https://issuer.example",
          infer_oidc_from_issuer = FALSE,
          par_url = "https://issuer.example/par",
          token_endpoint_auth_signing_alg_values_supported = alg
        ),
        client_assertion_private_key = key,
        client_assertion_alg = if (explicit) alg else NULL,
        client_assertion_audience = "https://issuer.example",
        client_assertion_typ = "client-authentication+jwt"
      )
      report <- check_oauth21(client)
      expect_true(report[["configuration_compliant"]])
      for (endpoint in c("token", "par")) {
        expect_identical(
          oauth21_finding(report, paste0("client_auth.", endpoint))[["status"]],
          "pass"
        )
        request <- httr2::request(resolve_provider_endpoint_url(
          client@provider,
          paste0(endpoint, "_endpoint")
        ))
        assertion <- apply_direct_client_auth(
          request,
          list(),
          client,
          endpoint
        )[["params"]][["client_assertion"]]
        expect_identical(parse_jwt_header(assertion)[["alg"]], alg)
        parts <- strsplit(assertion, ".", fixed = TRUE)[[1L]]
        expect_true(openssl::ed25519_verify(
          charToRaw(paste(parts[1:2], collapse = ".")),
          base64url_decode_raw(parts[[3L]]),
          key[["pubkey"]]
        ))
      }
    }
  }
})

test_that("endpoint assertion metadata uses runtime algorithm normalization", {
  withr::local_options(shinyOAuth.tls_min_version = "1.2")
  key <- openssl::ed25519_keygen()
  for (advertised in c("EdDSA", "EDDSA", "Ed25519", "ED25519")) {
    alg <- canonicalize_jws_alg(advertised)
    for (explicit in c(FALSE, TRUE)) {
      override <- list(
        token_auth_style = "private_key_jwt",
        client_assertion_private_key = key,
        client_assertion_audience = "https://issuer.example",
        client_assertion_typ = "client-authentication+jwt"
      )
      if (explicit) {
        override[["client_assertion_alg"]] <- alg
      }
      client <- oauth21_test_client(
        list(
          issuer = "https://issuer.example",
          infer_oidc_from_issuer = FALSE,
          introspection_url = "https://issuer.example/introspect",
          revocation_url = "https://issuer.example/revoke",
          endpoint_auth_metadata = list(
            introspection = list(
              methods = "private_key_jwt",
              signing_algs = advertised
            ),
            revocation = list(
              methods = "private_key_jwt",
              signing_algs = advertised
            )
          )
        ),
        endpoint_auth = list(introspection = override, revocation = override)
      )
      report <- check_oauth21(
        client,
        context = list(operations = c("introspection", "revocation"))
      )
      expect_true(report[["configuration_compliant"]])
      for (endpoint in c("introspection", "revocation")) {
        expect_identical(
          oauth21_finding(report, paste0("client_auth.", endpoint))[["status"]],
          "pass"
        )
        effective <- endpoint_auth_client(client, endpoint)
        assertion <- apply_direct_client_auth(
          httr2::request(resolve_provider_endpoint_url(
            client@provider,
            paste0(endpoint, "_endpoint")
          )),
          list(),
          effective,
          endpoint
        )[["params"]][["client_assertion"]]
        expect_identical(parse_jwt_header(assertion)[["alg"]], alg)
        parts <- strsplit(assertion, ".", fixed = TRUE)[[1L]]
        expect_true(openssl::ed25519_verify(
          charToRaw(paste(parts[1:2], collapse = ".")),
          base64url_decode_raw(parts[[3L]]),
          key[["pubkey"]]
        ))
      }
    }
  }
})

test_that("a supported public client passes a bounded, deterministic assessment", {
  withr::local_options(list(shinyOAuth.tls_min_version = "1.2"))
  client <- oauth21_test_client()
  report <- check_oauth21(client)
  expect_s3_class(report, "shinyOAuth_oauth21_assessment")
  expect_true(report[["configuration_compliant"]])
  expect_identical(
    names(report[["checks"]]),
    c(
      "id",
      "scope",
      "status",
      "requirement",
      "message",
      "remediation",
      "reference",
      "evidence_source",
      "requirement_source",
      "affects_verdict"
    )
  )
  expect_identical(
    report[["operations"]],
    c("authorization", "code", "refresh")
  )
  expect_identical(report[["draft"]], "draft-ietf-oauth-v2-1-16")
  expect_identical(report[["ruleset_version"]], "1.1.1")
  expect_true(all(
    report[["checks"]][["status"]] %in%
      c("pass", "fail", "warn", "unknown", "not_applicable")
  ))
  expect_false(anyDuplicated(report[["checks"]][["id"]]) > 0L)
  expect_identical(check_oauth21(client)[["checks"]], report[["checks"]])
  raw <- do.call(OAuthClient, S7::props(client))
  expect_identical(check_oauth21(raw)[["checks"]], report[["checks"]])
  expect_output(print(report), "Mandatory configuration checks passed")
  expect_output(print(report), "unknown external/request checks: [1-9]")
  expect_identical(
    oauth21_finding(report, "jwt_audience.token")[["status"]],
    "not_applicable"
  )
  expect_identical(
    oauth21_finding(report, "refresh.server_protection")[["status"]],
    "unknown"
  )
  expect_identical(
    oauth21_finding(report, "identity.validation")[["status"]],
    "not_applicable"
  )
})

test_that("legacy choices remain constructible while mandatory failures outrank unknowns", {
  withr::local_options(list(shinyOAuth.tls_min_version = "1.2"))
  client <- oauth21_test_client(list(pkce_method = "plain"))
  report <- check_oauth21(client)
  expect_false(report[["configuration_compliant"]])
  expect_identical(oauth21_finding(report, "pkce.method")[["status"]], "fail")
  expect_output(print(report), "Mandatory configuration checks failed")
  partial <- check_oauth21(client@provider)
  expect_false(partial[["configuration_compliant"]])
  expect_identical(
    oauth21_finding(partial, "client.configuration")[["status"]],
    "unknown"
  )
  provider <- oauth21_test_client()@provider
  expect_identical(check_oauth21(provider)[["configuration_compliant"]], NA)
  expect_output(
    print(check_oauth21(provider)),
    "Mandatory configuration checks are unresolved"
  )
  expect_identical(
    oauth21_verdict(data.frame(
      status = character(),
      affects_verdict = logical()
    )),
    NA
  )
  expect_true(oauth21_verdict(data.frame(
    status = c("pass", "fail", "unknown"),
    affects_verdict = c(TRUE, FALSE, FALSE)
  )))
  expect_identical(
    oauth21_verdict(data.frame(
      status = c("pass", "unknown"),
      affects_verdict = TRUE
    )),
    NA
  )
})

test_that("JWT audience is mandatory while legacy typing remains an advisory", {
  withr::local_options(list(shinyOAuth.tls_min_version = "1.2"))
  client <- oauth21_test_client(
    list(
      token_auth_style = "client_secret_jwt",
      issuer = "https://issuer.example",
      infer_oidc_from_issuer = FALSE
    ),
    client_secret = strrep("s", 32)
  )
  expect_false(check_oauth21(client)[["configuration_compliant"]])
  client@client_assertion_audience <- client@provider@issuer
  report <- check_oauth21(client)
  expect_true(report[["configuration_compliant"]])
  type <- oauth21_finding(report, "jwt_typ.token")
  expect_identical(
    type[["reference"]],
    "https://www.rfc-editor.org/rfc/rfc10070.html#section-4"
  )
  expect_identical(type[["requirement_source"]], "jwt_client_authentication")
  expect_identical(type[["status"]], "fail")
  expect_identical(type[["requirement"]], "SHOULD")
  expect_false(type[["affects_verdict"]])
  req <- httr2::request(client@provider@token_url)
  assertion <- apply_direct_client_auth(
    req,
    list(),
    client,
    "token"
  )[["params"]][["client_assertion"]]
  expect_identical(
    parse_jwt_payload(assertion)[["aud"]],
    client@provider@issuer
  )
  expect_identical(parse_jwt_header(assertion)[["typ"]], "JWT")
  client@client_assertion_typ <- "client-authentication+jwt"
  expect_identical(
    oauth21_finding(check_oauth21(client), "jwt_typ.token")[["status"]],
    "pass"
  )
  client@client_assertion_audience <- paste0(client@provider@issuer, "/")
  expect_false(check_oauth21(client)[["configuration_compliant"]])
})

test_that("endpoint scope and effective overrides agree with actual requests", {
  withr::local_options(list(shinyOAuth.tls_min_version = "1.2"))
  client <- oauth21_test_client(
    list(
      token_auth_style = "client_secret_jwt",
      issuer = "https://issuer.example",
      infer_oidc_from_issuer = FALSE,
      par_url = "https://issuer.example/par",
      revocation_url = "https://issuer.example/revoke",
      introspection_url = "https://issuer.example/introspect"
    ),
    client_secret = strrep("s", 32),
    client_assertion_audience = "https://issuer.example",
    endpoint_auth = list(
      revocation = list(
        client_assertion_audience = "https://issuer.example/revoke"
      )
    )
  )
  base <- check_oauth21(client)
  expect_true(base[["configuration_compliant"]])
  expect_true("par" %in% base[["operations"]])
  audience <- oauth21_finding(base, "jwt_audience.par")
  expect_identical(
    audience[["reference"]],
    "https://www.rfc-editor.org/rfc/rfc10070.html#section-5"
  )
  expect_identical(audience[["requirement_source"]], "jwt_client_authentication")
  expect_false("revocation" %in% base[["operations"]])
  report <- check_oauth21(
    client,
    context = list(operations = c("revocation", "introspection"))
  )
  expect_false(report[["configuration_compliant"]])
  expect_identical(
    oauth21_finding(report, "jwt_audience.revocation")[["status"]],
    "fail"
  )
  effective <- endpoint_auth_client(client, "revocation")
  jwt <- apply_direct_client_auth(
    httr2::request(client@provider@revocation_url),
    list(),
    effective,
    "revocation"
  )[["params"]][["client_assertion"]]
  expect_identical(
    parse_jwt_payload(jwt)[["aud"]],
    client@provider@revocation_url
  )
  client@endpoint_auth <- list(revocation = list(token_auth_style = "header"))
  report <- check_oauth21(client, context = list(operations = "revocation"))
  expect_true(report[["configuration_compliant"]])
  expect_identical(
    oauth21_finding(report, "jwt_audience.revocation")[["status"]],
    "not_applicable"
  )
  client@provider@endpoint_auth_metadata <- list(
    introspection = list(methods = "client_secret_basic", signing_algs = NULL)
  )
  report <- check_oauth21(client, context = list(operations = "introspection"))
  expect_true(report[["configuration_compliant"]])
  expect_identical(
    oauth21_endpoint_settings(client, client@provider, "introspection")[[
      "style"
    ]],
    endpoint_auth_client(client, "introspection")@provider@token_auth_style
  )
  client@endpoint_auth <- list(
    introspection = list(token_auth_style = "private_key_jwt")
  )
  expect_false(
    check_oauth21(
      client,
      context = list(operations = "introspection")
    )[["configuration_compliant"]]
  )
})

test_that("selected HTTP endpoints fail while unused allowances and aliases do not", {
  withr::local_options(list(shinyOAuth.tls_min_version = "1.2"))
  client <- oauth21_test_client(list(token_url = "http://localhost:8000/token"))
  expect_false(check_oauth21(client)[["configuration_compliant"]])
  client <- oauth21_test_client(list(
    revocation_url = "http://localhost:8000/revoke"
  ))
  expect_true(check_oauth21(client)[["configuration_compliant"]])
  expect_false(
    check_oauth21(
      client,
      context = list(operations = "revocation")
    )[["configuration_compliant"]]
  )
  client <- oauth21_test_client(list(
    mtls_endpoint_aliases = list(token_endpoint = "http://localhost:8000/token")
  ))
  expect_true(check_oauth21(client)[["configuration_compliant"]])
  client@redirect_uri <- "http://127.0.0.1:8100/callback"
  expect_true(check_oauth21(client)[["configuration_compliant"]])
  expect_false(oauth21_redirect_ok(
    "https://name:password@app.example/callback"
  ))
  expect_false(oauth21_redirect_ok("http://app.example/callback"))
  expect_false(oauth21_redirect_ok("https://app.example/callback#fragment"))
  expect_false(oauth21_https("https://name:password@issuer.example/token"))
})

test_that("mTLS endpoint selection is shared with request construction", {
  withr::local_options(list(shinyOAuth.tls_min_version = "1.2"))
  client <- oauth21_test_client(
    list(
      token_auth_style = "tls_client_auth",
      mtls_endpoint_aliases = list(
        token_endpoint = "http://localhost:8000/token"
      )
    ),
    mtls_client_cert_file = mtls_pem_fixture("client-cert.pem"),
    mtls_client_key_file = mtls_pem_fixture("client-key.pem")
  )
  report <- check_oauth21(client)
  expect_false(report[["configuration_compliant"]])
  expect_identical(oauth21_finding(report, "https.token")[["status"]], "fail")
  expect_identical(
    oauth21_endpoint_settings(client, client@provider, "token")[["url"]],
    resolve_provider_endpoint_url(
      client@provider,
      "token_endpoint",
      client_uses_mtls_endpoint(client)
    )
  )
})

test_that("UserInfo assessment follows resource binding rather than token authentication", {
  local_options(shinyOAuth.tls_min_version = "1.2")
  for (canonical_https in c(FALSE, TRUE)) {
    canonical <- if (canonical_https) {
      "https://issuer.example/userinfo"
    } else {
      "http://localhost:9876/userinfo"
    }
    alias <- if (canonical_https) {
      "http://localhost:9877/userinfo"
    } else {
      "https://mtls.issuer.example/userinfo"
    }
    client <- oauth21_test_client(
      list(
        token_auth_style = "tls_client_auth",
        use_nonce = FALSE,
        userinfo_url = canonical,
        mtls_endpoint_aliases = list(userinfo_endpoint = alias)
      ),
      mtls_client_cert_file = mtls_pem_fixture("client-cert.pem"),
      mtls_client_key_file = mtls_pem_fixture("client-key.pem")
    )
    seen <- NULL
    local_mocked_bindings(req_with_retry = function(req, ...) {
      seen <<- req
      httr2::response(
        status = 200L,
        headers = list("content-type" = "application/json"),
        body = charToRaw('{"sub":"user"}')
      )
    })
    get_userinfo(
      client,
      OAuthToken(access_token = "opaque", token_type = "Bearer")
    )
    settings <- oauth21_endpoint_settings(client, client@provider, "userinfo")
    expect_identical(settings[["url"]], seen[["url"]])
    expect_false(settings[["mtls"]])
    expect_null(seen[["options"]][["sslcert"]])
    report <- check_oauth21(client, context = list(operations = "userinfo"))
    expect_identical(
      oauth21_finding(report, "https.userinfo")[["status"]],
      if (canonical_https) "unknown" else "fail"
    )
    expect_identical(
      report[["configuration_compliant"]],
      if (canonical_https) NA else FALSE
    )
    report <- check_oauth21(
      client@provider,
      context = list(operations = "userinfo")
    )
    expect_identical(
      oauth21_finding(report, "https.userinfo")[["status"]],
      "unknown"
    )
    client@provider@mtls_client_certificate_bound_access_tokens <- TRUE
    client@mtls_certificate_bound_access_tokens <- TRUE
    settings <- oauth21_endpoint_settings(client, client@provider, "userinfo")
    expect_identical(settings[["url"]], alias)
    expect_true(settings[["mtls"]])
    expect_identical(settings[["https"]], !canonical_https)
  }
})

test_that("the package TLS floor applies even with older linked curl defaults", {
  client <- oauth21_test_client()
  withr::local_options(list(shinyOAuth.tls_min_version = NULL))
  local_mocked_bindings(
    curl_version = function() {
      list(version = "8.15.0", ssl_version = "OpenSSL/3")
    },
    .package = "curl"
  )
  expect_true(check_oauth21(client)[["configuration_compliant"]])
  withr::local_options(list(shinyOAuth.tls_min_version = "1.2"))
  expect_true(check_oauth21(client)[["configuration_compliant"]])
  withr::local_options(list(shinyOAuth.tls_min_version = "invalid"))
  expect_false(check_oauth21(client)[["configuration_compliant"]])
  withr::local_options(list(shinyOAuth.tls_min_version = NULL))
  local_mocked_bindings(
    curl_version = function() {
      list(version = "8.16.0", ssl_version = "OpenSSL/3")
    },
    .package = "curl"
  )
  expect_true(check_oauth21(client)[["configuration_compliant"]])
})

test_that("the no-PKCE exception distinguishes ineligible, unresolved and declared prerequisites", {
  withr::local_options(list(shinyOAuth.tls_min_version = "1.2"))
  client <- oauth21_test_client(
    list(token_auth_style = "header", use_pkce = FALSE),
    client_secret = strrep("s", 32)
  )
  expect_false(
    check_oauth21(
      client,
      context = list(nonce_exception = TRUE)
    )[["configuration_compliant"]]
  )
  client <- oauth21_test_client(
    list(
      token_auth_style = "header",
      use_pkce = FALSE,
      issuer = "https://issuer.example",
      jwks_uri = "https://issuer.example/jwks"
    ),
    client_secret = strrep("s", 32),
    scopes = "openid"
  )
  expect_identical(check_oauth21(client)[["configuration_compliant"]], NA)
  expect_false(
    check_oauth21(
      client,
      context = list(nonce_exception = FALSE)
    )[["configuration_compliant"]]
  )
  report <- check_oauth21(client, context = list(nonce_exception = TRUE))
  expect_true(report[["configuration_compliant"]])
  expect_identical(
    oauth21_finding(report, "pkce.method")[["evidence_source"]],
    "configuration_and_declared_context"
  )
  # Nonce use itself makes the ID token mandatory in verify_token_set().
  client@provider@id_token_required <- FALSE
  expect_true(
    check_oauth21(
      client,
      context = list(nonce_exception = TRUE)
    )[["configuration_compliant"]]
  )
  expect_identical(
    oauth21_finding(report, "pkce.exception_assurance")[["status"]],
    "unknown"
  )
  withr::local_options(list(shinyOAuth.skip_id_sig = TRUE))
  expect_false(
    check_oauth21(
      client,
      context = list(nonce_exception = TRUE)
    )[["configuration_compliant"]]
  )
})

test_that("issuer participation respects single-server opt-out and advertised support", {
  withr::local_options(list(shinyOAuth.tls_min_version = "1.2"))
  client <- oauth21_test_client(
    list(
      issuer = "https://issuer.example",
      infer_oidc_from_issuer = FALSE,
      authorization_response_iss_parameter_supported = TRUE
    ),
    enforce_callback_issuer = FALSE
  )
  expect_true(check_oauth21(client)[["configuration_compliant"]])
  client@compare_callback_issuer <- TRUE
  expect_false(check_oauth21(client)[["configuration_compliant"]])
  client@enforce_callback_issuer <- TRUE
  client@authorization_server_mode <- "multi_issuer"
  expect_true(check_oauth21(client)[["configuration_compliant"]])
  client <- oauth21_test_client(
    authorization_server_mode = "multi_redirect_uri",
    authorization_server_redirect_uris = c(
      "https://app.example/callback",
      "https://app.example/second"
    )
  )
  expect_true(check_oauth21(client)[["configuration_compliant"]])
})

test_that("parameter assessment preserves repeatable extensions and defers dynamic values", {
  withr::local_options(list(shinyOAuth.tls_min_version = "1.2"))
  client <- oauth21_test_client(
    list(
      auth_url = "https://issuer.example/auth?client_id=client&routing=one&routing=two"
    ),
    resource = c("https://api.example/one", "https://api.example/two")
  )
  expect_true(check_oauth21(client)[["configuration_compliant"]])
  client@provider@auth_url <- "https://issuer.example/auth?client_id=different"
  expect_false(check_oauth21(client)[["configuration_compliant"]])
  client@provider@auth_url <- "https://issuer.example/auth?state=future"
  expect_identical(check_oauth21(client)[["configuration_compliant"]], NA)
  client@provider@auth_url <- "https://issuer.example/auth?Client_id=unrelated"
  expect_true(check_oauth21(client)[["configuration_compliant"]])
  withr::local_options(list(
    shinyOAuth.unblock_auth_params = c("scope", "redirect_uri")
  ))
  client@provider@extra_auth_params <- list(scope = "custom")
  expect_true(check_oauth21(client)[["configuration_compliant"]])
  client@provider@extra_auth_params <- list(
    redirect_uri = "https://app.example/different"
  )
  expect_false(check_oauth21(client)[["configuration_compliant"]])
})

test_that("active relaxations and capacity findings have appropriate applicability", {
  withr::local_options(list(shinyOAuth.tls_min_version = "1.2"))
  client <- oauth21_test_client()
  withr::local_options(list(
    shinyOAuth.callback_max_code_bytes = 4096,
    shinyOAuth.allow_non_atomic_state_store = TRUE,
    shinyOAuth.skip_id_sig = TRUE,
    shinyOAuth.unblock_token_headers = "authorization",
    shinyOAuth.allow_redirect = TRUE
  ))
  report <- check_oauth21(client)
  expect_true(report[["configuration_compliant"]])
  expect_identical(
    oauth21_finding(report, "callback.capacity")[["status"]],
    "fail"
  )
  expect_false(oauth21_finding(report, "callback.capacity")[[
    "affects_verdict"
  ]])
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))
  expect_false(check_oauth21(client)[["configuration_compliant"]])
  local_mocked_bindings(.is_test_or_interactive = function() FALSE)
  expect_true(check_oauth21(client)[["configuration_compliant"]])
})

test_that("assessment recommendations preserve valid legacy configurations and identify owners", {
  withr::local_options(shinyOAuth.tls_min_version = "1.2")
  for (style in c("header", "body", "client_secret_jwt")) {
    client <- oauth21_test_client(
      list(
        token_auth_style = style,
        issuer = "https://issuer.example",
        infer_oidc_from_issuer = FALSE
      ),
      client_secret = strrep("s", 32),
      client_assertion_audience = "https://issuer.example"
    )
    report <- check_oauth21(client)
    expect_true(report[["configuration_compliant"]])
    advice <- oauth21_finding(report, "client_auth.asymmetric.token")
    expect_identical(advice[["status"]], "fail")
    expect_false(advice[["affects_verdict"]])
    expect_identical(advice[["requirement_source"]], "oauth_security_bcp")
    expect_identical(
      oauth21_finding(report, "refresh.public_client_protection")[["status"]],
      "not_applicable"
    )
  }
  client <- oauth21_test_client()
  client@redirect_uri <- "http://localhost:8100/callback"
  report <- check_oauth21(client)
  expect_true(report[["configuration_compliant"]])
  expect_identical(
    oauth21_finding(report, "redirect.loopback_literal")[["status"]],
    "fail"
  )
  client@redirect_uri <- "http://127.0.0.1:8100/callback"
  expect_identical(
    oauth21_finding(check_oauth21(client), "redirect.loopback_literal")[[
      "status"
    ]],
    "pass"
  )
  client <- oauth21_test_client(
    authorization_server_mode = "multi_redirect_uri",
    authorization_server_redirect_uris = c(
      "https://app.example/callback",
      "https://app.example/other"
    )
  )
  report <- check_oauth21(client)
  expect_true(report[["configuration_compliant"]])
  expect_identical(oauth21_finding(report, "issuer.mixup")[["status"]], "pass")
  expect_identical(
    oauth21_finding(report, "issuer.identification_recommended")[["status"]],
    "fail"
  )
  expect_identical(
    oauth21_finding(report, "refresh.public_client_protection")[["status"]],
    "unknown"
  )
  expect_match(
    oauth21_finding(report, "refresh.public_client_protection")[["reference"]],
    "section-4.3.1",
    fixed = TRUE
  )
  expect_identical(
    oauth21_finding(report, "tokens.application_policy")[["requirement"]],
    "info"
  )
  expect_identical(
    oauth21_finding(report, "tokens.application_policy")[[
      "requirement_source"
    ]],
    "application_policy"
  )
  for (id in c(
    "tokens.resource_server_validation",
    "tokens.early_invalidation"
  )) {
    row <- oauth21_finding(report, id)
    expect_identical(row[["requirement"]], "MUST")
    expect_identical(row[["scope"]], "external")
    expect_false(row[["affects_verdict"]])
  }
  for (id in c("callback.capacity", "transport.redirects")) {
    expect_identical(
      oauth21_finding(report, id)[["requirement_source"]],
      "package_policy"
    )
  }
  oidc <- oauth21_test_client(
    list(
      issuer = "https://issuer.example",
      jwks_uri = "https://issuer.example/keys",
      userinfo_url = "https://issuer.example/userinfo"
    ),
    scopes = "openid"
  )
  expect_identical(
    oauth21_finding(
      check_oauth21(oidc),
      "identity.userinfo_subject"
    )[["requirement_source"]],
    "oidc"
  )
})

test_that("capacity advice covers all callback field caps without changing verdicts", {
  withr::local_options(shinyOAuth.tls_min_version = "1.2")
  client <- oauth21_test_client()
  for (field in c(
    "code",
    "state",
    "error",
    "error_description",
    "error_uri",
    "iss",
    "browser_token",
    "form_post_handle",
    "form_post_id",
    "query",
    "form_post_body"
  )) {
    withr::with_options(
      stats::setNames(
        list(1),
        paste0("shinyOAuth.callback_max_", field, "_bytes")
      ),
      {
        report <- check_oauth21(client)
        expect_true(report[["configuration_compliant"]])
        expect_identical(
          oauth21_finding(report, "callback.capacity")[["status"]],
          "fail"
        )
      }
    )
  }
})

test_that("assessment has no protocol, random, cache, object or option side effects", {
  withr::local_options(list(
    shinyOAuth.tls_min_version = "1.2",
    shinyOAuth.expose_error_body = TRUE
  ))
  client <- oauth21_test_client(
    list(
      token_auth_style = "client_secret_jwt",
      issuer = "https://issuer.example",
      infer_oidc_from_issuer = FALSE,
      auth_url = "https://issuer.example/auth?tenant=URL-SENTINEL"
    ),
    client_secret = "SECRET-SENTINEL-01234567890123456789",
    client_assertion_audience = "https://issuer.example"
  )
  store_environment <- new.env(parent = baseenv())
  store_environment[["store_calls"]] <- 0L
  store <- evalq(
    list(
      get = function(key, missing = NULL) {
        store_calls <<- store_calls + 1L
        missing
      },
      set = function(key, value) {
        store_calls <<- store_calls + 1L
      },
      remove = function(key) {
        store_calls <<- store_calls + 1L
      },
      take = function(key, missing = NULL) {
        store_calls <<- store_calls + 1L
        missing
      }
    ),
    store_environment
  )
  client@state_store <- store
  forbidden <- function(...) {
    stop("assessment invoked a protocol or random operation")
  }
  local_mocked_bindings(
    prepare_call = forbidden,
    build_client_assertion = forbidden,
    endpoint_auth_client = forbidden,
    req_with_retry = forbidden,
    req_perform_bounded = forbidden,
    fetch_authorization_server_metadata = forbidden,
    string_digest = forbidden,
    err_config = forbidden,
    err_parse = forbidden
  )
  local_mocked_bindings(rand_bytes = forbidden, .package = "openssl")
  local_mocked_bindings(req_perform = forbidden, .package = "httr2")
  withr::local_seed(927L)
  rng <- .Random.seed
  before <- serialize(client, NULL)
  opts <- options()
  report <- expect_silent(check_oauth21(client))
  after <- serialize(client, NULL)
  after_options <- options()
  after_rng <- .Random.seed
  rendered <- paste(capture.output(print(report), str(report)), collapse = "\n")
  expect_false(grepl("SECRET-SENTINEL|URL-SENTINEL", rendered))
  expect_true(identical(after, before))
  expect_identical(after_options, opts)
  expect_identical(after_rng, rng)
  expect_identical(store_environment[["store_calls"]], 0L)
  expect_true(report[["configuration_compliant"]])
})

test_that("JARM and validated OIDC policies are assessed when selected", {
  withr::local_options(list(shinyOAuth.tls_min_version = "1.2"))
  client <- oauth21_test_client(
    list(
      issuer = "https://issuer.example",
      infer_oidc_from_issuer = FALSE,
      jwks_uri = "https://issuer.example/jwks",
      jarm_signing_alg_values_supported = "RS256"
    ),
    authorization_server_mode = "multi_issuer",
    response_mode = "query.jwt",
    jarm_signed_response_alg = "RS256"
  )
  report <- check_oauth21(client)
  expect_true(report[["configuration_compliant"]])
  expect_true("jwks" %in% report[["operations"]])
  expect_identical(
    oauth21_finding(report, "issuer.participation")[["status"]],
    "not_applicable"
  )
  client <- oauth21_test_client(
    list(
      issuer = "https://issuer.example",
      jwks_uri = "https://issuer.example/jwks",
      userinfo_url = "https://issuer.example/userinfo"
    ),
    scopes = "openid"
  )
  expect_true(check_oauth21(client)[["configuration_compliant"]])
  client@provider@userinfo_id_token_match <- FALSE
  expect_true(check_oauth21(client)[["configuration_compliant"]])
  withr::local_options(list(shinyOAuth.unblock_auth_params = "scope"))
  client@provider@extra_auth_params <- list(scope = "profile")
  expect_identical(
    oauth21_finding(check_oauth21(client), "parameters.authorization")[[
      "status"
    ]],
    "fail"
  )
})

test_that("HMAC-only JARM needs no JWKS but independent key operations still do", {
  withr::local_options(shinyOAuth.tls_min_version = "1.2")
  client <- oauth21_test_client(
    list(
      issuer = "https://issuer.example",
      infer_oidc_from_issuer = FALSE,
      jarm_signing_alg_values_supported = c("HS256", "RS256")
    ),
    client_secret = strrep("s", 32),
    response_mode = "query.jwt",
    jarm_signed_response_alg = "HS256"
  )
  local_mocked_bindings(
    fetch_jwks = function(...) stop("HMAC must not fetch keys"),
    .package = "shinyOAuth"
  )
  signed <- jose::jwt_encode_hmac(
    jose::jwt_claim(
      iss = client@provider@issuer,
      aud = client@client_id,
      exp = as.numeric(Sys.time()) + 60
    ),
    client@client_secret
  )
  expect_silent(verify_jarm_signature(client, signed, "HS256"))
  expect_true(check_oauth21(client)[["configuration_compliant"]])
  expect_false("jwks" %in% check_oauth21(client)[["operations"]])
  client@provider@jwks_uri <- "http://localhost:8000/keys"
  expect_true(check_oauth21(client)[["configuration_compliant"]])
  expect_false("jwks" %in% check_oauth21(client)[["operations"]])
  asymmetric <- client
  asymmetric@jarm_signed_response_alg <- "RS256"
  expect_identical(
    oauth21_finding(check_oauth21(asymmetric), "https.jwks")[["status"]],
    "fail"
  )
  client@provider@id_token_validation <- TRUE
  expect_identical(
    oauth21_finding(check_oauth21(client), "https.jwks")[["status"]],
    "fail"
  )
})

test_that("UserInfo assessment follows the validated baseline and call context", {
  withr::local_options(shinyOAuth.tls_min_version = "1.2")
  client <- oauth21_test_client(
    list(
      issuer = "https://issuer.example",
      jwks_uri = "https://issuer.example/keys",
      userinfo_url = "https://issuer.example/userinfo",
      userinfo_id_token_match = FALSE
    ),
    scopes = "openid"
  )
  finding <- function(context = list()) {
    oauth21_finding(
      check_oauth21(client, context = context),
      "identity.userinfo_subject"
    )[["status"]]
  }
  expect_identical(finding(), "pass")
  expect_identical(finding(list(operations = "userinfo")), "unknown")
  withr::local_options(shinyOAuth.skip_id_sig = TRUE)
  expect_identical(finding(), "fail")
  withr::local_options(shinyOAuth.skip_id_sig = FALSE)
  client@provider@use_nonce <- FALSE
  client@provider@id_token_validation <- FALSE
  expect_identical(finding(), "fail")
  client@provider@id_token_validation <- TRUE
  client@provider@userinfo_id_token_match <- TRUE
  expect_identical(finding(list(operations = "userinfo")), "pass")
})

test_that("encrypted Request Objects assess the actual recipient key source without IO", {
  withr::local_options(shinyOAuth.tls_min_version = "1.2")
  key <- openssl::rsa_keygen()
  client <- oauth21_test_client(
    list(issuer = "https://issuer.example", infer_oidc_from_issuer = FALSE),
    request_object_mode = "request",
    client_assertion_private_key = key,
    client_assertion_alg = "RS256",
    request_object_encryption_alg = "RSA-OAEP",
    request_object_encryption_enc = "A128CBC-HS256"
  )
  explicit <- client
  explicit@provider@request_object_encryption_jwk <- key[["pubkey"]]
  local_mocked_bindings(
    fetch_jwks = function(...) stop("assessment must not retrieve keys"),
    normalize_jwe_recipient_public_key = function(...) {
      stop("assessment must not load keys")
    },
    .package = "shinyOAuth"
  )
  expect_identical(
    oauth21_finding(check_oauth21(client), "https.jwks")[["status"]],
    "unknown"
  )
  client@provider@jwks_uri <- "http://localhost:8000/keys"
  expect_identical(
    oauth21_finding(check_oauth21(client), "https.jwks")[["status"]],
    "fail"
  )
  client@provider@jwks_uri <- "https://issuer.example/keys"
  expect_identical(
    oauth21_finding(check_oauth21(client), "https.jwks")[["status"]],
    "pass"
  )
  expect_false("jwks" %in% check_oauth21(explicit)[["operations"]])
  expect_true(check_oauth21(explicit)[["configuration_compliant"]])
})

test_that("private-key assessment does not probe signatures or require optional extensions", {
  withr::local_options(list(shinyOAuth.tls_min_version = "1.2"))
  client <- oauth21_test_client(
    list(
      issuer = "https://issuer.example",
      infer_oidc_from_issuer = FALSE,
      token_auth_style = "private_key_jwt"
    ),
    client_assertion_private_key = openssl::ec_keygen(),
    client_assertion_audience = "https://issuer.example",
    client_assertion_typ = "client-authentication+jwt"
  )
  local_mocked_bindings(
    jwt_encode_sig = function(...) stop("must not sign"),
    .package = "jose"
  )
  report <- check_oauth21(client)
  expect_true(report[["configuration_compliant"]])
  expect_false(any(grepl("BEGIN|PRIVATE KEY", unlist(report[["checks"]]))))
  expect_identical(
    oauth21_finding(report, "jwt_audience.token")[["status"]],
    "pass"
  )
  for (style in c("header", "body")) {
    ordinary <- oauth21_test_client(
      list(token_auth_style = style),
      client_secret = "secret"
    )
    expect_true(check_oauth21(ordinary)[["configuration_compliant"]])
  }
})

test_that("assessment canonicalizes local HMAC algorithm names for every endpoint", {
  withr::local_options(list(shinyOAuth.tls_min_version = "1.2"))
  client <- oauth21_test_client(
    list(
      issuer = "https://issuer.example",
      infer_oidc_from_issuer = FALSE,
      token_auth_style = "client_secret_jwt",
      token_endpoint_auth_signing_alg_values_supported = "HS256",
      introspection_url = "https://issuer.example/introspect",
      revocation_url = "https://issuer.example/revoke",
      par_url = "https://issuer.example/par",
      endpoint_auth_metadata = list(
        introspection = list(
          methods = "client_secret_jwt",
          signing_algs = "HS256"
        ),
        revocation = list(methods = "client_secret_jwt", signing_algs = "HS256")
      )
    ),
    client_secret = strrep("s", 32),
    client_assertion_alg = "hs256",
    client_assertion_audience = "https://issuer.example",
    endpoint_auth = list(introspection = list(client_assertion_alg = " hs256 "))
  )
  report <- check_oauth21(
    client,
    context = list(operations = c("introspection", "revocation"))
  )
  expect_true(report[["configuration_compliant"]])
  for (endpoint in c("token", "par", "introspection", "revocation")) {
    expect_identical(
      oauth21_finding(report, paste0("client_auth.", endpoint))[["status"]],
      "pass"
    )
    effective <- endpoint_auth_client(client, endpoint)
    jwt <- build_client_assertion(effective, client@provider@issuer)
    expect_identical(parse_jwt_header(jwt)[["alg"]], "HS256")
  }
})

test_that("assessment checks private-key endpoint overrides without signing", {
  withr::local_options(list(shinyOAuth.tls_min_version = "1.2"))
  key <- openssl::read_key(mtls_pem_fixture("client-key.pem"))
  client <- oauth21_test_client(
    list(
      issuer = "https://issuer.example",
      infer_oidc_from_issuer = FALSE,
      introspection_url = "https://issuer.example/introspect"
    ),
    introspect = TRUE,
    endpoint_auth = list(
      introspection = list(
        token_auth_style = "private_key_jwt",
        client_assertion_private_key = key,
        client_assertion_alg = "ES256",
        client_assertion_audience = "https://issuer.example"
      )
    )
  )
  expect_error(endpoint_auth_client(client, "introspection"), "incompatible")
  report <- check_oauth21(client)
  expect_false(report[["configuration_compliant"]])
  expect_identical(
    oauth21_finding(report, "client_auth.introspection")[["status"]],
    "fail"
  )
  local_mocked_bindings(
    jwt_encode_sig = function(...) stop("must not sign"),
    .package = "jose"
  )
  local_mocked_bindings(
    rand_bytes = function(...) stop("must not draw randomness"),
    .package = "openssl"
  )
  client@endpoint_auth[["introspection"]][["client_assertion_alg"]] <- "rs256"
  expect_true(check_oauth21(client)[["configuration_compliant"]])
  client@endpoint_auth[["introspection"]][[
    "client_assertion_private_key"
  ]] <- openssl::write_pem(
    key
  )
  report <- check_oauth21(client)
  expect_identical(report[["configuration_compliant"]], NA)
  expect_identical(
    oauth21_finding(report, "client_auth.introspection")[["status"]],
    "unknown"
  )
  expect_identical(private_key_jws_alg_compatibility(list(), "RS256"), NA)
})

test_that("assessment and PEM mTLS construction agree on the active backend", {
  withr::local_options(list(shinyOAuth.tls_min_version = "1.2"))
  client <- oauth21_test_client(
    list(token_auth_style = "tls_client_auth"),
    mtls_client_cert_file = mtls_pem_fixture("client-cert.pem"),
    mtls_client_key_file = mtls_pem_fixture("client-key.pem")
  )
  for (backend in c("(OpenSSL/3.5.0) Schannel", "OpenSSL/3.5.0 (Schannel)")) {
    local_mocked_bindings(
      curl_version = function() list(ssl_version = backend),
      .package = "curl"
    )
    supported <- startsWith(backend, "OpenSSL")
    report <- check_oauth21(client)
    expect_identical(report[["configuration_compliant"]], if (supported) NA else FALSE)
    expect_identical(
      oauth21_finding(report, "client_auth.token")[["status"]],
      if (supported) "unknown" else "fail"
    )
    expect_identical(
      oauth21_finding(report, "mtls.backend.token")[["status"]],
      if (supported) "pass" else "fail"
    )
    expect_identical(
      oauth21_finding(report, "mtls.backend.token")[["requirement_source"]],
      "package_policy"
    )
    expect_identical(
      oauth21_finding(report, "mtls.backend.token")[["evidence_source"]],
      "runtime"
    )
    request <- httr2::request(client@provider@token_url)
    if (supported) {
      expect_silent(req_apply_mtls_client_certificate(request, client))
    } else {
      expect_error(
        req_apply_mtls_client_certificate(request, client),
        "OpenSSL curl backend"
      )
    }
  }
})

test_that("mTLS assessment does not attest to uninspected file-backed credentials", {
  local_options(shinyOAuth.tls_min_version = "1.2")
  for (style in c("tls_client_auth", "self_signed_tls_client_auth")) {
    key_file <- tempfile(fileext = ".pem")
    withr::defer(unlink(key_file))
    file.copy(mtls_pem_fixture("client-key.pem"), key_file)
    client <- oauth21_test_client(
      list(token_auth_style = style),
      mtls_client_cert_file = mtls_pem_fixture("client-cert.pem"),
      mtls_client_key_file = key_file
    )
    edited <- client
    edited@mtls_client_key_file <- mtls_pem_fixture("ed25519-client-key.pem")
    direct <- do.call(OAuthClient, S7::props(edited))
    # An existing client also becomes invalid when the file is rotated in place.
    file.copy(mtls_pem_fixture("ed25519-client-key.pem"), key_file, overwrite = TRUE)
    for (invalid in list(edited, direct, client)) {
      expect_silent(S7::validate(invalid))
      report <- check_oauth21(invalid)
      expect_identical(report[["configuration_compliant"]], NA)
      for (id in c("client_auth.token", "mtls.credentials.token")) {
        finding <- oauth21_finding(report, id)
        expect_identical(finding[["status"]], "unknown")
        expect_true(finding[["affects_verdict"]])
      }
      expect_error(
        req_apply_mtls_client_certificate(
          httr2::request(invalid@provider@token_url),
          invalid
        ),
        "certificate matching"
      )
    }
  }
})

test_that("mTLS credential assessment includes overrides and bound UserInfo without IO", {
  local_options(shinyOAuth.tls_min_version = "1.2")
  credentials <- list(
    token_auth_style = "tls_client_auth",
    mtls_client_cert_file = mtls_pem_fixture("client-cert.pem"),
    mtls_client_key_file = mtls_pem_fixture("client-key.pem")
  )
  client <- oauth21_test_client(
    list(
      par_url = "https://issuer.example/par",
      introspection_url = "https://issuer.example/introspect",
      revocation_url = "https://issuer.example/revoke"
    ),
    endpoint_auth = list(
      par = credentials,
      introspection = credentials,
      revocation = credentials
    )
  )
  bound <- oauth21_test_client(
    list(
      userinfo_url = "https://issuer.example/userinfo",
      mtls_client_certificate_bound_access_tokens = TRUE
    ),
    mtls_client_cert_file = credentials[["mtls_client_cert_file"]],
    mtls_client_key_file = credentials[["mtls_client_key_file"]],
    mtls_certificate_bound_access_tokens = TRUE
  )
  local_mocked_bindings(
    read_keyed_client_certificate = function(...) stop("must not load credentials"),
    tls_client_cert_thumbprint_s256 = function(...) stop("must not use the cache")
  )
  report <- expect_silent(check_oauth21(
    client,
    context = list(operations = c("introspection", "revocation"))
  ))
  expect_identical(report[["configuration_compliant"]], NA)
  expect_identical(oauth21_finding(report, "client_auth.token")[["status"]], "pass")
  for (endpoint in c("par", "introspection", "revocation")) {
    for (prefix in c("client_auth.", "mtls.credentials.")) {
      expect_identical(
        oauth21_finding(report, paste0(prefix, endpoint))[["status"]],
        "unknown"
      )
    }
  }
  report <- expect_silent(check_oauth21(
    bound,
    context = list(operations = "userinfo")
  ))
  expect_identical(report[["configuration_compliant"]], NA)
  expect_identical(
    oauth21_finding(report, "mtls.credentials.userinfo")[["status"]],
    "unknown"
  )
  report <- check_oauth21(oauth_provider(
    name = "Provider-only mTLS",
    auth_url = "https://issuer.example/auth",
    token_url = "https://issuer.example/token",
    token_auth_style = "tls_client_auth"
  ))
  expect_identical(
    oauth21_finding(report, "mtls.credentials.token")[["status"]],
    "unknown"
  )
})

test_that("development bypass assessment follows legacy numeric flag semantics", {
  withr::local_options(list(
    shinyOAuth.tls_min_version = "1.2",
    shinyOAuth.skip_browser_token = 1
  ))
  client <- oauth21_test_client()
  expect_true(allow_skip_browser_token())
  expect_false(check_oauth21(client)[["configuration_compliant"]])
  withr::local_options(list(shinyOAuth.skip_browser_token = NA))
  expect_identical(check_oauth21(client)[["configuration_compliant"]], NA)
  withr::local_options(list(
    shinyOAuth.skip_browser_token = 0,
    shinyOAuth.skip_id_sig = 1
  ))
  expect_true(check_oauth21(client)[["configuration_compliant"]])
  client <- oauth21_test_client(
    list(
      issuer = "https://issuer.example",
      jwks_uri = "https://issuer.example/jwks"
    ),
    scopes = "openid"
  )
  expect_true(allow_skip_signature())
  expect_false(check_oauth21(client)[["configuration_compliant"]])
})

test_that("malformed API arguments are programming errors with redacted diagnostics", {
  client <- oauth21_test_client()
  expect_error(check_oauth21(list(secret = "SENTINEL")), "config must")
  expect_error(
    check_oauth21(client, draft = "draft-ietf-oauth-v2-1-15"),
    "Unsupported draft"
  )
  expect_error(
    check_oauth21(client, context = list(secret = "SENTINEL")),
    "context must"
  )
  expect_error(
    check_oauth21(client, context = list(operations = "unknown")),
    "operations must"
  )
  expect_error(
    check_oauth21(client, context = list(nonce_exception = NA)),
    "single non-NA logical"
  )
})
test_that("assessment reports compatibility with missing token types", {
  withr::local_options(list(shinyOAuth.tls_min_version = "1.2"))
  client <- oauth21_test_client()
  verdict <- check_oauth21(client)[["configuration_compliant"]]
  client@provider@allow_missing_token_type <- TRUE
  report <- check_oauth21(client)
  finding <- oauth21_finding(report, "tokens.validation")
  expect_identical(finding[["status"]], "warn")
  expect_false(finding[["affects_verdict"]])
  expect_identical(report[["configuration_compliant"]], verdict)
  expect_match(finding[["remediation"]], "allow_missing_token_type")
  expect_identical(
    oauth21_finding(check_oauth21(client@provider), "tokens.validation")[[
      "status"
    ]],
    "warn"
  )
  client@dpop_private_key <- openssl::rsa_keygen()
  expect_identical(
    oauth21_finding(check_oauth21(client), "tokens.validation")[["status"]],
    "pass"
  )
})
