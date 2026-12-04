run_strict_as <- function(alg) {
  client_secret <- paste(format(openssl::rand_bytes(32L)), collapse = "")
  fixture <- strict_as_fixture(alg, client_secret = client_secret)
  root <- fixture[["root"]]
  issuer <- fixture[["issuer"]]
  signing_key <- fixture[["signing_key"]]
  provider <- shinyOAuth::oauth_provider(
    name = "strict-as",
    issuer = issuer,
    auth_url = paste0(issuer, "/authorize"),
    token_url = paste0(issuer, "/token"),
    jwks_uri = paste0(issuer, "/jwks"),
    token_auth_style = "public",
    use_nonce = FALSE,
    id_token_required = FALSE,
    id_token_validation = FALSE,
    userinfo_required = FALSE,
    signed_request_object_required = TRUE,
    request_parameter_supported = TRUE,
    request_object_signing_alg_values_supported = alg,
    allowed_token_types = c("Bearer", "DPoP")
  )
  client <- shinyOAuth::oauth_client(
    provider,
    client_id = "client",
    client_secret = "",
    redirect_uri = "https://app.example.com/callback",
    scopes = "openid",
    client_assertion_private_key = signing_key,
    request_object_mode = "request",
    request_object_signing_alg = alg
  )
  browser <- strrep("ab", 64)
  get <- function(url) {
    if (is.list(url)) {
      fields <- stats::setNames(
        lapply(url[["fields"]], `[[`, "value"),
        vapply(url[["fields"]], `[[`, "", "name")
      )
      testthat::expect_identical(url[["method"]], "POST")
      request <- do.call(
        httr2::req_body_form,
        c(list(httr2::request(url[["url"]])), fields)
      )
    } else {
      request <- httr2::request(url)
    }
    request |>
      httr2::req_options(
        cainfo = file.path(root, "ca.pem"),
        followlocation = FALSE
      ) |>
      httr2::req_error(is_error = function(resp) FALSE) |>
      httr2::req_perform()
  }
  query <- function(url) httr2::url_parse(url)[["query"]]
  authorization_input <- function(params, method) {
    endpoint <- paste0(issuer, "/authorize")
    if (method == "GET") {
      return(paste0(endpoint, "?", httr2::url_query_build(params)))
    }
    list(
      method = "POST",
      url = endpoint,
      fields = lapply(names(params), function(name) {
        list(name = name, value = params[[name]])
      })
    )
  }
  # Required signing is an AS policy, independently enforced before code issue.
  unsigned <- get(paste0(
    issuer,
    "/authorize?",
    httr2::url_query_build(list(
      client_id = "client",
      response_type = "code",
      redirect_uri = client@redirect_uri
    ))
  ))
  testthat::expect_identical(httr2::resp_status(unsigned), 400L)
  testthat::expect_identical(
    httr2::resp_body_json(unsigned)[["reason"]],
    "signed_request_required"
  )
  url <- shinyOAuth::prepare_call(client, browser_token = browser)
  original <- shinyOAuth:::parse_jwt_payload(query(url)[["request"]])
  for (field in c("iss", "aud", "exp")) {
    claims <- original
    claims[[field]] <- switch(
      field,
      iss = "wrong",
      aud = "https://wrong.example.com",
      exp = as.numeric(Sys.time()) - 1
    )
    jwt <- jose::jwt_encode_sig(
      do.call(jose::jwt_claim, claims),
      key = signing_key,
      size = if (alg == "RS384") 384 else 256,
      header = list(alg = alg)
    )
    response <- get(paste0(
      issuer,
      "/authorize?",
      httr2::url_query_build(list(client_id = "client", request = jwt))
    ))
    testthat::expect_identical(httr2::resp_status(response), 400L)
    testthat::expect_identical(
      httr2::resp_body_json(response)[["reason"]],
      switch(
        field,
        iss = "jar_issuer",
        aud = "jar_audience",
        exp = "jar_expired"
      )
    )
  }
  first <- get(url)
  testthat::expect_identical(httr2::resp_status(first), 302L)
  replay <- get(url)
  testthat::expect_identical(
    httr2::resp_body_json(replay)[["reason"]],
    "jar_replay"
  )

  # Fresh valid signatures isolate the outer-ID requirement from JAR replay,
  # signature and claim checks. PAR references retain their handle on rejection.
  for (method in c("GET", "POST")) {
    for (use_par in c(FALSE, TRUE)) {
      configured <- client
      if (use_par) {
        configured@provider@par_url <- paste0(issuer, "/par")
      }
      for (variant in c("missing", "empty", "mismatched")) {
        params <- query(shinyOAuth::prepare_call(
          configured,
          browser_token = browser
        ))
        params[["client_id"]] <- switch(
          variant,
          missing = NULL,
          empty = "",
          mismatched = "attacker"
        )
        response <- get(authorization_input(params, method))
        testthat::expect_identical(
          httr2::resp_status(response),
          400L,
          info = paste(alg, method, use_par, variant)
        )
        testthat::expect_identical(
          httr2::resp_body_json(response)[["reason"]],
          "authorization_client_id"
        )
        if (use_par) {
          params[["client_id"]] <- "client"
          response <- get(authorization_input(params, method))
          testthat::expect_identical(httr2::resp_status(response), 302L)
          replay <- get(authorization_input(params, method))
          testthat::expect_identical(
            httr2::resp_body_json(replay)[["reason"]],
            "par_replay"
          )
        }
      }
    }
  }

  for (authorization_method in c("GET", "POST")) {
    for (mode in c(
      "dpop",
      "dpop-par",
      "mtls",
      "mtls-par",
      "jarm",
      "jarm-par",
      "jwt-legacy",
      "jwt-legacy-par",
      "jwt-oauth21",
      "jwt-oauth21-par",
      "jwt-oauth21-hmac",
      "jwt-oauth21-hmac-par"
    )) {
      configured <- client
      jwt_profile <- startsWith(mode, "jwt-")
      if (jwt_profile) {
        profile <- sub("-par$", "", substring(mode, 5L))
        symmetric <- identical(profile, "oauth21-hmac")
        assertion_alg <- if (symmetric) "HS256" else alg
        if (symmetric) {
          configured@client_secret <- client_secret
        }
        configured@provider@infer_oidc_from_issuer <- FALSE
        configured@client_assertion_alg <- assertion_alg
        configured@provider@token_auth_style <- if (symmetric) {
          "client_secret_jwt"
        } else {
          "private_key_jwt"
        }
        configured@provider@token_endpoint_auth_signing_alg_values_supported <- assertion_alg
        configured@scopes <- paste0("jwt-", profile)
        configured@provider@introspection_url <- paste0(
          issuer,
          "/",
          profile,
          "/introspect"
        )
        configured@provider@revocation_url <- paste0(
          issuer,
          "/",
          profile,
          "/revoke"
        )
        if (profile != "legacy") {
          configured@client_assertion_audience <- issuer
          configured@client_assertion_typ <- "client-authentication+jwt"
        }
      }
      if (grepl("dpop", mode)) {
        configured@dpop_private_key <- openssl::ec_keygen("P-256")
        configured@dpop_require_access_token <- TRUE
      }
      if (grepl("mtls", mode)) {
        configured@scopes <- c("openid", "mtls")
        S7::props(configured) <- list(
          mtls_client_cert_file = file.path(root, "client.pem"),
          mtls_client_key_file = file.path(root, "client-key.pem"),
          mtls_client_ca_file = file.path(root, "ca.pem")
        )
        configured@provider@token_auth_style <- "tls_client_auth"
        configured@provider@mtls_client_certificate_bound_access_tokens <- TRUE
        configured@mtls_certificate_bound_access_tokens <- TRUE
      }
      if (grepl("par", mode)) {
        configured@provider@par_url <- paste0(issuer, "/par")
      }
      if (startsWith(mode, "jarm")) {
        configured@response_mode <- "query.jwt"
        configured@jarm_signed_response_alg <- alg
      }
      if (jwt_profile) {
        assessment <- shinyOAuth::check_oauth21(
          configured,
          context = list(operations = c("introspection", "revocation"))
        )
        testthat::expect_identical(
          assessment[["configuration_compliant"]],
          profile != "legacy"
        )
      }
      configured@authorization_method <- authorization_method
      url <- if (authorization_method == "POST") {
        shinyOAuth::prepare_authorization_request(
          configured,
          browser_token = browser
        )
      } else {
        shinyOAuth::prepare_call(configured, browser_token = browser)
      }
      response <- get(url)
      testthat::expect_identical(
        httr2::resp_status(response),
        302L,
        info = mode
      )
      testthat::expect_identical(
        httr2::resp_header(response, "x-fixture-authorization-method"),
        authorization_method
      )
      callback <- query(httr2::resp_header(response, "location"))
      if (!startsWith(mode, "jarm") && !jwt_profile) {
        state <- shinyOAuth:::state_payload_decrypt_validate(
          configured,
          callback[["state"]]
        )
        saved <- shinyOAuth:::state_store_get(configured, state[["state"]])
        unbound <- httr2::request(paste0(issuer, "/token")) |>
          httr2::req_options(cainfo = file.path(root, "ca.pem")) |>
          httr2::req_body_form(
            grant_type = "authorization_code",
            client_id = "client",
            code = callback[["code"]],
            redirect_uri = configured@redirect_uri,
            code_verifier = saved[["pkce_code_verifier"]]
          ) |>
          httr2::req_error(is_error = function(resp) FALSE) |>
          httr2::req_perform()
        testthat::expect_identical(httr2::resp_status(unbound), 400L)
        testthat::expect_identical(
          httr2::resp_body_json(unbound)[["reason"]],
          if (grepl("dpop", mode)) "dpop_required" else "mtls_certificate"
        )
      }
      if (startsWith(mode, "jarm")) {
        token <- NULL
        shiny::testServer(
          shinyOAuth::oauth_module_server,
          args = list(id = "auth", client = configured, auto_redirect = FALSE),
          {
            session[["setInputs"]](shinyOAuth_sid = browser)
            values[[".process_query"]](paste0(
              "?",
              httr2::url_query_build(callback)
            ))
            session[["flushReact"]]()
            testthat::expect_null(values[["error"]])
            token <<- values[["token"]]
          }
        )
      } else {
        token <- shinyOAuth:::handle_callback(
          configured,
          code = callback[["code"]],
          state = callback[["state"]],
          browser_token = browser,
          iss = callback[["iss"]]
        )
      }
      testthat::expect_true(
        S7::S7_inherits(token, shinyOAuth::OAuthToken),
        info = mode
      )
      testthat::expect_identical(
        token@token_type,
        if (grepl("dpop", mode)) "DPoP" else "Bearer"
      )
      testthat::expect_gt(token@expires_at, as.numeric(Sys.time()))
      if (jwt_profile) {
        refreshed <- shinyOAuth::refresh_token(configured, token, async = FALSE)
        testthat::expect_false(identical(
          refreshed@refresh_token,
          token@refresh_token
        ))
        testthat::expect_true(
          shinyOAuth::introspect_token(
            configured,
            refreshed,
            async = FALSE
          )[["active"]]
        )
        testthat::expect_true(
          shinyOAuth::revoke_token(
            configured,
            refreshed,
            token_kind = "access",
            async = FALSE
          )[["revoked"]]
        )
        testthat::expect_false(
          shinyOAuth::introspect_token(
            configured,
            refreshed,
            async = FALSE
          )[["active"]]
        )
      }
    }
  }
}

for (alg in c("RS256", "RS384")) {
  testthat::test_that(
    paste(
      "independent AS enforces",
      alg,
      "JAR, protected flows and both JWT authentication methods"
    ),
    run_strict_as(alg)
  )
}
