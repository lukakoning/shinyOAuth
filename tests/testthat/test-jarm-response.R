make_jarm_test_client <- function(
  response_mode = "query.jwt",
  jarm_signed_response_alg = "RS256",
  jarm_encrypted_response_alg = NULL,
  jarm_encrypted_response_enc = NULL,
  jarm_decryption_private_key = NULL,
  jarm_decryption_private_key_kid = NULL,
  jarm_max_lifetime = 600,
  provider_jarm_tolerate_duplicate_top_level_iss = FALSE,
  client_secret = "",
  issuer = "https://issuer.example.com"
) {
  prov <- make_test_provider(use_pkce = TRUE, use_nonce = FALSE)
  prov@issuer <- issuer
  prov@response_modes_supported <- unique(c(
    response_mode,
    if (identical(response_mode, "query.jwt")) "jwt" else character(0)
  ))
  prov@jarm_signing_alg_values_supported <-
    jarm_signed_response_alg %||% character(0)
  prov@jarm_encryption_alg_values_supported <-
    jarm_encrypted_response_alg %||% character(0)
  prov@jarm_encryption_enc_values_supported <-
    jarm_encrypted_response_enc %||% character(0)
  prov@jarm_tolerate_duplicate_top_level_iss <-
    isTRUE(provider_jarm_tolerate_duplicate_top_level_iss)

  oauth_client(
    provider = prov,
    client_id = "abc",
    client_secret = client_secret,
    redirect_uri = "http://localhost:8100",
    scopes = "openid",
    response_mode = response_mode,
    jarm_signed_response_alg = jarm_signed_response_alg,
    jarm_encrypted_response_alg = jarm_encrypted_response_alg,
    jarm_encrypted_response_enc = jarm_encrypted_response_enc,
    jarm_decryption_private_key = jarm_decryption_private_key,
    jarm_decryption_private_key_kid = jarm_decryption_private_key_kid,
    jarm_max_lifetime = jarm_max_lifetime,
    state_store = cachem::cache_mem(max_age = 600),
    state_payload_max_age = 300,
    state_entropy = 64,
    state_key = paste0(
      "0123456789abcdefghijklmnopqrstuvwxyz",
      "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    )
  )
}

test_that("signed JARM rejects lossy strings before using response parameters", {
  secret <- strrep("s", 32)
  client <- make_jarm_test_client(
    jarm_signed_response_alg = "HS256",
    client_secret = secret
  )
  payload <- paste0(
    '{"iss":"https://issuer.example.com","aud":"abc","exp":',
    floor(as.numeric(Sys.time())) + 120,
    ',"code":"authorization-code","state":"sealed-state"}'
  )
  sign <- function(payload) {
    input <- paste(
      shinyOAuth:::base64url_encode(charToRaw('{"alg":"HS256"}')),
      shinyOAuth:::base64url_encode(charToRaw(payload)),
      sep = "."
    )
    signature <- openssl::sha256(charToRaw(input), key = charToRaw(secret))
    paste(input, shinyOAuth:::base64url_encode(signature), sep = ".")
  }
  expect_identical(
    shinyOAuth:::validate_jarm_response(client, sign(payload))[["code"]],
    "authorization-code"
  )
  for (text in c(
    sub('"aud":"abc"', '"aud":"abc\\u0000other"', payload, fixed = TRUE),
    sub('"iss":', '"iss\\u0000alias":', payload, fixed = TRUE),
    sub('"code":', '"code\\u0000alias":', payload, fixed = TRUE)
  )) {
    expect_error(
      shinyOAuth:::validate_jarm_response(client, sign(text)),
      "JARM payload could not be parsed",
      class = "shinyOAuth_state_error"
    )
  }
})

make_jarm_public_jwk <- function(key, kid = "sig-1", use = "sig") {
  jwk <- jsonlite::fromJSON(
    write_test_jwk(key[["pubkey"]]),
    simplifyVector = TRUE
  )
  jwk[["kid"]] <- kid
  jwk[["use"]] <- use
  jwk
}

make_signed_jarm <- function(
  payload_list,
  key,
  kid = NULL,
  alg = "RS256"
) {
  header <- list(alg = alg)
  if (!is.null(kid)) {
    header[["kid"]] <- kid
  }

  jose::jwt_encode_sig(
    do.call(jose::jwt_claim, payload_list),
    key = key,
    header = header
  )
}

make_encrypted_jarm <- function(
  plaintext,
  public_key,
  alg = "RSA-OAEP",
  enc = "A256CBC-HS512",
  kid = NULL,
  cty = NULL,
  extra_header = list()
) {
  alg <- shinyOAuth:::canonicalize_jwe_alg(alg)
  enc <- shinyOAuth:::canonicalize_jwe_enc(enc)
  spec <- shinyOAuth:::jwe_cbc_hmac_spec(enc)
  recipient_key <- shinyOAuth:::normalize_jwe_recipient_public_key(public_key)
  plaintext_raw <- charToRaw(enc2utf8(plaintext))

  header <- list(alg = alg, enc = enc)
  if (!is.null(kid)) {
    header[["kid"]] <- kid
  }
  if (!is.null(cty)) {
    header[["cty"]] <- cty
  }
  if (length(extra_header) > 0L) {
    header <- utils::modifyList(header, extra_header)
  }

  header_json <- jsonlite::toJSON(
    header,
    auto_unbox = TRUE,
    null = "null",
    digits = NA
  )
  protected_header_b64 <- shinyOAuth:::base64url_encode(
    charToRaw(enc2utf8(header_json))
  )

  cek_raw <- openssl::rand_bytes(spec[["cek_bytes"]])
  key_parts <- shinyOAuth:::split_jwe_cbc_hmac_cek(cek_raw, enc)
  encrypted_key_raw <- openssl::rsa_encrypt(
    cek_raw,
    pubkey = recipient_key,
    oaep = TRUE
  )
  iv_raw <- openssl::rand_bytes(spec[["iv_bytes"]])
  ciphertext_raw <- openssl::aes_cbc_encrypt(
    plaintext_raw,
    key = key_parts[["enc_key"]],
    iv = iv_raw
  )
  tag_raw <- shinyOAuth:::compute_compact_jwe_auth_tag(
    enc = enc,
    mac_key = key_parts[["mac_key"]],
    protected_header_b64 = protected_header_b64,
    iv_raw = iv_raw,
    ciphertext_raw = ciphertext_raw
  )

  paste(
    protected_header_b64,
    shinyOAuth:::base64url_encode(encrypted_key_raw),
    shinyOAuth:::base64url_encode(iv_raw),
    shinyOAuth:::base64url_encode(ciphertext_raw),
    shinyOAuth:::base64url_encode(tag_raw),
    sep = "."
  )
}

make_jarm_form_post_req <- function(
  path = "/",
  query = "",
  body = "",
  content_type = "application/x-www-form-urlencoded",
  scheme = "http",
  authority = "localhost:8100"
) {
  req <- new.env(parent = emptyenv())
  req[["REQUEST_METHOD"]] <- "POST"
  req[["rook.url_scheme"]] <- scheme
  req[["HTTP_HOST"]] <- authority
  req[["PATH_INFO"]] <- path
  req[["QUERY_STRING"]] <- query
  req[["CONTENT_TYPE"]] <- content_type
  req[["CONTENT_LENGTH"]] <- as.character(nchar(body, type = "bytes"))
  req[["rook.input"]] <- list(read = function(n) charToRaw(body))
  req
}

jarm_form_post_query <- function(handle, id = "auth") {
  paste0(
    "?",
    httr2::url_query_build(stats::setNames(
      list(handle, id),
      c("shinyOAuth_form_post", "shinyOAuth_form_post_id")
    ))
  )
}

make_compact_jose_token <- function(
  header_json,
  payload_list,
  signature = "AA"
) {
  payload_json <- jsonlite::toJSON(
    payload_list,
    auto_unbox = TRUE,
    null = "null",
    na = "null",
    digits = NA
  )

  paste0(
    shinyOAuth:::base64url_encode(charToRaw(header_json)),
    ".",
    shinyOAuth:::base64url_encode(charToRaw(as.character(payload_json))),
    ".",
    signature
  )
}

make_compact_jwe_with_header <- function(header_json) {
  paste(
    shinyOAuth:::base64url_encode(charToRaw(header_json)),
    "AA",
    "AA",
    "AA",
    "AA",
    sep = "."
  )
}

test_that("JARM HTTP errors omit raw values while direct diagnostics respect exposure", {
  local_options(shinyOAuth.telemetry_path_scrubber = NULL)
  encrypted_client <- make_jarm_test_client(
    response_mode = "form_post.jwt",
    jarm_encrypted_response_alg = "RSA-OAEP",
    jarm_encrypted_response_enc = "A256CBC-HS512",
    jarm_decryption_private_key = openssl::rsa_keygen(2048)
  )
  signed_client <- make_jarm_test_client(response_mode = "form_post.jwt")
  cases <- list(
    list(
      client = signed_client,
      field = "alg",
      message = "JARM signing alg mismatch"
    ),
    list(
      client = encrypted_client,
      field = "alg",
      message = "Encrypted JARM alg mismatch"
    ),
    list(
      client = encrypted_client,
      field = "enc",
      message = "Encrypted JARM enc mismatch"
    )
  )
  values <- c(
    "https://user:password@received.example.test/private?token=secret-marker#fragment",
    paste0("private-received-{literal}", strrep("x", 900), "truncated-marker")
  )
  local_mocked_bindings(
    jwe_compact_decrypt = function(...) {
      fail("Mismatched algorithms reached decryption")
    },
    fetch_jwks = function(...) {
      fail("Mismatched algorithms reached JWKS lookup")
    },
    .package = "shinyOAuth"
  )
  for (expose in c(FALSE, TRUE)) {
    local_options(shinyOAuth.expose_error_body = expose)
    for (case in cases) {
      client <- case[["client"]]
      ui <- oauth_form_post_ui(shiny::fluidPage(), id = "auth", client = client)
      keys_before <- sort(client@state_store[["keys"]]())
      for (value in values) {
        encrypted <- identical(client, encrypted_client)
        header <- if (encrypted) {
          list(alg = "RSA-OAEP", enc = "A256CBC-HS512", cty = "JWT")
        } else {
          list(alg = "RS256")
        }
        header[[case[["field"]]]] <- value
        header_json <- as.character(jsonlite::toJSON(header, auto_unbox = TRUE))
        response <- if (encrypted) {
          make_compact_jwe_with_header(header_json)
        } else {
          make_compact_jose_token(header_json, list())
        }
        error <- tryCatch(
          validate_jarm_response(client, response, transport = "form_post"),
          error = identity
        )
        expect_s3_class(error, "shinyOAuth_state_error")
        expect_match(conditionMessage(error), case[["message"]], fixed = TRUE)
        result <- callback_rejection_terminal(
          ui,
          make_jarm_form_post_req(
            body = httr2::url_query_build(list(response = response))
          )
        )
        expect_identical(result[["status"]], 400L)
        expect_match(result[["content"]], case[["message"]], fixed = TRUE)
        expect_false("Location" %in% names(result[["headers"]]))
        expect_identical(sort(client@state_store[["keys"]]()), keys_before)
        for (message in c(conditionMessage(error), result[["content"]])) {
          expect_no_match(
            message,
            "password|secret-marker|fragment|truncated-marker"
          )
          expect_lt(nchar(message, type = "bytes"), 1500L)
        }
        for (marker in c(
          "received.example.test",
          "private-received-{literal}"
        )) {
          expect_identical(
            grepl(marker, conditionMessage(error), fixed = TRUE),
            expose && grepl(marker, value, fixed = TRUE)
          )
          expect_no_match(result[["content"]], marker, fixed = TRUE)
        }
      }
    }
  }
})

test_that("JARM parser diagnostics redact JWT and JWE response data", {
  decrypt_key <- openssl::rsa_keygen(2048)
  plain_client <- make_jarm_test_client()
  encrypted_client <- make_jarm_test_client(
    jarm_encrypted_response_alg = "RSA-OAEP",
    jarm_encrypted_response_enc = "A256CBC-HS512",
    jarm_decryption_private_key = decrypt_key
  )
  sentinels <- c(
    header = "JARM_HEADER_SECRET_8821",
    payload = "JARM_PAYLOAD_SECRET_6407",
    jwe = "JARM_JWE_SECRET_1553"
  )
  malformed_header <- paste0('{"alg":"RS256","secret":"', sentinels[[1]])
  valid_header <- '{"alg":"RS256"}'
  malformed_payload <- paste0('{"code":"', sentinels[[2]])
  malformed_jwe_header <- paste0(
    '{"alg":"RSA-OAEP","enc":"A256CBC-HS512","secret":"',
    sentinels[[3]]
  )
  cases <- list(
    header = list(
      client = plain_client,
      response = paste(
        shinyOAuth:::base64url_encode(charToRaw(malformed_header)),
        shinyOAuth:::base64url_encode(charToRaw("{}")),
        "AA",
        sep = "."
      )
    ),
    payload = list(
      client = plain_client,
      response = paste(
        shinyOAuth:::base64url_encode(charToRaw(valid_header)),
        shinyOAuth:::base64url_encode(charToRaw(malformed_payload)),
        "AA",
        sep = "."
      )
    ),
    jwe = list(
      client = encrypted_client,
      response = make_compact_jwe_with_header(malformed_jwe_header)
    )
  )
  events <- list()
  log_calls <- list()
  exception_calls <- list()
  mock_span <- list(
    set_attribute = function(...) invisible(NULL),
    add_event = function(name, attributes = NULL) {
      exception_calls[[length(exception_calls) + 1L]] <<- list(
        name = name,
        attributes = attributes
      )
    },
    set_status = function(...) invisible(NULL)
  )

  withr::local_options(list(
    shinyOAuth.audit_hook = function(event) {
      events[[length(events) + 1L]] <<- event
    },
    shinyOAuth.otel_logging_enabled = TRUE,
    shinyOAuth.otel_tracing_enabled = TRUE,
    shinyOAuth.expose_error_body = FALSE
  ))

  errors <- with_mocked_bindings(
    log = function(msg, severity, attributes = NULL, ...) {
      log_calls[[length(log_calls) + 1L]] <<- list(
        msg = msg,
        severity = severity,
        attributes = attributes
      )
    },
    .package = "otel",
    {
      lapply(cases, function(case) {
        error <- tryCatch(
          shinyOAuth:::validate_jarm_response(
            case[["client"]],
            case[["response"]]
          ),
          error = identity
        )
        shinyOAuth:::otel_note_error(error, span = mock_span)
        error
      })
    }
  )

  rendered <- paste(
    c(
      vapply(errors, conditionMessage, character(1)),
      capture.output(str(events)),
      capture.output(str(log_calls)),
      capture.output(str(exception_calls))
    ),
    collapse = "\n"
  )
  for (sentinel in sentinels) {
    expect_no_match(rendered, sentinel, fixed = TRUE)
  }
  expect_true(any(vapply(
    events,
    function(event) is_valid_string(event[["body_digest"]]),
    logical(1)
  )))
  expect_true(all(vapply(
    exception_calls,
    function(call) is.null(call[["attributes"]][["exception.message"]]),
    logical(1)
  )))
})

test_that("handle_callback rejects direct code/state callbacks for JARM clients", {
  modes <- c("jwt", "query.jwt", "form_post.jwt")

  for (mode in modes) {
    client <- make_jarm_test_client(response_mode = mode)
    browser_token <- valid_browser_token()
    auth_url <- shinyOAuth::prepare_call(client, browser_token = browser_token)
    state <- parse_query_param(auth_url, "state")

    expect_length(client@state_store[["keys"]](), 1L)

    expect_error(
      shinyOAuth::handle_callback(
        client = client,
        code = "direct-code",
        state = state,
        browser_token = browser_token
      ),
      class = "shinyOAuth_config_error",
      regexp = "does not accept direct code/state callbacks for JARM clients"
    )

    expect_length(client@state_store[["keys"]](), 1L)
  }
})

test_that("OIDC discovery records JARM metadata", {
  discover_provider <- function(metadata) {
    local_mocked_bindings(
      .discover_fetch_response = function(req, issuer) {
        structure(list(), class = "mock_discovery_response")
      },
      .discover_parse_json = function(resp) metadata,
      .package = "shinyOAuth"
    )

    oauth_provider_oidc_discover(
      issuer = metadata[["issuer"]],
      id_token_validation = FALSE
    )
  }

  metadata <- list(
    issuer = "https://issuer.example.com",
    authorization_endpoint = "https://issuer.example.com/auth",
    token_endpoint = "https://issuer.example.com/token",
    jwks_uri = "https://issuer.example.com/jwks",
    response_types_supported = list("code"),
    subject_types_supported = list("public"),
    id_token_signing_alg_values_supported = list("RS256"),
    response_modes_supported = list("query.jwt", "form_post.jwt"),
    jarm_signing_alg_values_supported = list("RS256", "ES256"),
    jarm_encryption_alg_values_supported = list("RSA-OAEP"),
    jarm_encryption_enc_values_supported = list(
      "A128CBC-HS256",
      "A256CBC-HS512"
    )
  )

  prov <- discover_provider(metadata)

  expect_identical(
    prov@jarm_signing_alg_values_supported,
    c("RS256", "ES256")
  )
  expect_identical(
    prov@jarm_encryption_alg_values_supported,
    "RSA-OAEP"
  )
  expect_identical(
    prov@jarm_encryption_enc_values_supported,
    c("A128CBC-HS256", "A256CBC-HS512")
  )
})

test_that("oauth_client rejects non-canonical JARM discovery metadata casing", {
  discover_provider <- function(metadata) {
    local_mocked_bindings(
      .discover_fetch_response = function(req, issuer) {
        structure(list(), class = "mock_discovery_response")
      },
      .discover_parse_json = function(resp) metadata,
      .package = "shinyOAuth"
    )

    oauth_provider_oidc_discover(
      issuer = metadata[["issuer"]],
      id_token_validation = FALSE
    )
  }

  metadata <- list(
    issuer = "https://issuer.example.com",
    authorization_endpoint = "https://issuer.example.com/auth",
    token_endpoint = "https://issuer.example.com/token",
    jwks_uri = "https://issuer.example.com/jwks",
    response_types_supported = list("code"),
    subject_types_supported = list("public"),
    id_token_signing_alg_values_supported = list("RS256"),
    response_modes_supported = list("query.jwt"),
    jarm_signing_alg_values_supported = list("rs256"),
    jarm_encryption_alg_values_supported = list("rsa-oaep"),
    jarm_encryption_enc_values_supported = list("a256cbc-hs512")
  )

  expect_error(discover_provider(metadata), "JOSE identifier with invalid case")
  canonical <- metadata
  canonical[["jarm_signing_alg_values_supported"]] <- list("RS256")
  canonical[["jarm_encryption_alg_values_supported"]] <- list("RSA-OAEP")
  canonical[["jarm_encryption_enc_values_supported"]] <- list("A256CBC-HS512")
  prov <- discover_provider(canonical)
  # Direct configuration still cannot use incorrectly cased JARM algorithms.
  prov@jarm_signing_alg_values_supported <- "rs256"
  prov@jarm_encryption_alg_values_supported <- "rsa-oaep"
  prov@jarm_encryption_enc_values_supported <- "a256cbc-hs512"

  expect_identical(prov@jarm_signing_alg_values_supported, "rs256")
  expect_identical(
    prov@jarm_encryption_alg_values_supported,
    "rsa-oaep"
  )
  expect_identical(
    prov@jarm_encryption_enc_values_supported,
    "a256cbc-hs512"
  )

  expect_error(
    oauth_client(
      provider = prov,
      client_id = "abc",
      client_secret = "client-secret-value",
      redirect_uri = "http://localhost:8100",
      scopes = "openid",
      response_mode = "query.jwt",
      jarm_signed_response_alg = "RS256",
      state_store = cachem::cache_mem(max_age = 600),
      state_payload_max_age = 300,
      state_entropy = 64,
      state_key = paste0(
        "0123456789abcdefghijklmnopqrstuvwxyz",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
      )
    ),
    regexp = paste0(
      "jarm_signed_response_alg 'RS256'",
      " is not supported"
    )
  )
})

test_that("oauth_client defaults encrypted JARM enc when alg is set", {
  rsa_key <- openssl::rsa_keygen()

  client <- make_jarm_test_client(
    response_mode = "query.jwt",
    jarm_encrypted_response_alg = "RSA-OAEP",
    jarm_decryption_private_key = rsa_key
  )

  expect_identical(client@jarm_encrypted_response_enc, "A128CBC-HS256")
})

test_that("oauth_client rejects weak RSA keys for encrypted JARM", {
  weak_key <- openssl::rsa_keygen(bits = 1024)

  expect_error(
    make_jarm_test_client(
      response_mode = "query.jwt",
      jarm_encrypted_response_alg = "RSA-OAEP",
      jarm_decryption_private_key = weak_key
    ),
    regexp = "RSA modulus must be at least 2048 bits"
  )
})

test_that("oauth_client allows JARM without manual provider capability metadata", {
  prov <- make_test_provider(use_pkce = TRUE, use_nonce = FALSE)
  prov@issuer <- "https://issuer.example.com"
  prov@response_modes_supported <- character()
  prov@jarm_signing_alg_values_supported <- character()
  prov@jarm_encryption_alg_values_supported <- character()
  prov@jarm_encryption_enc_values_supported <- character()

  client <- oauth_client(
    provider = prov,
    client_id = "abc",
    client_secret = "",
    redirect_uri = "http://localhost:8100",
    scopes = "openid",
    response_mode = "query.jwt",
    jarm_signed_response_alg = "RS256",
    state_store = cachem::cache_mem(max_age = 600),
    state_payload_max_age = 300,
    state_entropy = 64,
    state_key = paste0(
      "0123456789abcdefghijklmnopqrstuvwxyz",
      "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    )
  )

  expect_identical(client@response_mode, "query.jwt")
  expect_identical(client@jarm_signed_response_alg, "RS256")
})

test_that("validate_jarm_response verifies signed JARM payloads", {
  sig_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(response_mode = "query.jwt")
  now <- floor(as.numeric(Sys.time()))
  response <- make_signed_jarm(
    payload_list = list(
      iss = client@provider@issuer,
      aud = "abc",
      exp = now + 300,
      code = "ok",
      state = "state-1"
    ),
    key = sig_key,
    kid = "sig-1"
  )
  jwks <- list(keys = list(make_jarm_public_jwk(sig_key, kid = "sig-1")))

  local_mocked_bindings(
    fetch_jwks = function(...) jwks,
    .package = "shinyOAuth"
  )

  normalized <- shinyOAuth:::validate_jarm_response(client, response)

  expect_identical(normalized[["type"]], "code")
  expect_identical(normalized[["code"]], "ok")
  expect_identical(normalized[["state"]], "state-1")
  expect_identical(normalized[["iss"]], client@provider@issuer)
})

test_that("JARM authenticates sealed state before any JWKS lookup", {
  sig_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(response_mode = "query.jwt")
  now <- floor(as.numeric(Sys.time()))
  response <- make_signed_jarm(
    payload_list = list(
      iss = client@provider@issuer,
      aud = client@client_id,
      exp = now + 300,
      code = "ok",
      state = "attacker-state"
    ),
    key = sig_key,
    kid = "unknown-kid"
  )
  jwks_fetches <- 0L

  local_mocked_bindings(
    fetch_jwks = function(...) {
      jwks_fetches <<- jwks_fetches + 1L
      list(keys = list())
    },
    .package = "shinyOAuth"
  )

  expect_error(
    shinyOAuth:::validate_jarm_response(
      client,
      response,
      authenticate_state = function(state) {
        expect_identical(state, "attacker-state")
        shinyOAuth:::err_invalid_state("sealed state is invalid")
      }
    ),
    class = "shinyOAuth_state_error",
    regexp = "sealed state is invalid"
  )
  expect_identical(jwks_fetches, 0L)
})

test_that("validate_jarm_response refreshes JWKS once when JARM kid is missing", {
  sig_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(response_mode = "query.jwt")
  now <- floor(as.numeric(Sys.time()))
  response <- make_signed_jarm(
    payload_list = list(
      iss = client@provider@issuer,
      aud = client@client_id,
      exp = now + 300,
      code = "ok",
      state = "state-1"
    ),
    key = sig_key,
    kid = "rotated-kid"
  )
  stale_jwks <- list(keys = list())
  fresh_jwks <- list(
    keys = list(
      make_jarm_public_jwk(sig_key, kid = "rotated-kid")
    )
  )
  fetch_call_count <- 0L

  local_mocked_bindings(
    fetch_jwks = function(...) {
      fetch_call_count <<- fetch_call_count + 1L
      args <- list(...)
      if (isTRUE(args[["force_refresh"]])) {
        fresh_jwks
      } else {
        stale_jwks
      }
    },
    jwks_force_refresh_allowed = function(...) TRUE,
    .package = "shinyOAuth"
  )

  normalized <- shinyOAuth:::validate_jarm_response(client, response)

  expect_identical(normalized[["type"]], "code")
  expect_identical(normalized[["code"]], "ok")
  expect_identical(fetch_call_count, 2L)
})

test_that("validate_jarm_response refreshes rotated material with the same kid", {
  old_key <- openssl::rsa_keygen()
  new_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(response_mode = "query.jwt")
  now <- floor(as.numeric(Sys.time()))
  response <- make_signed_jarm(
    payload_list = list(
      iss = client@provider@issuer,
      aud = client@client_id,
      exp = now + 300,
      code = "ok",
      state = "state-1"
    ),
    key = new_key,
    kid = "stable-kid"
  )
  stale_jwks <- list(
    keys = list(make_jarm_public_jwk(old_key, kid = "stable-kid"))
  )
  fresh_jwks <- list(
    keys = list(make_jarm_public_jwk(new_key, kid = "stable-kid"))
  )
  fetches <- 0L

  local_mocked_bindings(
    fetch_jwks = function(..., force_refresh = FALSE) {
      fetches <<- fetches + 1L
      if (isTRUE(force_refresh)) fresh_jwks else stale_jwks
    },
    jwks_force_refresh_allowed = function(...) TRUE,
    .package = "shinyOAuth"
  )

  normalized <- shinyOAuth:::validate_jarm_response(client, response)
  expect_identical(normalized[["code"]], "ok")
  expect_identical(fetches, 2L)
})

test_that("validate_jarm_response fails closed when JARM JWKS refresh is rate-limited", {
  sig_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(response_mode = "query.jwt")
  now <- floor(as.numeric(Sys.time()))
  response <- make_signed_jarm(
    payload_list = list(
      iss = client@provider@issuer,
      aud = client@client_id,
      exp = now + 300,
      code = "ok",
      state = "state-1"
    ),
    key = sig_key,
    kid = "unknown-kid"
  )
  stale_jwks <- list(keys = list())

  local_mocked_bindings(
    fetch_jwks = function(...) stale_jwks,
    jwks_force_refresh_allowed = function(...) FALSE,
    .package = "shinyOAuth"
  )

  expect_error(
    shinyOAuth:::validate_jarm_response(client, response),
    class = "shinyOAuth_state_error",
    regexp = "rate-limited"
  )
})

test_that("validate_jarm_response rejects alg none", {
  client <- make_jarm_test_client(response_mode = "query.jwt")
  now <- floor(as.numeric(Sys.time()))
  response <- build_dummy_jwt(list(
    iss = client@provider@issuer,
    aud = "abc",
    exp = now + 300,
    code = "ok",
    state = "state-1"
  ))

  expect_error(
    shinyOAuth:::validate_jarm_response(client, response),
    class = "shinyOAuth_state_error",
    regexp = "alg=none"
  )
})

test_that("validate_jarm_response rejects non-canonical signed alg casing", {
  secret <- "hs256-jarm-noncanonical-alg-secret-value"
  client <- make_jarm_test_client(
    response_mode = "query.jwt",
    jarm_signed_response_alg = "HS256",
    client_secret = secret
  )
  client@provider@jarm_signing_alg_values_supported <- "HS256"
  now <- floor(as.numeric(Sys.time()))
  response <- shinyOAuth:::encode_hmac_jwt_with_header(
    claims = list(
      iss = client@provider@issuer,
      aud = client@client_id,
      exp = now + 300,
      code = "ok",
      state = "state-1"
    ),
    secret = secret,
    header = list(alg = "hs256"),
    size = 256,
    alg = "HS256"
  )

  local_mocked_bindings(
    verify_hmac_jws_signature_no_time = function(...) {
      fail(
        "non-canonical JARM alg should be rejected before signature verification"
      )
    },
    .package = "shinyOAuth"
  )

  expect_error(
    shinyOAuth:::validate_jarm_response(client, response),
    class = "shinyOAuth_state_error",
    regexp = "JARM signing alg mismatch"
  )
})

test_that("validate_jarm_response accepts signed JARM with explicit JWT media type typ header", {
  secret <- "hs256-jarm-explicit-typ-secret-value"
  client <- make_jarm_test_client(
    response_mode = "query.jwt",
    jarm_signed_response_alg = "HS256",
    client_secret = secret
  )
  client@provider@jarm_signing_alg_values_supported <- "HS256"
  now <- floor(as.numeric(Sys.time()))
  response <- shinyOAuth:::encode_hmac_jwt_with_header(
    claims = list(
      iss = client@provider@issuer,
      aud = client@client_id,
      exp = now + 300,
      code = "ok",
      state = "state-1"
    ),
    secret = secret,
    header = list(
      alg = "HS256",
      typ = "application/oauth-authz-resp+jwt"
    ),
    size = 256,
    alg = "HS256"
  )

  normalized <- shinyOAuth:::validate_jarm_response(client, response)

  expect_identical(normalized[["code"]], "ok")
  expect_identical(normalized[["state"]], "state-1")
})

test_that("validate_jarm_response rejects signed JARM with non-JWT typ header", {
  secret <- "hs256-jarm-invalid-typ-secret-value"
  client <- make_jarm_test_client(
    response_mode = "query.jwt",
    jarm_signed_response_alg = "HS256",
    client_secret = secret
  )
  client@provider@jarm_signing_alg_values_supported <- "HS256"
  now <- floor(as.numeric(Sys.time()))
  response <- shinyOAuth:::encode_hmac_jwt_with_header(
    claims = list(
      iss = client@provider@issuer,
      aud = client@client_id,
      exp = now + 300,
      code = "ok",
      state = "state-1"
    ),
    secret = secret,
    header = list(alg = "HS256", typ = "application/json"),
    size = 256,
    alg = "HS256"
  )

  expect_error(
    shinyOAuth:::validate_jarm_response(client, response),
    class = "shinyOAuth_state_error",
    regexp = "typ header invalid"
  )
})

test_that("validate_jarm_response rejects signed JARM with another JWT profile typ header", {
  secret <- "hs256-jarm-other-profile-typ-secret-value"
  client <- make_jarm_test_client(
    response_mode = "query.jwt",
    jarm_signed_response_alg = "HS256",
    client_secret = secret
  )
  client@provider@jarm_signing_alg_values_supported <- "HS256"
  now <- floor(as.numeric(Sys.time()))
  response <- shinyOAuth:::encode_hmac_jwt_with_header(
    claims = list(
      iss = client@provider@issuer,
      aud = client@client_id,
      exp = now + 300,
      code = "ok",
      state = "state-1"
    ),
    secret = secret,
    header = list(alg = "HS256", typ = "application/secevent+jwt"),
    size = 256,
    alg = "HS256"
  )

  expect_error(
    shinyOAuth:::validate_jarm_response(client, response),
    class = "shinyOAuth_state_error",
    regexp = "typ header invalid"
  )
})

test_that("validate_jarm_response rejects partially matched signed header names", {
  client <- make_jarm_test_client(response_mode = "query.jwt")
  now <- floor(as.numeric(Sys.time()))
  response <- make_compact_jose_token(
    header_json = '{"algx":"RS256","kidx":"sig-1","typx":"JWT","critx":["exp"]}',
    payload_list = list(
      iss = client@provider@issuer,
      aud = client@client_id,
      exp = now + 300,
      code = "ok",
      state = "state-1"
    )
  )

  local_mocked_bindings(
    fetch_jwks = function(...) {
      fail(
        "validate_jarm_response should reject missing exact alg before JWKS fetch"
      )
    },
    .package = "shinyOAuth"
  )

  expect_error(
    shinyOAuth:::validate_jarm_response(client, response),
    class = "shinyOAuth_state_error",
    regexp = "header missing alg"
  )
})

test_that("validate_jarm_response rejects b64=false with or without crit", {
  secret <- "jarm-b64-test-secret-at-least-32-bytes"
  client <- make_jarm_test_client(
    response_mode = "query.jwt",
    jarm_signed_response_alg = "HS256",
    client_secret = secret
  )
  client@provider@jarm_signing_alg_values_supported <- "HS256"
  now <- floor(as.numeric(Sys.time()))
  claims <- list(
    iss = client@provider@issuer,
    aud = client@client_id,
    exp = now + 300,
    code = "ok",
    state = "state-1"
  )

  crit_cases <- list(without_crit = NULL, with_crit = list("b64"))
  for (crit in crit_cases) {
    header <- list(alg = "HS256", typ = "JWT", b64 = FALSE)
    if (!is.null(crit)) {
      header[["crit"]] <- crit
    }
    response <- shinyOAuth:::encode_hmac_jwt_with_header(
      claims = claims,
      secret = secret,
      header = header,
      size = 256,
      alg = "HS256"
    )

    expect_error(
      shinyOAuth:::validate_jarm_response(client, response),
      class = "shinyOAuth_state_error",
      regexp = "b64=false header is not allowed"
    )
  }
})

test_that("validate_jarm_response rejects clients that did not request JARM", {
  client <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)
  client@provider@issuer <- "https://issuer.example.com"
  now <- floor(as.numeric(Sys.time()))
  response <- build_dummy_jwt(list(
    iss = client@provider@issuer,
    aud = client@client_id,
    exp = now + 300,
    code = "ok",
    state = "state-1"
  ))

  local_mocked_bindings(
    fetch_jwks = function(...) {
      fail(
        "validate_jarm_response should reject non-JARM clients before JWKS fetch"
      )
    },
    .package = "shinyOAuth"
  )

  expect_error(
    shinyOAuth:::validate_jarm_response(client, response),
    class = "shinyOAuth_state_error",
    regexp = "not configured to accept JARM"
  )
})

test_that("validate_jarm_response rejects issuer mismatch before JWKS fetch", {
  sig_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(response_mode = "query.jwt")
  now <- floor(as.numeric(Sys.time()))
  response <- make_signed_jarm(
    payload_list = list(
      iss = "https://attacker.example.com",
      aud = "abc",
      exp = now + 300,
      code = "ok",
      state = "state-1"
    ),
    key = sig_key,
    kid = "sig-1"
  )

  local_mocked_bindings(
    fetch_jwks = function(...) {
      fail(
        "validate_jarm_response should reject issuer mismatch before JWKS fetch"
      )
    },
    .package = "shinyOAuth"
  )

  expect_error(
    shinyOAuth:::validate_jarm_response(client, response),
    class = "shinyOAuth_state_error",
    regexp = "issuer does not match"
  )
})

test_that("validate_jarm_response rejects aud and exp failures before JWKS fetch", {
  sig_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(response_mode = "query.jwt")
  now <- floor(as.numeric(Sys.time()))
  cases <- list(
    list(
      name = "missing aud",
      payload = list(
        iss = client@provider@issuer,
        exp = now + 300,
        code = "ok",
        state = "state-1"
      ),
      regexp = "aud claim is invalid"
    ),
    list(
      name = "wrong aud",
      payload = list(
        iss = client@provider@issuer,
        aud = "wrong-client",
        exp = now + 300,
        code = "ok",
        state = "state-1"
      ),
      regexp = "aud claim does not include client_id"
    ),
    list(
      name = "expired exp",
      payload = list(
        iss = client@provider@issuer,
        aud = client@client_id,
        exp = now - 300,
        code = "ok",
        state = "state-1"
      ),
      regexp = "payload expired"
    )
  )

  local_mocked_bindings(
    fetch_jwks = function(...) {
      fail(
        paste(
          "validate_jarm_response should reject bad aud or exp claims",
          "before JWKS fetch"
        )
      )
    },
    .package = "shinyOAuth"
  )

  for (case in cases) {
    response <- make_signed_jarm(
      payload_list = case[["payload"]],
      key = sig_key,
      kid = "sig-1"
    )

    expect_error(
      shinyOAuth:::validate_jarm_response(client, response),
      class = "shinyOAuth_state_error",
      regexp = case[["regexp"]],
      info = case[["name"]]
    )
  }
})

test_that("validate_jarm_response rejects exp at the current second when leeway is zero", {
  fixed_now <- as.POSIXct("2026-05-24 12:00:00", tz = "UTC")
  sig_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(response_mode = "query.jwt")
  client@provider@leeway <- 0
  response <- with_mocked_bindings(
    Sys.time = function() fixed_now,
    .package = "base",
    make_signed_jarm(
      payload_list = list(
        iss = client@provider@issuer,
        aud = client@client_id,
        exp = as.numeric(fixed_now),
        code = "ok",
        state = "state-1"
      ),
      key = sig_key,
      kid = "sig-1"
    )
  )

  local_mocked_bindings(
    fetch_jwks = function(...) {
      fail(
        paste(
          "validate_jarm_response should reject exp at the current second",
          "before JWKS fetch"
        )
      )
    },
    .package = "shinyOAuth"
  )

  expect_error(
    with_mocked_bindings(
      Sys.time = function() fixed_now,
      .package = "base",
      shinyOAuth:::validate_jarm_response(client, response)
    ),
    class = "shinyOAuth_state_error",
    regexp = "payload expired"
  )
})

test_that("validate_jarm_response rejects malformed exp before signature verification", {
  secret <- "hs256-jarm-malformed-exp-secret-32b!"
  client <- make_jarm_test_client(
    response_mode = "query.jwt",
    jarm_signed_response_alg = "HS256",
    client_secret = secret
  )
  client@provider@jarm_signing_alg_values_supported <- "HS256"
  response <- shinyOAuth:::encode_hmac_jwt_with_header(
    claims = list(
      iss = client@provider@issuer,
      aud = client@client_id,
      exp = "not-a-number",
      code = "ok",
      state = "state-1"
    ),
    secret = secret,
    header = list(alg = "HS256", typ = "JWT"),
    size = 256,
    alg = "HS256"
  )

  local_mocked_bindings(
    verify_hmac_jws_signature_no_time = function(...) {
      fail(
        paste(
          "validate_jarm_response should reject malformed exp",
          "before signature verification"
        )
      )
    },
    .package = "shinyOAuth"
  )

  expect_error(
    shinyOAuth:::validate_jarm_response(client, response),
    class = "shinyOAuth_state_error",
    regexp = "exp claim must be a single finite number"
  )
})

test_that("validate_jarm_response enforces configured JARM max lifetime without iat", {
  secret <- "hs256-jarm-max-lifetime-no-iat-secret!"
  client <- make_jarm_test_client(
    response_mode = "query.jwt",
    jarm_signed_response_alg = "HS256",
    client_secret = secret,
    jarm_max_lifetime = 600
  )
  client@provider@jarm_signing_alg_values_supported <- "HS256"
  now <- floor(as.numeric(Sys.time()))
  response <- shinyOAuth:::encode_hmac_jwt_with_header(
    claims = list(
      iss = client@provider@issuer,
      aud = client@client_id,
      exp = now + 1200,
      code = "ok",
      state = "state-1"
    ),
    secret = secret,
    header = list(alg = "HS256", typ = "JWT"),
    size = 256,
    alg = "HS256"
  )

  expect_error(
    shinyOAuth:::validate_jarm_response(client, response),
    class = "shinyOAuth_state_error",
    regexp = "lifetime exceeds configured maximum"
  )
})

test_that("validate_jarm_response enforces configured JARM max lifetime from iat", {
  secret <- "hs256-jarm-max-lifetime-with-iat-secret"
  client <- make_jarm_test_client(
    response_mode = "query.jwt",
    jarm_signed_response_alg = "HS256",
    client_secret = secret,
    jarm_max_lifetime = 60
  )
  client@provider@jarm_signing_alg_values_supported <- "HS256"
  now <- floor(as.numeric(Sys.time()))
  response <- shinyOAuth:::encode_hmac_jwt_with_header(
    claims = list(
      iss = client@provider@issuer,
      aud = client@client_id,
      iat = now - 5,
      exp = now + 120,
      code = "ok",
      state = "state-1"
    ),
    secret = secret,
    header = list(alg = "HS256", typ = "JWT"),
    size = 256,
    alg = "HS256"
  )

  expect_error(
    shinyOAuth:::validate_jarm_response(client, response),
    class = "shinyOAuth_state_error",
    regexp = "lifetime exceeds configured maximum"
  )
})

test_that("validate_jarm_response rejects iat values after exp", {
  secret <- "hs256-jarm-iat-after-exp-secret-value"
  client <- make_jarm_test_client(
    response_mode = "query.jwt",
    jarm_signed_response_alg = "HS256",
    client_secret = secret,
    jarm_max_lifetime = 600
  )
  client@provider@jarm_signing_alg_values_supported <- "HS256"
  now <- floor(as.numeric(Sys.time()))
  response <- shinyOAuth:::encode_hmac_jwt_with_header(
    claims = list(
      iss = client@provider@issuer,
      aud = client@client_id,
      iat = now + 60,
      exp = now + 30,
      code = "ok",
      state = "state-1"
    ),
    secret = secret,
    header = list(alg = "HS256", typ = "JWT"),
    size = 256,
    alg = "HS256"
  )

  expect_error(
    shinyOAuth:::validate_jarm_response(client, response),
    class = "shinyOAuth_state_error",
    regexp = "iat claim must not be after exp"
  )
})

test_that("validate_jarm_response rejects payloads with both code and error", {
  sig_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(response_mode = "query.jwt")
  now <- floor(as.numeric(Sys.time()))
  response <- make_signed_jarm(
    payload_list = list(
      iss = client@provider@issuer,
      aud = "abc",
      exp = now + 300,
      code = "ok",
      error = "access_denied",
      state = "state-1"
    ),
    key = sig_key,
    kid = "sig-1"
  )
  jwks <- list(keys = list(make_jarm_public_jwk(sig_key, kid = "sig-1")))

  local_mocked_bindings(
    fetch_jwks = function(...) jwks,
    .package = "shinyOAuth"
  )

  expect_error(
    shinyOAuth:::validate_jarm_response(client, response),
    class = "shinyOAuth_state_error",
    regexp = "must not contain both code and error"
  )
})

test_that("validate_jarm_response requires state before signature verification", {
  sig_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(response_mode = "query.jwt")
  now <- floor(as.numeric(Sys.time()))
  response <- make_signed_jarm(
    payload_list = list(
      iss = client@provider@issuer,
      aud = client@client_id,
      exp = now + 300,
      code = "ok"
    ),
    key = sig_key,
    kid = "sig-1"
  )
  jwks <- list(keys = list(make_jarm_public_jwk(sig_key, kid = "sig-1")))
  verified <- FALSE

  local_mocked_bindings(
    fetch_jwks = function(...) jwks,
    verify_jws_signature_no_time = function(...) {
      verified <<- TRUE
      TRUE
    },
    .package = "shinyOAuth"
  )

  expect_error(
    shinyOAuth:::validate_jarm_response(client, response),
    class = "shinyOAuth_state_error",
    regexp = "missing required state"
  )
  expect_false(verified)
})

test_that("validate_jarm_response rejects partially matched JARM claim names", {
  sig_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(response_mode = "query.jwt")
  now <- floor(as.numeric(Sys.time()))
  jwks <- list(keys = list(make_jarm_public_jwk(sig_key, kid = "sig-1")))

  cases <- list(
    list(
      name = "issuer",
      payload = list(
        issuer = client@provider@issuer,
        aud = client@client_id,
        exp = now + 300,
        code = "ok",
        state = "state-1"
      ),
      regexp = "missing required iss claim"
    ),
    list(
      name = "audience",
      payload = list(
        iss = client@provider@issuer,
        audience = client@client_id,
        exp = now + 300,
        code = "ok",
        state = "state-1"
      ),
      regexp = "aud claim is invalid"
    ),
    list(
      name = "expiry",
      payload = list(
        iss = client@provider@issuer,
        aud = client@client_id,
        expiry = now + 300,
        code = "ok",
        state = "state-1"
      ),
      regexp = "missing required exp claim"
    ),
    list(
      name = "code_challenge",
      payload = list(
        iss = client@provider@issuer,
        aud = client@client_id,
        exp = now + 300,
        code_challenge = "challenge",
        state = "state-1"
      ),
      regexp = "missing code or error"
    ),
    list(
      name = "error_description",
      payload = list(
        iss = client@provider@issuer,
        aud = client@client_id,
        exp = now + 300,
        error_description = "Denied",
        state = "state-1"
      ),
      regexp = "missing code or error"
    )
  )

  local_mocked_bindings(
    fetch_jwks = function(...) jwks,
    .package = "shinyOAuth"
  )

  for (case in cases) {
    response <- make_signed_jarm(
      payload_list = case[["payload"]],
      key = sig_key,
      kid = "sig-1"
    )

    expect_error(
      shinyOAuth:::validate_jarm_response(client, response),
      class = "shinyOAuth_state_error",
      regexp = case[["regexp"]],
      info = case[["name"]]
    )
  }
})

test_that("validate_jarm_response validates JARM callback claim sizes and types", {
  sig_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(response_mode = "query.jwt")
  now <- floor(as.numeric(Sys.time()))
  limits <- shinyOAuth:::oauth_callback_limits()
  jwks <- list(keys = list(make_jarm_public_jwk(sig_key, kid = "sig-1")))

  cases <- list(
    list(
      name = "state vector",
      payload = list(
        iss = client@provider@issuer,
        aud = client@client_id,
        exp = now + 300,
        code = "ok",
        state = c("state-1", "state-2")
      ),
      regexp = "Callback query parameter 'state' must be a single string"
    ),
    list(
      name = "state oversized",
      payload = list(
        iss = client@provider@issuer,
        aud = client@client_id,
        exp = now + 300,
        code = "ok",
        state = strrep("s", limits[["state"]] + 1L)
      ),
      regexp = "Callback query parameter 'state' exceeded maximum length"
    ),
    list(
      name = "error_description numeric",
      payload = list(
        iss = client@provider@issuer,
        aud = client@client_id,
        exp = now + 300,
        error = "access_denied",
        error_description = 1,
        state = "state-1"
      ),
      regexp = paste(
        "Callback query parameter 'error_description' must be a single string"
      )
    ),
    list(
      name = "error_description oversized",
      payload = list(
        iss = client@provider@issuer,
        aud = client@client_id,
        exp = now + 300,
        error = "access_denied",
        error_description = strrep("d", limits[["error_description"]] + 1L),
        state = "state-1"
      ),
      regexp = paste(
        "Callback query parameter 'error_description' exceeded maximum length"
      )
    ),
    list(
      name = "error_uri numeric",
      payload = list(
        iss = client@provider@issuer,
        aud = client@client_id,
        exp = now + 300,
        error = "access_denied",
        error_uri = 1,
        state = "state-1"
      ),
      regexp = "Callback query parameter 'error_uri' must be a single string"
    ),
    list(
      name = "error_uri oversized",
      payload = list(
        iss = client@provider@issuer,
        aud = client@client_id,
        exp = now + 300,
        error = "access_denied",
        error_uri = strrep("u", limits[["error_uri"]] + 1L),
        state = "state-1"
      ),
      regexp = "Callback query parameter 'error_uri' exceeded maximum length"
    )
  )

  local_mocked_bindings(
    fetch_jwks = function(...) jwks,
    .package = "shinyOAuth"
  )

  for (case in cases) {
    response <- make_signed_jarm(
      payload_list = case[["payload"]],
      key = sig_key,
      kid = "sig-1"
    )

    expect_error(
      shinyOAuth:::validate_jarm_response(client, response),
      class = "shinyOAuth_state_error",
      regexp = case[["regexp"]],
      info = case[["name"]]
    )
  }
})

test_that("validate_jarm_response rejects duplicate identical iss claims by default", {
  secret <- "hs256-jarm-duplicate-iss-secret-32b!"
  client <- make_jarm_test_client(
    response_mode = "query.jwt",
    jarm_signed_response_alg = "HS256",
    client_secret = secret
  )
  client@provider@jarm_signing_alg_values_supported <- "HS256"
  now <- floor(as.numeric(Sys.time()))

  header_json <- jsonlite::toJSON(
    list(alg = "HS256", typ = "JWT"),
    auto_unbox = TRUE,
    null = "null",
    digits = NA
  )
  payload_json <- paste0(
    '{',
    '"iss":"',
    client@provider@issuer,
    '",',
    '"aud":"abc",',
    '"exp":',
    now + 300,
    ',',
    '"code":"ok",',
    '"iss":"',
    client@provider@issuer,
    '",',
    '"state":"state-1"',
    '}'
  )
  signing_input <- paste0(
    shinyOAuth:::base64url_encode(charToRaw(header_json)),
    ".",
    shinyOAuth:::base64url_encode(charToRaw(payload_json))
  )
  signature_raw <- openssl::sha256(
    charToRaw(signing_input),
    key = charToRaw(secret)
  )
  response <- paste0(
    signing_input,
    ".",
    shinyOAuth:::base64url_encode(signature_raw)
  )

  expect_error(
    shinyOAuth:::validate_jarm_response(client, response),
    class = "shinyOAuth_state_error",
    regexp = "JARM payload could not be parsed"
  )
})

test_that("validate_jarm_response tolerates duplicate identical iss claims when provider opts in", {
  secret <- "hs256-jarm-duplicate-iss-secret-32b!"
  client <- make_jarm_test_client(
    response_mode = "query.jwt",
    jarm_signed_response_alg = "HS256",
    client_secret = secret,
    provider_jarm_tolerate_duplicate_top_level_iss = TRUE
  )
  client@provider@jarm_signing_alg_values_supported <- "HS256"
  now <- floor(as.numeric(Sys.time()))

  header_json <- jsonlite::toJSON(
    list(alg = "HS256", typ = "JWT"),
    auto_unbox = TRUE,
    null = "null",
    digits = NA
  )
  payload_json <- paste0(
    '{',
    '"iss":"',
    client@provider@issuer,
    '",',
    '"aud":"abc",',
    '"exp":',
    now + 300,
    ',',
    '"code":"ok",',
    '"iss":"',
    client@provider@issuer,
    '",',
    '"state":"state-1"',
    '}'
  )
  signing_input <- paste0(
    shinyOAuth:::base64url_encode(charToRaw(header_json)),
    ".",
    shinyOAuth:::base64url_encode(charToRaw(payload_json))
  )
  signature_raw <- openssl::sha256(
    charToRaw(signing_input),
    key = charToRaw(secret)
  )
  response <- paste0(
    signing_input,
    ".",
    shinyOAuth:::base64url_encode(signature_raw)
  )

  normalized <- shinyOAuth:::validate_jarm_response(client, response)

  expect_identical(normalized[["type"]], "code")
  expect_identical(normalized[["code"]], "ok")
  expect_identical(normalized[["state"]], "state-1")
  expect_identical(normalized[["iss"]], client@provider@issuer)
})

test_that("validate_jarm_response rejects nested duplicate iss claims", {
  secret <- "hs256-jarm-nested-duplicate-iss-secret!"
  client <- make_jarm_test_client(
    response_mode = "query.jwt",
    jarm_signed_response_alg = "HS256",
    client_secret = secret
  )
  client@provider@jarm_signing_alg_values_supported <- "HS256"
  now <- floor(as.numeric(Sys.time()))

  header_json <- jsonlite::toJSON(
    list(alg = "HS256", typ = "JWT"),
    auto_unbox = TRUE,
    null = "null",
    digits = NA
  )
  payload_json <- paste0(
    '{',
    '"iss":"',
    client@provider@issuer,
    '",',
    '"aud":"abc",',
    '"exp":',
    now + 300,
    ',',
    '"code":"ok",',
    '"iss":"',
    client@provider@issuer,
    '",',
    '"nested":{',
    '"iss":"',
    client@provider@issuer,
    '",',
    '"iss":"',
    client@provider@issuer,
    '"},',
    '"state":"state-1"',
    '}'
  )
  signing_input <- paste0(
    shinyOAuth:::base64url_encode(charToRaw(header_json)),
    ".",
    shinyOAuth:::base64url_encode(charToRaw(payload_json))
  )
  signature_raw <- openssl::sha256(
    charToRaw(signing_input),
    key = charToRaw(secret)
  )
  response <- paste0(
    signing_input,
    ".",
    shinyOAuth:::base64url_encode(signature_raw)
  )

  expect_error(
    shinyOAuth:::validate_jarm_response(client, response),
    class = "shinyOAuth_state_error",
    regexp = "JARM payload could not be parsed"
  )
})

test_that("validate_jarm_response accepts matching outer iss parameter", {
  sig_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(response_mode = "query.jwt")
  jwks <- list(keys = list(make_jarm_public_jwk(sig_key, kid = "sig-1")))
  now <- floor(as.numeric(Sys.time()))
  response <- make_signed_jarm(
    payload_list = list(
      iss = client@provider@issuer,
      aud = client@client_id,
      exp = now + 300,
      code = "ok",
      state = "state-1"
    ),
    key = sig_key,
    kid = "sig-1"
  )

  with_mocked_bindings(
    fetch_jwks = function(...) jwks,
    .package = "shinyOAuth",
    {
      normalized <- shinyOAuth:::validate_jarm_response(
        client,
        response,
        outer_iss = client@provider@issuer
      )

      expect_identical(normalized[["type"]], "code")
      expect_identical(normalized[["iss"]], client@provider@issuer)
    }
  )
})

test_that("validate_jarm_response rejects mismatched outer iss parameter", {
  sig_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(response_mode = "query.jwt")
  now <- floor(as.numeric(Sys.time()))
  response <- make_signed_jarm(
    payload_list = list(
      iss = client@provider@issuer,
      aud = client@client_id,
      exp = now + 300,
      code = "ok",
      state = "state-1"
    ),
    key = sig_key,
    kid = "sig-1"
  )

  with_mocked_bindings(
    fetch_jwks = function(...) {
      fail(
        paste(
          "outer iss mismatches should be rejected before JARM signature",
          "verification"
        )
      )
    },
    .package = "shinyOAuth",
    {
      expect_error(
        shinyOAuth:::validate_jarm_response(
          client,
          response,
          outer_iss = "https://evil.example.com"
        ),
        class = "shinyOAuth_state_error",
        regexp = "Outer iss parameter does not match JARM iss claim"
      )
    }
  )
})

test_that("oauth_module_server rejects mixed query.jwt and direct callback params", {
  withr::local_options(list(shinyOAuth.expose_error_body = TRUE))
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  sig_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(response_mode = "query.jwt")
  jwks <- list(keys = list(make_jarm_public_jwk(sig_key, kid = "sig-1")))
  browser_token <- valid_browser_token()
  cleared <- list()
  sess <- shiny::MockShinySession[["new"]]()
  orig <- sess[["sendCustomMessage"]]
  sess[["sendCustomMessage"]] <- function(type, message) {
    if (identical(type, "shinyOAuth:clearQueryAndFixTitle")) {
      cleared[[length(cleared) + 1L]] <<- message
    }
    orig(type, message)
  }

  with_mocked_bindings(
    fetch_jwks = function(...) jwks,
    swap_code_for_token_set = function(...) {
      fail(
        "oauth_module_server should reject mixed JARM/direct params before token exchange"
      )
    },
    .package = "shinyOAuth",
    {
      shiny::testServer(
        app = oauth_module_server,
        args = list(
          id = "auth",
          client = client,
          auto_redirect = FALSE,
          indefinite_session = TRUE
        ),
        session = sess,
        expr = {
          values[["browser_token"]] <- browser_token
          url <- values[["build_auth_url"]]()
          enc_state <- parse_query_param(url, "state")
          now <- floor(as.numeric(Sys.time()))
          response <- make_signed_jarm(
            payload_list = list(
              iss = client@provider@issuer,
              aud = "abc",
              exp = now + 300,
              code = "ok",
              state = enc_state
            ),
            key = sig_key,
            kid = "sig-1"
          )

          expect_length(client@state_store[["keys"]](), 1L)

          values[[".process_query"]](paste0(
            "?response=",
            utils::URLencode(response, reserved = TRUE),
            "&code=attack"
          ))
          session[["flushReact"]]()

          expect_false(isTRUE(values[["authenticated"]]))
          expect_identical(values[["error"]], "invalid_callback_query")
          expect_match(
            values[["error_description"]] %||% "",
            "must not be combined"
          )
          expect_length(client@state_store[["keys"]](), 1L)
          expect_length(cleared, 1L)
          expect_true(isTRUE(cleared[[1L]][["dropResponse"]]))
        }
      )
    }
  )
})

test_that("oauth_module_server drops reserved response for oversized query JARM callbacks", {
  withr::local_options(list(shinyOAuth.expose_error_body = TRUE))
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  oversized_response <- strrep("r", 30000)

  for (mode in c("query.jwt", "jwt")) {
    client <- make_jarm_test_client(response_mode = mode)
    browser_token <- valid_browser_token()
    cleared <- list()
    sess <- shiny::MockShinySession[["new"]]()
    orig <- sess[["sendCustomMessage"]]
    sess[["sendCustomMessage"]] <- function(type, message) {
      if (identical(type, "shinyOAuth:clearQueryAndFixTitle")) {
        cleared[[length(cleared) + 1L]] <<- message
      }
      orig(type, message)
    }

    shiny::testServer(
      app = oauth_module_server,
      args = list(
        id = "auth",
        client = client,
        auto_redirect = FALSE,
        indefinite_session = TRUE
      ),
      session = sess,
      expr = {
        values[["browser_token"]] <- browser_token
        values[["build_auth_url"]]()

        expect_length(client@state_store[["keys"]](), 1L)

        values[[".process_query"]](
          paste0(
            "?response=",
            utils::URLencode(oversized_response, reserved = TRUE)
          ),
          current_path = "/"
        )
        session[["flushReact"]]()

        expect_false(isTRUE(values[["authenticated"]]))
        expect_identical(values[["error"]], "invalid_callback_query")
        expect_match(values[["error_description"]] %||% "", "query string")
        expect_length(client@state_store[["keys"]](), 1L)
        expect_length(cleared, 1L)
        expect_true(isTRUE(cleared[[1L]][["dropResponse"]]))
      }
    )
  }
})

test_that("oauth_module_server drops reserved response for duplicate query JARM response params", {
  withr::local_options(list(shinyOAuth.expose_error_body = TRUE))
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  duplicate_response_query <- paste0(
    "?response=",
    utils::URLencode("header.payload.signature", reserved = TRUE),
    "&response=",
    utils::URLencode("attack.payload.signature", reserved = TRUE)
  )

  for (mode in c("query.jwt", "jwt")) {
    client <- make_jarm_test_client(response_mode = mode)
    browser_token <- valid_browser_token()
    cleared <- list()
    sess <- shiny::MockShinySession[["new"]]()
    orig <- sess[["sendCustomMessage"]]
    sess[["sendCustomMessage"]] <- function(type, message) {
      if (identical(type, "shinyOAuth:clearQueryAndFixTitle")) {
        cleared[[length(cleared) + 1L]] <<- message
      }
      orig(type, message)
    }

    shiny::testServer(
      app = oauth_module_server,
      args = list(
        id = "auth",
        client = client,
        auto_redirect = FALSE,
        indefinite_session = TRUE
      ),
      session = sess,
      expr = {
        values[["browser_token"]] <- browser_token
        values[["build_auth_url"]]()

        expect_length(client@state_store[["keys"]](), 1L)

        values[[".process_query"]](duplicate_response_query, current_path = "/")
        session[["flushReact"]]()

        expect_false(isTRUE(values[["authenticated"]]))
        expect_identical(values[["error"]], "invalid_callback_query")
        expect_match(
          values[["error_description"]] %||% "",
          "duplicate OAuth parameter: response"
        )
        expect_length(client@state_store[["keys"]](), 1L)
        expect_length(cleared, 1L)
        expect_true(isTRUE(cleared[[1L]][["dropResponse"]]))
      }
    )
  }
})

test_that("oauth_module_server accepts matching outer iss with query.jwt callbacks", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  sig_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(response_mode = "query.jwt")
  jwks <- list(keys = list(make_jarm_public_jwk(sig_key, kid = "sig-1")))
  browser_token <- valid_browser_token()

  with_mocked_bindings(
    fetch_jwks = function(...) jwks,
    swap_code_for_token_set = function(...) {
      list(access_token = "t", token_type = "Bearer", expires_in = 3600)
    },
    .package = "shinyOAuth",
    {
      shiny::testServer(
        app = oauth_module_server,
        args = list(
          id = "auth",
          client = client,
          auto_redirect = FALSE,
          indefinite_session = TRUE
        ),
        expr = {
          values[["browser_token"]] <- browser_token
          url <- values[["build_auth_url"]]()
          enc_state <- parse_query_param(url, "state")
          now <- floor(as.numeric(Sys.time()))
          response <- make_signed_jarm(
            payload_list = list(
              iss = client@provider@issuer,
              aud = client@client_id,
              exp = now + 300,
              code = "ok",
              state = enc_state
            ),
            key = sig_key,
            kid = "sig-1"
          )

          values[[".process_query"]](paste0(
            "?response=",
            utils::URLencode(response, reserved = TRUE),
            "&iss=",
            utils::URLencode(client@provider@issuer, reserved = TRUE)
          ))
          session[["flushReact"]]()

          expect_true(isTRUE(values[["authenticated"]]))
          expect_identical(values[["error"]], NULL)
        }
      )
    }
  )
})

test_that("oauth_module_server rejects direct query callbacks for query.jwt clients", {
  withr::local_options(list(shinyOAuth.expose_error_body = TRUE))
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  client <- make_jarm_test_client(response_mode = "query.jwt")
  browser_token <- valid_browser_token()

  with_mocked_bindings(
    swap_code_for_token_set = function(...) {
      fail(
        paste(
          "oauth_module_server should reject direct query callbacks for",
          "JARM clients before token exchange"
        )
      )
    },
    .package = "shinyOAuth",
    {
      shiny::testServer(
        app = oauth_module_server,
        args = list(
          id = "auth",
          client = client,
          auto_redirect = FALSE,
          indefinite_session = TRUE
        ),
        expr = {
          values[["browser_token"]] <- browser_token
          url <- values[["build_auth_url"]]()
          enc_state <- parse_query_param(url, "state")

          expect_length(client@state_store[["keys"]](), 1L)

          values[[".process_query"]](paste0(
            "?code=attack",
            "&state=",
            utils::URLencode(enc_state, reserved = TRUE),
            "&iss=",
            utils::URLencode(client@provider@issuer, reserved = TRUE)
          ))
          session[["flushReact"]]()

          expect_false(isTRUE(values[["authenticated"]]))
          expect_identical(values[["error"]], "invalid_callback_query")
          expect_match(
            values[["error_description"]] %||% "",
            "response parameter"
          )
          expect_length(client@state_store[["keys"]](), 1L)
        }
      )
    }
  )
})

test_that("oauth_module_server rejects direct query callbacks for form_post.jwt clients", {
  withr::local_options(list(shinyOAuth.expose_error_body = TRUE))
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  sig_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(response_mode = "form_post.jwt")
  jwks <- list(keys = list(make_jarm_public_jwk(sig_key, kid = "sig-1")))
  browser_token <- valid_browser_token()
  ui <- oauth_form_post_ui(shiny::fluidPage(), id = "auth", client = client)
  exchanged_codes <- character(0)

  with_mocked_bindings(
    fetch_jwks = function(...) jwks,
    swap_code_for_token_set = function(client, code, code_verifier) {
      exchanged_codes <<- c(exchanged_codes, code)
      list(access_token = "t", token_type = "Bearer", expires_in = 3600)
    },
    .package = "shinyOAuth",
    {
      shiny::testServer(
        app = oauth_module_server,
        args = list(
          id = "auth",
          client = client,
          auto_redirect = FALSE,
          indefinite_session = TRUE
        ),
        expr = {
          values[["browser_token"]] <- browser_token
          url <- values[["build_auth_url"]]()
          enc_state <- parse_query_param(url, "state")
          now <- floor(as.numeric(Sys.time()))

          expect_length(client@state_store[["keys"]](), 1L)

          values[[".process_query"]](paste0(
            "?code=attack",
            "&state=",
            utils::URLencode(enc_state, reserved = TRUE),
            "&iss=",
            utils::URLencode(client@provider@issuer, reserved = TRUE)
          ))
          session[["flushReact"]]()

          expect_false(isTRUE(values[["authenticated"]]))
          expect_identical(values[["error"]], "invalid_callback_query")
          expect_match(values[["error_description"]] %||% "", "form_post")
          expect_length(client@state_store[["keys"]](), 1L)
          expect_identical(exchanged_codes, character(0))

          response <- make_signed_jarm(
            payload_list = list(
              iss = client@provider@issuer,
              aud = "abc",
              exp = now + 300,
              code = "ok",
              state = enc_state
            ),
            key = sig_key,
            kid = "sig-1"
          )

          post_resp <- ui(make_jarm_form_post_req(
            body = paste0(
              "response=",
              utils::URLencode(response, reserved = TRUE)
            )
          ))
          expect_identical(post_resp[["status"]], 303L)

          handle <- parse_query_param(
            post_resp[["headers"]][["Location"]],
            "shinyOAuth_form_post",
            decode = TRUE
          )
          values[["error"]] <- NULL
          values[["error_description"]] <- NULL

          values[[".process_query"]](jarm_form_post_query(handle, "auth"))
          session[["flushReact"]]()

          expect_true(isTRUE(values[["authenticated"]]))
          expect_identical(values[["error"]], NULL)
          expect_identical(exchanged_codes, "ok")
          expect_length(client@state_store[["keys"]](), 0L)
        }
      )
    }
  )
})

test_that("oauth_module_server ignores query response params for form_post.jwt clients", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  client <- make_jarm_test_client(response_mode = "form_post.jwt")
  browser_token <- valid_browser_token()
  cleared <- list()
  sess <- shiny::MockShinySession[["new"]]()
  orig <- sess[["sendCustomMessage"]]
  sess[["sendCustomMessage"]] <- function(type, message) {
    if (identical(type, "shinyOAuth:clearQueryAndFixTitle")) {
      cleared[[length(cleared) + 1L]] <<- message
    }
    orig(type, message)
  }

  with_mocked_bindings(
    fetch_jwks = function(...) {
      fail(
        paste(
          "oauth_module_server should ignore query response params for",
          "form_post.jwt clients before JWKS fetch"
        )
      )
    },
    swap_code_for_token_set = function(...) {
      fail(
        paste(
          "oauth_module_server should ignore query response params for",
          "form_post.jwt clients before token exchange"
        )
      )
    },
    .package = "shinyOAuth",
    {
      shiny::testServer(
        app = oauth_module_server,
        args = list(
          id = "auth",
          client = client,
          auto_redirect = FALSE,
          indefinite_session = TRUE
        ),
        session = sess,
        expr = {
          values[["browser_token"]] <- browser_token
          values[["build_auth_url"]]()

          expect_length(client@state_store[["keys"]](), 1L)

          values[[".process_query"]]("?response=not-a-compact-jwt")
          session[["flushReact"]]()

          expect_false(isTRUE(values[["authenticated"]]))
          expect_null(values[["error"]])
          expect_null(values[["error_description"]])
          expect_length(client@state_store[["keys"]](), 1L)
          expect_length(cleared, 0L)
        }
      )
    }
  )
})

test_that("oauth_module_server rejects form_post.jwt handles mixed with compact response params", {
  withr::local_options(list(shinyOAuth.expose_error_body = TRUE))
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  client <- make_jarm_test_client(response_mode = "form_post.jwt")
  browser_token <- valid_browser_token()

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = client,
      auto_redirect = FALSE,
      indefinite_session = TRUE
    ),
    expr = {
      values[["browser_token"]] <- browser_token
      values[["build_auth_url"]]()
      handle <- shinyOAuth:::oauth_form_post_store_set(
        client,
        "auth",
        list(response = "header.payload.signature")
      )

      values[[".process_query"]](paste0(
        jarm_form_post_query(handle, "auth"),
        "&response=header.payload.signature"
      ))
      session[["flushReact"]]()

      expect_identical(values[["error"]], "invalid_callback_query")
      expect_match(
        values[["error_description"]] %||% "",
        "must not be combined"
      )
      expect_false(isTRUE(values[["authenticated"]]))
    }
  )
})

test_that("oauth_module_server rejects invalid query response params for query.jwt clients on the callback route", {
  withr::local_options(list(shinyOAuth.expose_error_body = TRUE))
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  client <- make_jarm_test_client(response_mode = "query.jwt")
  browser_token <- valid_browser_token()
  cleared <- list()
  sess <- shiny::MockShinySession[["new"]]()
  orig <- sess[["sendCustomMessage"]]
  sess[["sendCustomMessage"]] <- function(type, message) {
    if (identical(type, "shinyOAuth:clearQueryAndFixTitle")) {
      cleared[[length(cleared) + 1L]] <<- message
    }
    orig(type, message)
  }

  with_mocked_bindings(
    fetch_jwks = function(...) {
      fail(
        paste(
          "oauth_module_server should ignore unrelated query response",
          "params before JWKS fetch"
        )
      )
    },
    swap_code_for_token_set = function(...) {
      fail(
        paste(
          "oauth_module_server should ignore unrelated query response",
          "params before token exchange"
        )
      )
    },
    .package = "shinyOAuth",
    {
      shiny::testServer(
        app = oauth_module_server,
        args = list(
          id = "auth",
          client = client,
          auto_redirect = FALSE,
          indefinite_session = TRUE
        ),
        session = sess,
        expr = {
          values[["browser_token"]] <- browser_token
          values[["build_auth_url"]]()

          expect_length(client@state_store[["keys"]](), 1L)

          values[[".process_query"]](
            "?response=not-a-compact-jwt",
            current_path = "/"
          )
          session[["flushReact"]]()

          expect_false(isTRUE(values[["authenticated"]]))
          expect_identical(values[["error"]], "invalid_callback_query")
          expect_match(values[["error_description"]] %||% "", "compact JWT")
          expect_length(client@state_store[["keys"]](), 1L)
          expect_length(cleared, 1L)
          expect_true(isTRUE(cleared[[1L]][["dropResponse"]]))
        }
      )
    }
  )
})

test_that("oauth_module_server rejects invalid query response params for jwt alias clients on the callback route", {
  withr::local_options(list(shinyOAuth.expose_error_body = TRUE))
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  client <- make_jarm_test_client(response_mode = "jwt")
  browser_token <- valid_browser_token()
  cleared <- list()
  sess <- shiny::MockShinySession[["new"]]()
  orig <- sess[["sendCustomMessage"]]
  sess[["sendCustomMessage"]] <- function(type, message) {
    if (identical(type, "shinyOAuth:clearQueryAndFixTitle")) {
      cleared[[length(cleared) + 1L]] <<- message
    }
    orig(type, message)
  }

  with_mocked_bindings(
    fetch_jwks = function(...) {
      fail(
        paste(
          "oauth_module_server should ignore unrelated query response",
          "params for the jwt alias before JWKS fetch"
        )
      )
    },
    swap_code_for_token_set = function(...) {
      fail(
        paste(
          "oauth_module_server should ignore unrelated query response",
          "params for the jwt alias before token exchange"
        )
      )
    },
    .package = "shinyOAuth",
    {
      shiny::testServer(
        app = oauth_module_server,
        args = list(
          id = "auth",
          client = client,
          auto_redirect = FALSE,
          indefinite_session = TRUE
        ),
        session = sess,
        expr = {
          values[["browser_token"]] <- browser_token
          values[["build_auth_url"]]()

          expect_length(client@state_store[["keys"]](), 1L)

          values[[".process_query"]](
            "?response=not-a-compact-jwt",
            current_path = "/"
          )
          session[["flushReact"]]()

          expect_false(isTRUE(values[["authenticated"]]))
          expect_identical(values[["error"]], "invalid_callback_query")
          expect_match(values[["error_description"]] %||% "", "compact JWT")
          expect_length(client@state_store[["keys"]](), 1L)
          expect_length(cleared, 1L)
          expect_true(isTRUE(cleared[[1L]][["dropResponse"]]))
        }
      )
    }
  )
})

test_that("oauth_module_server ignores response app params off the query JARM callback route", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  for (mode in c("query.jwt", "jwt")) {
    client <- make_jarm_test_client(response_mode = mode)
    browser_token <- valid_browser_token()
    cleared <- list()
    sess <- shiny::MockShinySession[["new"]]()
    orig <- sess[["sendCustomMessage"]]
    sess[["sendCustomMessage"]] <- function(type, message) {
      if (identical(type, "shinyOAuth:clearQueryAndFixTitle")) {
        cleared[[length(cleared) + 1L]] <<- message
      }
      orig(type, message)
    }

    with_mocked_bindings(
      fetch_jwks = function(...) {
        fail(
          paste(
            "oauth_module_server should ignore off-route response app",
            "params before JWKS fetch"
          )
        )
      },
      swap_code_for_token_set = function(...) {
        fail(
          paste(
            "oauth_module_server should ignore off-route response app",
            "params before token exchange"
          )
        )
      },
      .package = "shinyOAuth",
      {
        shiny::testServer(
          app = oauth_module_server,
          args = list(
            id = "auth",
            client = client,
            auto_redirect = FALSE,
            indefinite_session = TRUE
          ),
          session = sess,
          expr = {
            values[["browser_token"]] <- browser_token
            values[["build_auth_url"]]()

            expect_length(client@state_store[["keys"]](), 1L)

            values[[".process_query"]](
              "?response=not-a-compact-jwt",
              current_path = "/dashboard"
            )
            session[["flushReact"]]()

            expect_false(isTRUE(values[["authenticated"]]))
            expect_null(values[["error"]])
            expect_null(values[["error_description"]])
            expect_length(client@state_store[["keys"]](), 1L)
            expect_length(cleared, 0L)
          }
        )
      }
    )
  }
})

test_that("oauth_module_server rejects malformed query JARM response params", {
  withr::local_options(list(shinyOAuth.expose_error_body = TRUE))
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  malformed_response <- make_compact_jose_token(
    header_json = '{"alg":"RS256","typ":"JWT"}',
    payload_list = list(code = "ok"),
    signature = ""
  )

  for (mode in c("query.jwt", "jwt")) {
    client <- make_jarm_test_client(response_mode = mode)
    browser_token <- valid_browser_token()
    cleared <- list()
    sess <- shiny::MockShinySession[["new"]]()
    orig <- sess[["sendCustomMessage"]]
    sess[["sendCustomMessage"]] <- function(type, message) {
      if (identical(type, "shinyOAuth:clearQueryAndFixTitle")) {
        cleared[[length(cleared) + 1L]] <<- message
      }
      orig(type, message)
    }

    with_mocked_bindings(
      fetch_jwks = function(...) {
        fail(
          paste(
            "oauth_module_server should reject malformed query JARM",
            "before JWKS fetch"
          )
        )
      },
      swap_code_for_token_set = function(...) {
        fail(
          paste(
            "oauth_module_server should reject malformed query JARM",
            "before token exchange"
          )
        )
      },
      .package = "shinyOAuth",
      {
        shiny::testServer(
          app = oauth_module_server,
          args = list(
            id = "auth",
            client = client,
            auto_redirect = TRUE,
            indefinite_session = TRUE
          ),
          session = sess,
          expr = {
            values[["browser_token"]] <- browser_token
            values[["build_auth_url"]]()

            expect_length(client@state_store[["keys"]](), 1L)

            values[[".process_query"]](
              paste0(
                "?response=",
                utils::URLencode(malformed_response, reserved = TRUE)
              ),
              current_path = "/"
            )
            session[["flushReact"]]()

            expect_false(isTRUE(values[["authenticated"]]))
            expect_identical(values[["error"]], "invalid_callback_query")
            expect_match(values[["error_description"]] %||% "", "compact JWT")
            expect_length(client@state_store[["keys"]](), 1L)
            expect_length(cleared, 1L)
            expect_true(isTRUE(cleared[[1L]][["dropResponse"]]))
          }
        )
      }
    )
  }
})

test_that("oauth_module_server handles query.jwt error callbacks and blocks replay", {
  withr::local_options(list(shinyOAuth.expose_error_body = TRUE))
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  sig_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(response_mode = "query.jwt")
  jwks <- list(keys = list(make_jarm_public_jwk(sig_key, kid = "sig-1")))
  browser_token <- valid_browser_token()

  with_mocked_bindings(
    fetch_jwks = function(...) jwks,
    swap_code_for_token_set = function(...) {
      fail(
        "oauth_module_server should not exchange tokens for JARM error callbacks"
      )
    },
    .package = "shinyOAuth",
    {
      shiny::testServer(
        app = oauth_module_server,
        args = list(
          id = "auth",
          client = client,
          auto_redirect = FALSE,
          indefinite_session = TRUE
        ),
        expr = {
          values[["browser_token"]] <- browser_token
          url <- values[["build_auth_url"]]()
          enc_state <- parse_query_param(url, "state")
          now <- floor(as.numeric(Sys.time()))
          response <- make_signed_jarm(
            payload_list = list(
              iss = client@provider@issuer,
              aud = "abc",
              exp = now + 300,
              error = "access_denied",
              error_description = "Denied",
              state = enc_state
            ),
            key = sig_key,
            kid = "sig-1"
          )
          query <- paste0(
            "?response=",
            utils::URLencode(response, reserved = TRUE)
          )

          values[[".process_query"]](query)
          session[["flushReact"]]()

          expect_false(isTRUE(values[["authenticated"]]))
          expect_identical(values[["error"]], "access_denied")
          expect_identical(values[["error_description"]], "Denied")
          expect_null(values[["error_uri"]])
          expect_length(client@state_store[["keys"]](), 0L)
          expect_null(values[["browser_token"]])

          values[["error"]] <- NULL
          values[["error_description"]] <- NULL
          values[["error_uri"]] <- NULL

          # Even supplying the retired binding cannot replay consumed state.
          values[["browser_token"]] <- browser_token
          values[[".process_query"]](query)
          session[["flushReact"]]()

          expect_identical(values[["error"]], "invalid_state")
          expect_match(
            values[["error_description"]] %||% "",
            "state",
            ignore.case = TRUE
          )
        }
      )
    }
  )
})

test_that("validate_jarm_response decrypts encrypted JARM payloads", {
  sig_key <- openssl::rsa_keygen()
  enc_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(
    response_mode = "query.jwt",
    jarm_encrypted_response_alg = "RSA-OAEP",
    jarm_encrypted_response_enc = "A256CBC-HS512",
    jarm_decryption_private_key = enc_key
  )
  client@provider@jarm_encryption_alg_values_supported <- "RSA-OAEP"
  client@provider@jarm_encryption_enc_values_supported <- "A256CBC-HS512"
  now <- floor(as.numeric(Sys.time()))
  inner_jwt <- make_signed_jarm(
    payload_list = list(
      iss = client@provider@issuer,
      aud = "abc",
      exp = now + 300,
      code = "ok",
      state = "state-1"
    ),
    key = sig_key,
    kid = "sig-1"
  )
  response <- shinyOAuth:::jwe_compact_encrypt(
    plaintext = inner_jwt,
    public_key = enc_key[["pubkey"]],
    alg = "RSA-OAEP",
    enc = "A256CBC-HS512",
    kid = "enc-1",
    cty = "JWT"
  )
  jwks <- list(keys = list(make_jarm_public_jwk(sig_key, kid = "sig-1")))

  local_mocked_bindings(
    fetch_jwks = function(...) jwks,
    .package = "shinyOAuth"
  )

  normalized <- shinyOAuth:::validate_jarm_response(client, response)

  expect_identical(normalized[["type"]], "code")
  expect_identical(normalized[["code"]], "ok")
  expect_identical(normalized[["state"]], "state-1")
})

test_that("validate_jarm_response rejects non-canonical encrypted JARM header casing", {
  sig_key <- openssl::rsa_keygen()
  enc_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(
    response_mode = "query.jwt",
    jarm_encrypted_response_alg = "RSA-OAEP",
    jarm_encrypted_response_enc = "A256CBC-HS512",
    jarm_decryption_private_key = enc_key
  )
  now <- floor(as.numeric(Sys.time()))
  inner_jwt <- make_signed_jarm(
    payload_list = list(
      iss = client@provider@issuer,
      aud = "abc",
      exp = now + 300,
      code = "ok",
      state = "state-1"
    ),
    key = sig_key,
    kid = "sig-1"
  )
  lower_alg <- make_encrypted_jarm(
    plaintext = inner_jwt,
    public_key = enc_key[["pubkey"]],
    alg = "RSA-OAEP",
    enc = "A256CBC-HS512",
    kid = "enc-1",
    cty = "JWT",
    extra_header = list(alg = "rsa-oaep")
  )
  lower_enc <- make_encrypted_jarm(
    plaintext = inner_jwt,
    public_key = enc_key[["pubkey"]],
    alg = "RSA-OAEP",
    enc = "A256CBC-HS512",
    kid = "enc-1",
    cty = "JWT",
    extra_header = list(enc = "a256cbc-hs512")
  )

  local_mocked_bindings(
    jwe_compact_decrypt = function(...) {
      fail(
        "non-canonical encrypted JARM headers should be rejected before decryption"
      )
    },
    fetch_jwks = function(...) {
      fail(
        paste(
          "non-canonical encrypted JARM headers should be rejected before",
          "signature verification"
        )
      )
    },
    .package = "shinyOAuth"
  )

  expect_error(
    shinyOAuth:::validate_jarm_response(client, lower_alg),
    class = "shinyOAuth_state_error",
    regexp = "Encrypted JARM alg mismatch"
  )
  expect_error(
    shinyOAuth:::validate_jarm_response(client, lower_enc),
    class = "shinyOAuth_state_error",
    regexp = "Encrypted JARM enc mismatch"
  )
})

test_that("validate_jarm_response rejects encrypted JARM crit headers", {
  sig_key <- openssl::rsa_keygen()
  enc_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(
    response_mode = "query.jwt",
    jarm_encrypted_response_alg = "RSA-OAEP",
    jarm_encrypted_response_enc = "A256CBC-HS512",
    jarm_decryption_private_key = enc_key
  )
  now <- floor(as.numeric(Sys.time()))
  inner_jwt <- make_signed_jarm(
    payload_list = list(
      iss = client@provider@issuer,
      aud = "abc",
      exp = now + 300,
      code = "ok",
      state = "state-1"
    ),
    key = sig_key,
    kid = "sig-1"
  )
  response <- make_encrypted_jarm(
    plaintext = inner_jwt,
    public_key = enc_key[["pubkey"]],
    alg = "RSA-OAEP",
    enc = "A256CBC-HS512",
    kid = "enc-1",
    cty = "JWT",
    extra_header = list(crit = list("exp"), exp = TRUE)
  )

  local_mocked_bindings(
    jwe_compact_decrypt = function(...) {
      fail(
        "outer JWE crit headers should be rejected before decryption"
      )
    },
    fetch_jwks = function(...) {
      fail(
        "outer JWE crit headers should be rejected before signature verification"
      )
    },
    .package = "shinyOAuth"
  )

  expect_error(
    shinyOAuth:::validate_jarm_response(client, response),
    class = "shinyOAuth_state_error",
    regexp = "unsupported critical header parameter"
  )
})

test_that("validate_jarm_response rejects encrypted JARM without JWT cty", {
  sig_key <- openssl::rsa_keygen()
  enc_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(
    response_mode = "query.jwt",
    jarm_encrypted_response_alg = "RSA-OAEP",
    jarm_encrypted_response_enc = "A256CBC-HS512",
    jarm_decryption_private_key = enc_key
  )
  now <- floor(as.numeric(Sys.time()))
  inner_jwt <- make_signed_jarm(
    payload_list = list(
      iss = client@provider@issuer,
      aud = "abc",
      exp = now + 300,
      code = "ok",
      state = "state-1"
    ),
    key = sig_key,
    kid = "sig-1"
  )
  missing_cty <- make_encrypted_jarm(
    plaintext = inner_jwt,
    public_key = enc_key[["pubkey"]],
    alg = "RSA-OAEP",
    enc = "A256CBC-HS512",
    kid = "enc-1"
  )
  wrong_cty <- make_encrypted_jarm(
    plaintext = inner_jwt,
    public_key = enc_key[["pubkey"]],
    alg = "RSA-OAEP",
    enc = "A256CBC-HS512",
    kid = "enc-1",
    cty = "application/jwt"
  )

  local_mocked_bindings(
    jwe_compact_decrypt = function(...) {
      fail(
        "outer JWE cty should be rejected before decryption"
      )
    },
    fetch_jwks = function(...) {
      fail(
        "outer JWE cty should be rejected before signature verification"
      )
    },
    .package = "shinyOAuth"
  )

  expect_error(
    shinyOAuth:::validate_jarm_response(client, missing_cty),
    class = "shinyOAuth_state_error",
    regexp = "missing required cty header"
  )
  expect_error(
    shinyOAuth:::validate_jarm_response(client, wrong_cty),
    class = "shinyOAuth_state_error",
    regexp = "cty header invalid"
  )
})

test_that("validate_jarm_response rejects partially matched encrypted header names", {
  enc_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(
    response_mode = "query.jwt",
    jarm_encrypted_response_alg = "RSA-OAEP",
    jarm_encrypted_response_enc = "A256CBC-HS512",
    jarm_decryption_private_key = enc_key
  )

  missing_enc <- make_compact_jwe_with_header(
    '{"alg":"RSA-OAEP","encx":"A256CBC-HS512","cty":"JWT"}'
  )
  missing_cty <- make_compact_jwe_with_header(
    '{"alg":"RSA-OAEP","enc":"A256CBC-HS512","ctyx":"JWT"}'
  )

  local_mocked_bindings(
    jwe_compact_decrypt = function(...) {
      fail(
        paste(
          "validate_jarm_response should reject exact-name encrypted header",
          "mismatches before decryption"
        )
      )
    },
    fetch_jwks = function(...) {
      fail(
        paste(
          "validate_jarm_response should reject exact-name encrypted header",
          "mismatches before JWKS fetch"
        )
      )
    },
    .package = "shinyOAuth"
  )

  expect_error(
    shinyOAuth:::validate_jarm_response(client, missing_enc),
    class = "shinyOAuth_state_error",
    regexp = "header missing enc"
  )

  expect_error(
    shinyOAuth:::validate_jarm_response(client, missing_cty),
    class = "shinyOAuth_state_error",
    regexp = "missing required cty header"
  )
})

test_that("validate_jarm_response rejects encrypted JARM with wrong kid", {
  sig_key <- openssl::rsa_keygen()
  enc_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(
    response_mode = "query.jwt",
    jarm_encrypted_response_alg = "RSA-OAEP",
    jarm_encrypted_response_enc = "A256CBC-HS512",
    jarm_decryption_private_key = enc_key,
    jarm_decryption_private_key_kid = "enc-expected"
  )
  now <- floor(as.numeric(Sys.time()))
  inner_jwt <- make_signed_jarm(
    payload_list = list(
      iss = client@provider@issuer,
      aud = "abc",
      exp = now + 300,
      code = "ok",
      state = "state-1"
    ),
    key = sig_key,
    kid = "sig-1"
  )
  response <- make_encrypted_jarm(
    plaintext = inner_jwt,
    public_key = enc_key[["pubkey"]],
    alg = "RSA-OAEP",
    enc = "A256CBC-HS512",
    kid = "enc-actual",
    cty = "JWT"
  )

  local_mocked_bindings(
    jwe_compact_decrypt = function(...) {
      fail(
        "outer JWE kid mismatch should be rejected before decryption"
      )
    },
    fetch_jwks = function(...) {
      fail(
        "outer JWE kid mismatch should be rejected before signature verification"
      )
    },
    .package = "shinyOAuth"
  )

  expect_error(
    shinyOAuth:::validate_jarm_response(client, response),
    class = "shinyOAuth_state_error",
    regexp = "Encrypted JARM kid mismatch"
  )
})

test_that("validate_jarm_response wraps malformed encrypted JARM failures", {
  sig_key <- openssl::rsa_keygen()
  enc_key <- openssl::rsa_keygen()
  wrong_key <- openssl::rsa_keygen()
  now <- floor(as.numeric(Sys.time()))
  inner_jwt <- make_signed_jarm(
    payload_list = list(
      iss = "https://issuer.example.com",
      aud = "abc",
      exp = now + 300,
      code = "ok",
      state = "state-1"
    ),
    key = sig_key,
    kid = "sig-1"
  )
  encrypted_response <- shinyOAuth:::jwe_compact_encrypt(
    plaintext = inner_jwt,
    public_key = enc_key[["pubkey"]],
    alg = "RSA-OAEP",
    enc = "A256CBC-HS512",
    kid = "enc-1",
    cty = "JWT"
  )

  parse_client <- make_jarm_test_client(
    response_mode = "query.jwt",
    jarm_encrypted_response_alg = "RSA-OAEP",
    jarm_encrypted_response_enc = "A256CBC-HS512",
    jarm_decryption_private_key = enc_key
  )
  parse_client@provider@jarm_encryption_alg_values_supported <-
    "RSA-OAEP"
  parse_client@provider@jarm_encryption_enc_values_supported <-
    "A256CBC-HS512"

  decrypt_client <- make_jarm_test_client(
    response_mode = "query.jwt",
    jarm_encrypted_response_alg = "RSA-OAEP",
    jarm_encrypted_response_enc = "A256CBC-HS512",
    jarm_decryption_private_key = wrong_key
  )
  decrypt_client@provider@jarm_encryption_alg_values_supported <-
    "RSA-OAEP"
  decrypt_client@provider@jarm_encryption_enc_values_supported <-
    "A256CBC-HS512"

  expect_error(
    shinyOAuth:::validate_jarm_response(parse_client, "a.b.c.d.e"),
    class = "shinyOAuth_state_error",
    regexp = "Encrypted JARM response could not be parsed"
  )
  expect_error(
    shinyOAuth:::validate_jarm_response(decrypt_client, encrypted_response),
    class = "shinyOAuth_state_error",
    regexp = "Encrypted JARM response could not be decrypted"
  )
})

test_that("oauth_form_post_ui returns 400 for malformed encrypted JARM callbacks", {
  enc_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(
    response_mode = "form_post.jwt",
    jarm_encrypted_response_alg = "RSA-OAEP",
    jarm_encrypted_response_enc = "A256CBC-HS512",
    jarm_decryption_private_key = enc_key
  )
  client@provider@jarm_encryption_alg_values_supported <-
    "RSA-OAEP"
  client@provider@jarm_encryption_enc_values_supported <-
    "A256CBC-HS512"
  ui <- oauth_form_post_ui(shiny::fluidPage(), id = "auth", client = client)
  keys_before <- sort(client@state_store[["keys"]]())

  resp <- callback_rejection_terminal(
    ui,
    make_jarm_form_post_req(
      body = "response=a.b.c.d.e"
    )
  )

  expect_identical(resp[["status"]], 400L)
  expect_match(
    resp[["content"]],
    "Encrypted JARM response could not be parsed",
    fixed = TRUE
  )
  expect_false("Location" %in% names(resp[["headers"]]))
  expect_identical(sort(client@state_store[["keys"]]()), keys_before)
})

test_that("oauth_module_server handles query.jwt callbacks", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  sig_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(response_mode = "query.jwt")
  jwks <- list(keys = list(make_jarm_public_jwk(sig_key, kid = "sig-1")))
  browser_token <- valid_browser_token()

  with_mocked_bindings(
    fetch_jwks = function(...) jwks,
    swap_code_for_token_set = function(client, code, code_verifier) {
      list(access_token = "t", token_type = "Bearer", expires_in = 3600)
    },
    .package = "shinyOAuth",
    {
      shiny::testServer(
        app = oauth_module_server,
        args = list(
          id = "auth",
          client = client,
          auto_redirect = FALSE,
          indefinite_session = TRUE
        ),
        expr = {
          values[["browser_token"]] <- browser_token
          url <- values[["build_auth_url"]]()
          enc_state <- parse_query_param(url, "state")
          now <- floor(as.numeric(Sys.time()))
          response <- make_signed_jarm(
            payload_list = list(
              iss = client@provider@issuer,
              aud = "abc",
              exp = now + 300,
              code = "ok",
              state = enc_state
            ),
            key = sig_key,
            kid = "sig-1"
          )

          values[[".process_query"]](paste0(
            "?response=",
            utils::URLencode(response, reserved = TRUE)
          ))
          session[["flushReact"]]()

          expect_true(isTRUE(values[["authenticated"]]))
          expect_identical(values[["error"]], NULL)
        }
      )
    }
  )
})

test_that("oauth_module_server exposes one encrypted query.jwt decryption failure message", {
  withr::local_options(list(shinyOAuth.expose_error_body = TRUE))
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  sig_key <- openssl::rsa_keygen()
  enc_key <- openssl::rsa_keygen()
  jwks <- list(keys = list(make_jarm_public_jwk(sig_key, kid = "sig-1")))
  browser_token <- valid_browser_token()
  mutation_cases <- list(
    list(label = "encrypted_key", part_index = 2L),
    list(label = "ciphertext", part_index = 4L),
    list(label = "tag", part_index = 5L)
  )

  for (case in mutation_cases) {
    client <- make_jarm_test_client(
      response_mode = "query.jwt",
      jarm_encrypted_response_alg = "RSA-OAEP",
      jarm_encrypted_response_enc = "A256CBC-HS512",
      jarm_decryption_private_key = enc_key
    )
    client@provider@jarm_encryption_alg_values_supported <-
      "RSA-OAEP"
    client@provider@jarm_encryption_enc_values_supported <-
      "A256CBC-HS512"

    with_mocked_bindings(
      fetch_jwks = function(...) jwks,
      swap_code_for_token_set = function(...) {
        fail(
          paste(
            "encrypted JARM decryption failures must be rejected before token exchange",
            case[["label"]]
          )
        )
      },
      .package = "shinyOAuth",
      {
        shiny::testServer(
          app = oauth_module_server,
          args = list(
            id = "auth",
            client = client,
            auto_redirect = FALSE,
            indefinite_session = TRUE
          ),
          expr = {
            values[["browser_token"]] <- browser_token
            url <- values[["build_auth_url"]]()
            enc_state <- parse_query_param(url, "state")
            now <- floor(as.numeric(Sys.time()))
            inner_response <- make_signed_jarm(
              payload_list = list(
                iss = client@provider@issuer,
                aud = client@client_id,
                exp = now + 300,
                code = "ok",
                state = enc_state
              ),
              key = sig_key,
              kid = "sig-1"
            )
            encrypted_response <- make_encrypted_jarm(
              plaintext = inner_response,
              public_key = enc_key[["pubkey"]],
              alg = "RSA-OAEP",
              enc = "A256CBC-HS512",
              cty = "JWT"
            )
            parts <- strsplit(encrypted_response, ".", fixed = TRUE)[[1]]
            tampered_part <- shinyOAuth:::base64url_decode_raw(
              parts[[case[["part_index"]]]]
            )
            tampered_part[1] <- as.raw(bitwXor(
              as.integer(tampered_part[1]),
              1L
            ))
            parts[[case[["part_index"]]]] <- shinyOAuth:::base64url_encode(
              tampered_part
            )

            values[[".process_query"]](paste0(
              "?response=",
              utils::URLencode(paste(parts, collapse = "."), reserved = TRUE)
            ))
            session[["flushReact"]]()

            expect_false(
              isTRUE(values[["authenticated"]]),
              info = case[["label"]]
            )
            expect_identical(
              values[["error"]],
              "invalid_state",
              info = case[["label"]]
            )
            description <- gsub(
              "\\s+",
              " ",
              trimws(values[["error_description"]] %||% "")
            )

            expect_match(
              description,
              "Encrypted JARM response could not be decrypted",
              info = case[["label"]]
            )
            expect_false(
              grepl(
                "encrypted key|ciphertext|authentication tag",
                description,
                ignore.case = TRUE
              ),
              info = case[["label"]]
            )
          }
        )
      }
    )
  }
})

test_that("oauth_module_server ignores prefixed direct code callbacks for query JARM clients", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cases <- expand.grid(
    response_mode = c("query.jwt", "jwt"),
    async = c(FALSE, TRUE),
    stringsAsFactors = FALSE
  )

  for (idx in seq_len(nrow(cases))) {
    response_mode <- cases[["response_mode"]][[idx]]
    async <- cases[["async"]][[idx]]
    info <- paste("response_mode =", response_mode, ", async =", async)
    client <- make_jarm_test_client(response_mode = response_mode)
    browser_token <- valid_browser_token()

    with_mocked_bindings(
      fetch_jwks = function(...) {
        fail(paste(
          "Prefixed direct callback params must not trigger JARM JWKS fetches",
          info
        ))
      },
      swap_code_for_token_set = function(...) {
        fail(paste(
          "Prefixed direct callback params must not trigger token exchange",
          info
        ))
      },
      .package = "shinyOAuth",
      {
        shiny::testServer(
          app = oauth_module_server,
          args = list(
            id = "auth",
            client = client,
            auto_redirect = FALSE,
            async = async,
            indefinite_session = TRUE
          ),
          expr = {
            values[["browser_token"]] <- browser_token
            url <- values[["build_auth_url"]]()
            enc_state <- parse_query_param(url, "state")
            keys_before <- sort(client@state_store[["keys"]]())

            expect_equal(length(keys_before), 1L, info = info)

            values[[".process_query"]](paste0(
              "?code_alias=ok",
              "&state_alias=",
              enc_state,
              "&iss_alias=",
              utils::URLencode(client@provider@issuer, reserved = TRUE)
            ))
            session[["flushReact"]]()

            expect_false(isTRUE(values[["authenticated"]]), info = info)
            expect_null(values[["error"]], info = info)
            expect_identical(
              sort(client@state_store[["keys"]]()),
              keys_before,
              info = info
            )
          }
        )
      }
    )
  }
})

test_that("oauth_module_server ignores prefixed error callbacks for query JARM clients", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  cases <- expand.grid(
    response_mode = c("query.jwt", "jwt"),
    async = c(FALSE, TRUE),
    stringsAsFactors = FALSE
  )

  for (idx in seq_len(nrow(cases))) {
    response_mode <- cases[["response_mode"]][[idx]]
    async <- cases[["async"]][[idx]]
    info <- paste("response_mode =", response_mode, ", async =", async)
    client <- make_jarm_test_client(response_mode = response_mode)
    browser_token <- valid_browser_token()

    shiny::testServer(
      app = oauth_module_server,
      args = list(
        id = "auth",
        client = client,
        auto_redirect = FALSE,
        async = async,
        indefinite_session = TRUE
      ),
      expr = {
        values[["browser_token"]] <- browser_token
        url <- values[["build_auth_url"]]()
        enc_state <- parse_query_param(url, "state")
        keys_before <- sort(client@state_store[["keys"]]())

        expect_equal(length(keys_before), 1L, info = info)

        values[[".process_query"]](paste0(
          "?error_alias=access_denied",
          "&state_alias=",
          enc_state,
          "&iss_alias=",
          utils::URLencode(client@provider@issuer, reserved = TRUE)
        ))
        session[["flushReact"]]()

        expect_false(isTRUE(values[["authenticated"]]), info = info)
        expect_null(values[["error"]], info = info)
        expect_identical(
          sort(client@state_store[["keys"]]()),
          keys_before,
          info = info
        )
      }
    )
  }
})

test_that("oauth_module_server rejects query JARM responses for form_post.jwt clients", {
  withr::local_options(list(shinyOAuth.expose_error_body = TRUE))
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  sig_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(response_mode = "form_post.jwt")
  browser_token <- valid_browser_token()

  with_mocked_bindings(
    fetch_jwks = function(...) {
      fail(
        paste(
          "oauth_module_server should reject query JARM responses for",
          "form_post.jwt clients before JARM signature validation"
        )
      )
    },
    swap_code_for_token_set = function(...) {
      fail(
        paste(
          "oauth_module_server should reject query JARM responses for",
          "form_post.jwt clients before token exchange"
        )
      )
    },
    .package = "shinyOAuth",
    {
      shiny::testServer(
        app = oauth_module_server,
        args = list(
          id = "auth",
          client = client,
          auto_redirect = FALSE,
          indefinite_session = TRUE
        ),
        expr = {
          values[["browser_token"]] <- browser_token
          url <- values[["build_auth_url"]]()
          enc_state <- parse_query_param(url, "state")
          now <- floor(as.numeric(Sys.time()))
          response <- make_signed_jarm(
            payload_list = list(
              iss = client@provider@issuer,
              aud = client@client_id,
              exp = now + 300,
              code = "ok",
              state = enc_state
            ),
            key = sig_key,
            kid = "sig-1"
          )

          expect_length(client@state_store[["keys"]](), 1L)

          values[[".process_query"]](paste0(
            "?response=",
            utils::URLencode(response, reserved = TRUE)
          ))
          session[["flushReact"]]()

          expect_false(isTRUE(values[["authenticated"]]))
          expect_identical(values[["error"]], "invalid_callback_query")
          expect_match(values[["error_description"]] %||% "", "form_post")
          expect_length(client@state_store[["keys"]](), 1L)
        }
      )
    }
  )
})

test_that("oauth_form_post_ui rejects form_post.jwt bodies that mix response with direct callback params", {
  client <- make_jarm_test_client(response_mode = "form_post.jwt")
  ui <- oauth_form_post_ui(shiny::fluidPage(), id = "auth", client = client)
  keys_before <- sort(client@state_store[["keys"]]())
  events <- list()
  old <- options(shinyOAuth.audit_hook = function(e) {
    events[[length(events) + 1L]] <<- e
  })
  on.exit(options(old), add = TRUE)

  resp <- callback_rejection_terminal(
    ui,
    make_jarm_form_post_req(
      body = paste0(
        "response=header.payload.signature",
        "&code=attack"
      )
    )
  )

  expect_identical(resp[["status"]], 400L)
  expect_identical(
    resp[["content"]],
    paste(
      "OAuth form_post JARM callback must not contain both response and",
      "direct OAuth callback parameters."
    )
  )
  expect_false("Location" %in% names(resp[["headers"]]))
  expect_identical(sort(client@state_store[["keys"]]()), keys_before)

  reject_events <- Filter(
    function(e) {
      identical(e[["type"]], "audit_callback_validation_failed") &&
        identical(e[["phase"]], "form_post_request_validation")
    },
    events
  )
  expect_length(reject_events, 1L)
  expect_match(
    reject_events[[1L]][["error_class"]] %||% "",
    "shinyOAuth_form_post_http_error",
    fixed = TRUE
  )
})

test_that("oauth_form_post_ui rejects direct form_post callbacks for form_post.jwt clients", {
  client <- make_jarm_test_client(response_mode = "form_post.jwt")
  ui <- oauth_form_post_ui(shiny::fluidPage(), id = "auth", client = client)
  keys_before <- sort(client@state_store[["keys"]]())

  resp <- callback_rejection_terminal(
    ui,
    make_jarm_form_post_req(
      body = paste0(
        "code=attack",
        "&state=state-1",
        "&iss=",
        utils::URLencode(client@provider@issuer, reserved = TRUE)
      )
    )
  )

  expect_identical(resp[["status"]], 400L)
  expect_identical(
    resp[["content"]],
    paste(
      "OAuth form_post JARM callback must include the response",
      "parameter; direct OAuth callback parameters are not accepted."
    )
  )
  expect_false("Location" %in% names(resp[["headers"]]))
  expect_identical(sort(client@state_store[["keys"]]()), keys_before)
})

test_that("oauth_form_post_ui rejects prefixed response fields for form_post.jwt clients", {
  sig_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(response_mode = "form_post.jwt")
  ui <- oauth_form_post_ui(shiny::fluidPage(), id = "auth", client = client)
  auth_url <- shinyOAuth::prepare_call(
    client,
    browser_token = valid_browser_token()
  )
  enc_state <- parse_query_param(auth_url, "state")
  now <- floor(as.numeric(Sys.time()))
  response <- make_signed_jarm(
    payload_list = list(
      iss = client@provider@issuer,
      aud = client@client_id,
      exp = now + 300,
      code = "ok",
      state = enc_state
    ),
    key = sig_key,
    kid = "sig-1"
  )
  keys_before <- sort(client@state_store[["keys"]]())

  with_mocked_bindings(
    fetch_jwks = function(...) {
      fail(
        paste(
          "Prefixed response fields must be rejected before JARM validation",
          "runs"
        )
      )
    },
    .package = "shinyOAuth",
    {
      resp <- callback_rejection_terminal(
        ui,
        make_jarm_form_post_req(
          body = paste0("response_alias=", response)
        )
      )

      expect_identical(resp[["status"]], 400L)
      expect_identical(
        resp[["content"]],
        paste(
          "OAuth form_post JARM callback must include the response",
          "parameter; direct OAuth callback parameters are not accepted."
        )
      )
      expect_false("Location" %in% names(resp[["headers"]]))
      expect_identical(sort(client@state_store[["keys"]]()), keys_before)
    }
  )
})

test_that("oauth_form_post_ui accepts matching outer iss in form_post.jwt bodies", {
  sig_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(response_mode = "form_post.jwt")
  ui <- oauth_form_post_ui(shiny::fluidPage(), id = "auth", client = client)
  jwks <- list(keys = list(make_jarm_public_jwk(sig_key, kid = "sig-1")))
  auth_url <- shinyOAuth::prepare_call(
    client,
    browser_token = valid_browser_token()
  )
  enc_state <- parse_query_param(auth_url, "state")
  now <- floor(as.numeric(Sys.time()))
  response <- make_signed_jarm(
    payload_list = list(
      iss = client@provider@issuer,
      aud = client@client_id,
      exp = now + 300,
      code = "ok",
      state = enc_state
    ),
    key = sig_key,
    kid = "sig-1"
  )

  resp <- with_mocked_bindings(
    fetch_jwks = function(...) jwks,
    .package = "shinyOAuth",
    {
      ui(make_jarm_form_post_req(
        body = paste0(
          "response=",
          utils::URLencode(response, reserved = TRUE),
          "&iss=",
          utils::URLencode(client@provider@issuer, reserved = TRUE)
        )
      ))
    }
  )

  expect_identical(resp[["status"]], 303L)
  handle <- parse_query_param(
    resp[["headers"]][["Location"]],
    "shinyOAuth_form_post",
    decode = TRUE
  )
  payload <- shinyOAuth:::oauth_form_post_store_take(client, "auth", handle)

  expect_identical(payload[["type"]], "response")
  expect_null(payload[["response"]])
  expect_identical(payload[["iss"]], client@provider@issuer)
  expect_identical(
    payload[["normalized_response"]][["iss"]],
    client@provider@issuer
  )
})

test_that("oauth_form_post_ui stores compact encrypted form_post.jwt bridge payloads", {
  withr::local_options(list(shinyOAuth.state_max_token_chars = 3200))

  sig_key <- openssl::rsa_keygen()
  enc_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(
    response_mode = "form_post.jwt",
    jarm_encrypted_response_alg = "RSA-OAEP",
    jarm_encrypted_response_enc = "A256CBC-HS512",
    jarm_decryption_private_key = enc_key
  )
  client@provider@jarm_encryption_alg_values_supported <-
    "RSA-OAEP"
  client@provider@jarm_encryption_enc_values_supported <-
    "A256CBC-HS512"

  ui <- oauth_form_post_ui(shiny::fluidPage(), id = "auth", client = client)
  jwks <- list(keys = list(make_jarm_public_jwk(sig_key, kid = "sig-1")))
  auth_url <- shinyOAuth::prepare_call(
    client,
    browser_token = valid_browser_token()
  )
  enc_state <- parse_query_param(auth_url, "state")
  now <- floor(as.numeric(Sys.time()))
  inner_jwt <- make_signed_jarm(
    payload_list = list(
      iss = client@provider@issuer,
      aud = client@client_id,
      exp = now + 300,
      code = "ok",
      state = enc_state
    ),
    key = sig_key,
    kid = "sig-1"
  )
  response <- shinyOAuth:::jwe_compact_encrypt(
    plaintext = inner_jwt,
    public_key = enc_key[["pubkey"]],
    alg = "RSA-OAEP",
    enc = "A256CBC-HS512",
    kid = "enc-1",
    cty = "JWT"
  )

  resp <- with_mocked_bindings(
    fetch_jwks = function(...) jwks,
    .package = "shinyOAuth",
    {
      ui(make_jarm_form_post_req(
        body = paste0(
          "response=",
          utils::URLencode(response, reserved = TRUE)
        )
      ))
    }
  )

  expect_identical(resp[["status"]], 303L)
  handle <- parse_query_param(
    resp[["headers"]][["Location"]],
    "shinyOAuth_form_post",
    decode = TRUE
  )
  cache_key <- shinyOAuth:::oauth_form_post_cache_key("auth", handle, client)
  sealed_payload <- client@state_store[["get"]](cache_key, missing = NULL)

  expect_type(sealed_payload, "character")
  expect_lte(nchar(sealed_payload, type = "bytes"), 3200)

  payload <- shinyOAuth:::oauth_form_post_store_take(client, "auth", handle)

  expect_null(payload[["response"]])
  expect_identical(payload[["normalized_response"]][["code"]], "ok")
})

test_that("oauth_form_post_ui records form_post.jwt telemetry for JARM bodies", {
  sig_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(response_mode = "form_post.jwt")
  ui <- oauth_form_post_ui(shiny::fluidPage(), id = "auth", client = client)
  jwks <- list(keys = list(make_jarm_public_jwk(sig_key, kid = "sig-1")))
  auth_url <- shinyOAuth::prepare_call(
    client,
    browser_token = valid_browser_token()
  )
  enc_state <- parse_query_param(auth_url, "state")
  now <- floor(as.numeric(Sys.time()))
  response <- make_signed_jarm(
    payload_list = list(
      iss = client@provider@issuer,
      aud = client@client_id,
      exp = now + 300,
      code = "ok",
      state = enc_state
    ),
    key = sig_key,
    kid = "sig-1"
  )
  recorded_modes <- character(0)

  resp <- with_mocked_bindings(
    fetch_jwks = function(...) jwks,
    otel_set_span_attributes = function(attributes, ...) {
      mode <- attributes[["oauth.response_mode"]] %||% NULL
      if (is_valid_string(mode)) {
        recorded_modes <<- c(recorded_modes, mode)
      }
      invisible(NULL)
    },
    .package = "shinyOAuth",
    {
      ui(make_jarm_form_post_req(
        body = paste0(
          "response=",
          utils::URLencode(response, reserved = TRUE)
        )
      ))
    }
  )

  expect_identical(resp[["status"]], 303L)
  expect_true("form_post.jwt" %in% recorded_modes)
})

test_that("oauth_form_post_ui rejects mismatched outer iss in form_post.jwt bodies", {
  sig_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(response_mode = "form_post.jwt")
  ui <- oauth_form_post_ui(shiny::fluidPage(), id = "auth", client = client)
  auth_url <- shinyOAuth::prepare_call(
    client,
    browser_token = valid_browser_token()
  )
  enc_state <- parse_query_param(auth_url, "state")
  now <- floor(as.numeric(Sys.time()))
  response <- make_signed_jarm(
    payload_list = list(
      iss = client@provider@issuer,
      aud = client@client_id,
      exp = now + 300,
      code = "ok",
      state = enc_state
    ),
    key = sig_key,
    kid = "sig-1"
  )
  keys_before <- sort(client@state_store[["keys"]]())

  resp <- with_mocked_bindings(
    fetch_jwks = function(...) {
      fail(
        paste(
          "mismatched outer iss should be rejected before JARM signature",
          "verification"
        )
      )
    },
    .package = "shinyOAuth",
    {
      callback_rejection_terminal(
        ui,
        make_jarm_form_post_req(
          body = paste0(
            "response=",
            utils::URLencode(response, reserved = TRUE),
            "&iss=",
            utils::URLencode("https://evil.example.com", reserved = TRUE)
          )
        )
      )
    }
  )

  expect_identical(resp[["status"]], 400L)
  expect_match(
    resp[["content"]],
    "Outer iss parameter does not match JARM iss claim",
    fixed = TRUE
  )
  expect_false("Location" %in% names(resp[["headers"]]))
  expect_identical(sort(client@state_store[["keys"]]()), keys_before)
})

test_that("oauth_form_post_ui rejects form_post.jwt bodies with invalid inner state before storing", {
  sig_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(response_mode = "form_post.jwt")
  ui <- oauth_form_post_ui(shiny::fluidPage(), id = "auth", client = client)
  jwks <- list(keys = list(make_jarm_public_jwk(sig_key, kid = "sig-1")))
  keys_before <- sort(client@state_store[["keys"]]())
  now <- floor(as.numeric(Sys.time()))
  response <- make_signed_jarm(
    payload_list = list(
      iss = client@provider@issuer,
      aud = client@client_id,
      exp = now + 300,
      code = "ok",
      state = "definitely-not-a-valid-state"
    ),
    key = sig_key,
    kid = "sig-1"
  )

  with_mocked_bindings(
    fetch_jwks = function(...) jwks,
    .package = "shinyOAuth",
    {
      resp <- callback_rejection_terminal(
        ui,
        make_jarm_form_post_req(
          body = paste0(
            "response=",
            utils::URLencode(response, reserved = TRUE)
          )
        )
      )

      expect_identical(resp[["status"]], 400L)
      expect_identical(
        resp[["content"]],
        "State payload decryption or validation failed"
      )
      expect_false("Location" %in% names(resp[["headers"]]))
      expect_identical(sort(client@state_store[["keys"]]()), keys_before)
    }
  )
})

test_that("oauth_form_post_ui emits one audit event for invalid inner-state form_post.jwt callbacks", {
  sig_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(response_mode = "form_post.jwt")
  ui <- oauth_form_post_ui(shiny::fluidPage(), id = "auth", client = client)
  jwks <- list(keys = list(make_jarm_public_jwk(sig_key, kid = "sig-1")))
  response <- make_signed_jarm(
    payload_list = list(
      iss = client@provider@issuer,
      aud = client@client_id,
      exp = floor(as.numeric(Sys.time())) + 300,
      code = "ok",
      state = "definitely-not-a-valid-state"
    ),
    key = sig_key,
    kid = "sig-1"
  )
  events <- list()
  old <- options(shinyOAuth.audit_hook = function(e) {
    events[[length(events) + 1L]] <<- e
  })
  on.exit(options(old), add = TRUE)

  with_mocked_bindings(
    fetch_jwks = function(...) jwks,
    .package = "shinyOAuth",
    {
      resp <- callback_rejection_terminal(
        ui,
        make_jarm_form_post_req(
          body = paste0(
            "response=",
            utils::URLencode(response, reserved = TRUE)
          )
        )
      )

      expect_identical(resp[["status"]], 400L)
      expect_identical(
        resp[["content"]],
        "State payload decryption or validation failed"
      )
    }
  )

  reject_events <- Filter(
    function(e) identical(e[["type"]], "audit_callback_validation_failed"),
    events
  )
  expect_length(reject_events, 1L)
  expect_identical(
    reject_events[[1L]][["phase"]] %||% NULL,
    "payload_validation"
  )
})

test_that("oauth_form_post_ui audits form_post.jwt validation failures", {
  sig_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(response_mode = "form_post.jwt")
  ui <- oauth_form_post_ui(shiny::fluidPage(), id = "auth", client = client)
  jwks <- list(keys = list(make_jarm_public_jwk(sig_key, kid = "sig-1")))
  keys_before <- sort(client@state_store[["keys"]]())
  now <- floor(as.numeric(Sys.time()))
  response <- make_signed_jarm(
    payload_list = list(
      iss = client@provider@issuer,
      aud = "wrong-client",
      exp = now + 300,
      code = "ok",
      state = "state-1"
    ),
    key = sig_key,
    kid = "sig-1"
  )
  events <- list()
  old <- options(shinyOAuth.audit_hook = function(e) {
    events[[length(events) + 1L]] <<- e
  })
  on.exit(options(old), add = TRUE)

  with_mocked_bindings(
    fetch_jwks = function(...) jwks,
    .package = "shinyOAuth",
    {
      resp <- callback_rejection_terminal(
        ui,
        make_jarm_form_post_req(
          body = paste0(
            "response=",
            utils::URLencode(response, reserved = TRUE)
          )
        )
      )

      expect_identical(resp[["status"]], 400L)
      expect_match(
        resp[["content"]],
        "JARM aud claim does not include client_id",
        fixed = TRUE
      )
      expect_false("Location" %in% names(resp[["headers"]]))
      expect_identical(sort(client@state_store[["keys"]]()), keys_before)
    }
  )

  reject_events <- Filter(
    function(e) {
      identical(e[["type"]], "audit_callback_validation_failed") &&
        identical(e[["phase"]], "form_post_request_validation")
    },
    events
  )
  expect_length(reject_events, 1L)
  expect_match(
    reject_events[[1L]][["error_class"]] %||% "",
    "shinyOAuth_state_error",
    fixed = TRUE
  )
})

test_that("oauth_module_server handles bridged form_post.jwt callbacks", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  sig_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(response_mode = "form_post.jwt")
  jwks <- list(keys = list(make_jarm_public_jwk(sig_key, kid = "sig-1")))
  browser_token <- valid_browser_token()
  ui <- oauth_form_post_ui(shiny::fluidPage(), id = "auth", client = client)

  with_mocked_bindings(
    fetch_jwks = function(...) jwks,
    swap_code_for_token_set = function(client, code, code_verifier) {
      list(access_token = "t", token_type = "Bearer", expires_in = 3600)
    },
    .package = "shinyOAuth",
    {
      shiny::testServer(
        app = oauth_module_server,
        args = list(
          id = "auth",
          client = client,
          auto_redirect = FALSE,
          indefinite_session = TRUE
        ),
        expr = {
          values[["browser_token"]] <- browser_token
          url <- values[["build_auth_url"]]()
          enc_state <- parse_query_param(url, "state")
          now <- floor(as.numeric(Sys.time()))
          response <- make_signed_jarm(
            payload_list = list(
              iss = client@provider@issuer,
              aud = "abc",
              exp = now + 300,
              code = "ok",
              state = enc_state
            ),
            key = sig_key,
            kid = "sig-1"
          )

          post_resp <- ui(make_jarm_form_post_req(
            body = paste0(
              "response=",
              utils::URLencode(response, reserved = TRUE)
            )
          ))
          expect_identical(post_resp[["status"]], 303L)
          handle <- parse_query_param(
            post_resp[["headers"]][["Location"]],
            "shinyOAuth_form_post",
            decode = TRUE
          )

          values[[".process_query"]](jarm_form_post_query(handle, "auth"))
          session[["flushReact"]]()

          expect_true(isTRUE(values[["authenticated"]]))
          expect_identical(values[["error"]], NULL)
        }
      )
    }
  )
})

test_that("oauth_module_server reuses bridged form_post.jwt validation after the POST bridge", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  sig_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(response_mode = "form_post.jwt")
  jwks <- list(keys = list(make_jarm_public_jwk(sig_key, kid = "sig-1")))
  browser_token <- valid_browser_token()
  ui <- oauth_form_post_ui(shiny::fluidPage(), id = "auth", client = client)
  fetch_calls <- 0L

  with_mocked_bindings(
    fetch_jwks = function(...) {
      fetch_calls <<- fetch_calls + 1L
      if (fetch_calls == 1L) {
        return(jwks)
      }

      fail(
        paste(
          "oauth_module_server should reuse the POST bridge's validated",
          "form_post.jwt payload instead of fetching JWKS again"
        )
      )
    },
    swap_code_for_token_set = function(client, code, code_verifier) {
      list(access_token = "t", token_type = "Bearer", expires_in = 3600)
    },
    .package = "shinyOAuth",
    {
      shiny::testServer(
        app = oauth_module_server,
        args = list(
          id = "auth",
          client = client,
          auto_redirect = FALSE,
          indefinite_session = TRUE
        ),
        expr = {
          values[["browser_token"]] <- browser_token
          url <- values[["build_auth_url"]]()
          enc_state <- parse_query_param(url, "state")
          now <- floor(as.numeric(Sys.time()))
          response <- make_signed_jarm(
            payload_list = list(
              iss = client@provider@issuer,
              aud = "abc",
              exp = now + 300,
              code = "ok",
              state = enc_state
            ),
            key = sig_key,
            kid = "sig-1"
          )

          post_resp <- ui(make_jarm_form_post_req(
            body = paste0(
              "response=",
              utils::URLencode(response, reserved = TRUE)
            )
          ))
          expect_identical(post_resp[["status"]], 303L)
          handle <- parse_query_param(
            post_resp[["headers"]][["Location"]],
            "shinyOAuth_form_post",
            decode = TRUE
          )

          values[[".process_query"]](jarm_form_post_query(handle, "auth"))
          session[["flushReact"]]()

          expect_true(isTRUE(values[["authenticated"]]))
          expect_identical(values[["error"]], NULL)
          expect_identical(fetch_calls, 1L)
        }
      )
    }
  )
})

test_that("oauth_module_server rejects tampered bridged form_post.jwt payloads", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  sig_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(response_mode = "form_post.jwt")
  jwks <- list(keys = list(make_jarm_public_jwk(sig_key, kid = "sig-1")))
  browser_token <- valid_browser_token()
  ui <- oauth_form_post_ui(shiny::fluidPage(), id = "auth", client = client)
  exchanged_codes <- character(0)

  with_mocked_bindings(
    fetch_jwks = function(...) jwks,
    swap_code_for_token_set = function(client, code, code_verifier) {
      exchanged_codes <<- c(exchanged_codes, code)
      list(access_token = "t", token_type = "Bearer", expires_in = 3600)
    },
    .package = "shinyOAuth",
    {
      shiny::testServer(
        app = oauth_module_server,
        args = list(
          id = "auth",
          client = client,
          auto_redirect = FALSE,
          indefinite_session = TRUE
        ),
        expr = {
          values[["browser_token"]] <- browser_token
          url <- values[["build_auth_url"]]()
          enc_state <- parse_query_param(url, "state")
          state_payload <- shinyOAuth:::state_decrypt_gcm(
            enc_state,
            key = client@state_key
          )
          now <- floor(as.numeric(Sys.time()))
          response <- make_signed_jarm(
            payload_list = list(
              iss = client@provider@issuer,
              aud = client@client_id,
              exp = now + 300,
              code = "ok",
              state = enc_state
            ),
            key = sig_key,
            kid = "sig-1"
          )

          post_resp <- ui(make_jarm_form_post_req(
            body = paste0(
              "response=",
              utils::URLencode(response, reserved = TRUE)
            )
          ))
          expect_identical(post_resp[["status"]], 303L)
          handle <- parse_query_param(
            post_resp[["headers"]][["Location"]],
            "shinyOAuth_form_post",
            decode = TRUE
          )

          client@state_store[["set"]](
            shinyOAuth:::oauth_form_post_cache_key("auth", handle, client),
            list(
              type = "response",
              response = response,
              iss = client@provider@issuer,
              normalized_response = list(
                type = "code",
                code = "attack",
                state = enc_state,
                iss = client@provider@issuer,
                claims = list(
                  iss = client@provider@issuer,
                  aud = client@client_id,
                  exp = now + 300,
                  code = "attack",
                  state = enc_state
                )
              ),
              state_payload = state_payload,
              module_id = "auth",
              stored_at = as.numeric(Sys.time())
            )
          )

          values[[".process_query"]](jarm_form_post_query(handle, "auth"))
          session[["flushReact"]]()

          expect_false(isTRUE(values[["authenticated"]]))
          expect_length(exchanged_codes, 0L)
          expect_false(is.null(values[["error"]]))
        }
      )
    }
  )
})

test_that("oauth_module_server rejects bridged form_post.jwt callbacks after JARM expiry", {
  withr::local_options(list(shinyOAuth.expose_error_body = TRUE))
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  fixed_now <- as.POSIXct("2026-05-24 12:00:00", tz = "UTC")
  expired_now <- fixed_now + 61
  sig_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(response_mode = "form_post.jwt")
  client@provider@leeway <- 0
  jwks <- list(keys = list(make_jarm_public_jwk(sig_key, kid = "sig-1")))
  browser_token <- valid_browser_token()
  ui <- oauth_form_post_ui(shiny::fluidPage(), id = "auth", client = client)
  fetch_calls <- 0L

  with_mocked_bindings(
    fetch_jwks = function(...) {
      fetch_calls <<- fetch_calls + 1L
      jwks
    },
    swap_code_for_token_set = function(...) {
      fail(
        paste(
          "oauth_module_server should reject expired bridged JARM",
          "callbacks before token exchange"
        )
      )
    },
    .package = "shinyOAuth",
    {
      shiny::testServer(
        app = oauth_module_server,
        args = list(
          id = "auth",
          client = client,
          auto_redirect = FALSE,
          indefinite_session = TRUE
        ),
        expr = {
          values[["browser_token"]] <- browser_token
          url <- with_mocked_bindings(
            Sys.time = function() fixed_now,
            .package = "base",
            values[["build_auth_url"]]()
          )
          enc_state <- parse_query_param(url, "state")
          response <- with_mocked_bindings(
            Sys.time = function() fixed_now,
            .package = "base",
            make_signed_jarm(
              payload_list = list(
                iss = client@provider@issuer,
                aud = client@client_id,
                exp = as.numeric(fixed_now) + 60,
                code = "ok",
                state = enc_state
              ),
              key = sig_key,
              kid = "sig-1"
            )
          )

          post_resp <- with_mocked_bindings(
            Sys.time = function() fixed_now,
            .package = "base",
            ui(make_jarm_form_post_req(
              body = paste0(
                "response=",
                utils::URLencode(response, reserved = TRUE)
              )
            ))
          )
          expect_identical(post_resp[["status"]], 303L)
          handle <- parse_query_param(
            post_resp[["headers"]][["Location"]],
            "shinyOAuth_form_post",
            decode = TRUE
          )

          with_mocked_bindings(
            Sys.time = function() expired_now,
            .package = "base",
            {
              values[[".process_query"]](jarm_form_post_query(handle, "auth"))
              session[["flushReact"]]()
            }
          )

          expect_false(isTRUE(values[["authenticated"]]))
          expect_identical(values[["error"]], "invalid_state")
          expect_match(
            values[["error_description"]] %||% "",
            "JARM payload expired"
          )
          expect_identical(fetch_calls, 1L)
        }
      )
    }
  )
})

test_that("oauth_module_server rechecks pending query.jwt callbacks after JARM expiry", {
  withr::local_options(list(shinyOAuth.expose_error_body = TRUE))
  withr::local_options(list(shinyOAuth.skip_browser_token = FALSE))

  fixed_now <- as.POSIXct("2026-05-24 12:00:00", tz = "UTC")
  expired_now <- fixed_now + 61
  sig_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(response_mode = "query.jwt")
  client@provider@leeway <- 0
  jwks <- list(keys = list(make_jarm_public_jwk(sig_key, kid = "sig-1")))
  state_browser_token <- valid_browser_token()

  with_mocked_bindings(
    fetch_jwks = function(...) jwks,
    swap_code_for_token_set = function(...) {
      fail(
        paste(
          "oauth_module_server should reject expired pending JARM",
          "callbacks before token exchange"
        )
      )
    },
    .package = "shinyOAuth",
    {
      shiny::testServer(
        app = oauth_module_server,
        args = list(
          id = "auth",
          client = client,
          auto_redirect = FALSE,
          indefinite_session = TRUE
        ),
        expr = {
          values[["browser_token"]] <- state_browser_token
          url <- with_mocked_bindings(
            Sys.time = function() fixed_now,
            .package = "base",
            prepare_call(client, browser_token = state_browser_token)
          )
          enc_state <- parse_query_param(url, "state")
          values[["browser_token"]] <- NULL

          response <- with_mocked_bindings(
            Sys.time = function() fixed_now,
            .package = "base",
            make_signed_jarm(
              payload_list = list(
                iss = client@provider@issuer,
                aud = client@client_id,
                exp = as.numeric(fixed_now) + 60,
                code = "ok",
                state = enc_state
              ),
              key = sig_key,
              kid = "sig-1"
            )
          )

          with_mocked_bindings(
            Sys.time = function() fixed_now,
            .package = "base",
            {
              values[[".process_query"]](paste0(
                "?response=",
                utils::URLencode(response, reserved = TRUE)
              ))
              session[["flushReact"]]()
            }
          )

          expect_null(values[["error"]])
          expect_type(values[["pending_callback"]], "list")
          expect_identical(values[["pending_callback"]][["type"]], "jarm")

          with_mocked_bindings(
            Sys.time = function() expired_now,
            .package = "base",
            {
              session[["setInputs"]](shinyOAuth_sid = state_browser_token)
              session[["flushReact"]]()
            }
          )

          expect_identical(values[["error"]], "invalid_state")
          expect_match(
            values[["error_description"]] %||% "",
            "JARM payload expired"
          )
          expect_null(values[["pending_callback"]])
          expect_false(isTRUE(values[["authenticated"]]))
        }
      )
    }
  )
})

test_that("oauth_module_server accepts bridged form_post.jwt callbacks with fixed application query params", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  sig_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(response_mode = "form_post.jwt")
  client@redirect_uri <- paste0(client@redirect_uri, "?tenant=keep-me")
  jwks <- list(keys = list(make_jarm_public_jwk(sig_key, kid = "sig-1")))
  browser_token <- valid_browser_token()
  ui <- oauth_form_post_ui(shiny::fluidPage(), id = "auth", client = client)

  with_mocked_bindings(
    fetch_jwks = function(...) jwks,
    swap_code_for_token_set = function(client, code, code_verifier) {
      list(access_token = "t", token_type = "Bearer", expires_in = 3600)
    },
    .package = "shinyOAuth",
    {
      shiny::testServer(
        app = oauth_module_server,
        args = list(
          id = "auth",
          client = client,
          auto_redirect = FALSE,
          indefinite_session = TRUE
        ),
        expr = {
          values[["browser_token"]] <- browser_token
          url <- values[["build_auth_url"]]()
          enc_state <- parse_query_param(url, "state")
          now <- floor(as.numeric(Sys.time()))
          response <- make_signed_jarm(
            payload_list = list(
              iss = client@provider@issuer,
              aud = "abc",
              exp = now + 300,
              code = "ok",
              state = enc_state
            ),
            key = sig_key,
            kid = "sig-1"
          )

          post_resp <- ui(make_jarm_form_post_req(
            query = "tenant=keep-me",
            body = paste0(
              "response=",
              utils::URLencode(response, reserved = TRUE)
            )
          ))
          expect_identical(post_resp[["status"]], 303L)
          expect_identical(
            parse_query_param(
              post_resp[["headers"]][["Location"]],
              "tenant",
              decode = TRUE
            ),
            "keep-me"
          )

          values[[".process_query"]](post_resp[["headers"]][["Location"]])
          session[["flushReact"]]()

          expect_true(isTRUE(values[["authenticated"]]))
          expect_identical(values[["error"]], NULL)
        }
      )
    }
  )
})

test_that("deferred JARM resume ignores partial matches in pending callback payloads", {
  withr::local_options(list(shinyOAuth.skip_browser_token = FALSE))

  cli <- make_test_client(use_pkce = TRUE, use_nonce = FALSE)
  callback_args <- list()

  shiny::testServer(
    app = oauth_module_server,
    args = list(
      id = "auth",
      client = cli,
      auto_redirect = FALSE,
      indefinite_session = TRUE
    ),
    expr = {
      state_browser_token <- valid_browser_token()
      enc_state <- parse_query_param(
        prepare_call(cli, browser_token = state_browser_token),
        "state"
      )

      browser_controller[["defer"]](list(
        type_hint = "error",
        normalized_response = list(
          type_hint = "error",
          code = "ok",
          state = enc_state
        )
      ))

      with_mocked_bindings(
        revalidate_cached_jarm_response = function(
          client,
          normalized_response
        ) {
          normalized_response
        },
        handle_callback_internal = function(
          oauth_client,
          code,
          payload,
          browser_token,
          ...
        ) {
          callback_args <<- list(
            code = code,
            payload = payload,
            browser_token = browser_token
          )
          OAuthToken(
            access_token = "t",
            refresh_token = NA_character_,
            expires_at = as.numeric(Sys.time()) + 3600,
            id_token = NA_character_
          )
        },
        .package = "shinyOAuth",
        {
          values[["browser_token"]] <- state_browser_token
          session[["flushReact"]]()
        }
      )

      expect_true(isTRUE(values[["authenticated"]]))
      expect_null(values[["error"]])
      expect_null(values[["pending_callback"]])
      expect_identical(callback_args[["code"]], "ok")
      expect_identical(callback_args[["payload"]], enc_state)
      expect_identical(
        callback_args[["browser_token"]],
        state_browser_token
      )
    }
  )
})

test_that("oauth_module_server rejects bridged form_post JARM callbacks for query.jwt clients before JWT processing", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  sig_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(response_mode = "query.jwt")
  browser_token <- valid_browser_token()
  ui <- oauth_form_post_ui(shiny::fluidPage(), id = "auth", client = client)

  with_mocked_bindings(
    fetch_jwks = function(...) {
      fail(
        paste(
          "oauth_module_server should reject form_post transport mismatches",
          "before JARM signature validation"
        )
      )
    },
    swap_code_for_token_set = function(...) {
      fail(
        paste(
          "oauth_module_server should reject form_post transport mismatches",
          "before token exchange"
        )
      )
    },
    .package = "shinyOAuth",
    {
      shiny::testServer(
        app = oauth_module_server,
        args = list(
          id = "auth",
          client = client,
          auto_redirect = FALSE,
          indefinite_session = TRUE
        ),
        expr = {
          values[["browser_token"]] <- browser_token
          url <- values[["build_auth_url"]]()
          enc_state <- parse_query_param(url, "state")
          now <- floor(as.numeric(Sys.time()))
          response <- make_signed_jarm(
            payload_list = list(
              iss = client@provider@issuer,
              aud = client@client_id,
              exp = now + 300,
              code = "ok",
              state = enc_state
            ),
            key = sig_key,
            kid = "sig-1"
          )

          post_resp <- callback_rejection_terminal(
            ui,
            make_jarm_form_post_req(
              body = paste0(
                "response=",
                utils::URLencode(response, reserved = TRUE)
              )
            )
          )
          expect_identical(post_resp[["status"]], 400L)
          expect_match(
            post_resp[["content"]],
            "unexpected response transport",
            fixed = TRUE
          )
          expect_false("Location" %in% names(post_resp[["headers"]]))
          expect_false(isTRUE(values[["authenticated"]]))
          expect_length(client@state_store[["keys"]](), 1L)
          expect_identical(values[["error"]], NULL)
        }
      )
    }
  )
})

test_that("oauth_module_server rejects bridged form_post.jwt aud mismatches without consuming pending state", {
  withr::local_options(list(shinyOAuth.skip_browser_token = TRUE))

  sig_key <- openssl::rsa_keygen()
  client <- make_jarm_test_client(response_mode = "form_post.jwt")
  jwks <- list(keys = list(make_jarm_public_jwk(sig_key, kid = "sig-1")))
  browser_token <- valid_browser_token()
  ui <- oauth_form_post_ui(shiny::fluidPage(), id = "auth", client = client)
  exchanged_codes <- character(0)
  events <- list()
  old <- options(shinyOAuth.audit_hook = function(e) {
    events[[length(events) + 1L]] <<- e
  })
  on.exit(options(old), add = TRUE)

  with_mocked_bindings(
    fetch_jwks = function(...) jwks,
    swap_code_for_token_set = function(client, code, code_verifier) {
      exchanged_codes <<- c(exchanged_codes, code)
      list(access_token = "t", token_type = "Bearer", expires_in = 3600)
    },
    .package = "shinyOAuth",
    {
      shiny::testServer(
        app = oauth_module_server,
        args = list(
          id = "auth",
          client = client,
          auto_redirect = FALSE,
          indefinite_session = TRUE
        ),
        expr = {
          values[["browser_token"]] <- browser_token
          url <- values[["build_auth_url"]]()
          enc_state <- parse_query_param(url, "state")
          now <- floor(as.numeric(Sys.time()))

          bad_response <- make_signed_jarm(
            payload_list = list(
              iss = client@provider@issuer,
              aud = "wrong-client",
              exp = now + 300,
              code = "attack",
              state = enc_state
            ),
            key = sig_key,
            kid = "sig-1"
          )

          expect_length(client@state_store[["keys"]](), 1L)

          bad_post_resp <- callback_rejection_terminal(
            ui,
            make_jarm_form_post_req(
              body = paste0(
                "response=",
                utils::URLencode(bad_response, reserved = TRUE)
              )
            )
          )
          expect_identical(bad_post_resp[["status"]], 400L)
          expect_match(
            bad_post_resp[["content"]],
            "JARM aud claim does not include client_id",
            fixed = TRUE
          )
          expect_false("Location" %in% names(bad_post_resp[["headers"]]))
          expect_false(isTRUE(values[["authenticated"]]))
          expect_identical(values[["error"]], NULL)
          expect_length(client@state_store[["keys"]](), 1L)
          expect_identical(exchanged_codes, character(0))
          expect_false(any(vapply(
            events,
            function(e) {
              identical(e[["type"]], "audit_callback_validation_success")
            },
            logical(1)
          )))

          good_response <- make_signed_jarm(
            payload_list = list(
              iss = client@provider@issuer,
              aud = "abc",
              exp = now + 300,
              code = "ok",
              state = enc_state
            ),
            key = sig_key,
            kid = "sig-1"
          )
          good_post_resp <- ui(make_jarm_form_post_req(
            body = paste0(
              "response=",
              utils::URLencode(good_response, reserved = TRUE)
            )
          ))
          expect_identical(good_post_resp[["status"]], 303L)
          good_handle <- parse_query_param(
            good_post_resp[["headers"]][["Location"]],
            "shinyOAuth_form_post",
            decode = TRUE
          )

          values[[".process_query"]](jarm_form_post_query(good_handle, "auth"))
          session[["flushReact"]]()

          expect_true(isTRUE(values[["authenticated"]]))
          expect_identical(values[["error"]], NULL)
          expect_identical(exchanged_codes, "ok")
          expect_length(client@state_store[["keys"]](), 0L)
          expect_true(any(vapply(
            events,
            function(e) {
              identical(e[["type"]], "audit_callback_validation_success")
            },
            logical(1)
          )))
        }
      )
    }
  )
})
test_that("signed and encrypted form_post JARM keep response candidates independent", {
  sig_key <- openssl::rsa_keygen(2048)
  decrypt_key <- openssl::rsa_keygen(2048)
  jwks <- list(keys = list(make_jarm_public_jwk(sig_key, kid = "sig-1")))
  local_mocked_bindings(
    fetch_jwks = function(...) jwks,
    .package = "shinyOAuth"
  )
  for (encrypted in c(FALSE, TRUE)) {
    for (first_error in c(FALSE, TRUE)) {
      for (follow_first in c(FALSE, TRUE)) {
        for (final_error in c(FALSE, TRUE)) {
          client <- if (encrypted) {
            make_jarm_test_client(
              response_mode = "form_post.jwt",
              jarm_encrypted_response_alg = "RSA-OAEP",
              jarm_encrypted_response_enc = "A256CBC-HS512",
              jarm_decryption_private_key = decrypt_key
            )
          } else {
            make_jarm_test_client(response_mode = "form_post.jwt")
          }
          ui <- oauth_form_post_ui(shiny::fluidPage(), "auth", client)
          expect_form_post_candidate_isolation(
            client,
            post_candidate = function(fields) {
              response <- make_signed_jarm(
                c(
                  list(
                    iss = client@provider@issuer,
                    aud = client@client_id,
                    exp = floor(as.numeric(Sys.time())) + 300
                  ),
                  fields
                ),
                key = sig_key,
                kid = "sig-1"
              )
              if (encrypted) {
                response <- make_encrypted_jarm(
                  response,
                  decrypt_key[["pubkey"]],
                  cty = "JWT"
                )
              }
              callback_rejection_terminal(
                ui,
                make_jarm_form_post_req(
                  body = httr2::url_query_build(list(response = response))
                )
              )
            },
            first_error = first_error,
            follow_first = follow_first,
            final_error = final_error
          )
        }
      }
    }
  }
})

test_that("JARM verifies Ed25519 signatures and rejects corruption", {
  skip_if_not_installed("sodium")
  secret <- sodium::sig_keygen()
  jwk <- list(
    kty = "OKP",
    crv = "Ed25519",
    kid = "ed-1",
    x = shinyOAuth:::base64url_encode(sodium::sig_pubkey(secret))
  )
  client <- make_jarm_test_client(jarm_signed_response_alg = "EdDSA")
  encode <- function(x) {
    shinyOAuth:::base64url_encode(charToRaw(
      jsonlite::toJSON(x, auto_unbox = TRUE)
    ))
  }
  input <- paste(
    encode(list(alg = "EdDSA", kid = "ed-1")),
    encode(list(
      iss = client@provider@issuer,
      aud = "abc",
      exp = as.numeric(Sys.time()) + 300,
      code = "ok",
      state = "state-1"
    )),
    sep = "."
  )
  sig <- sodium::sig_sign(charToRaw(input), secret)
  response <- paste(input, shinyOAuth:::base64url_encode(sig), sep = ".")
  local_mocked_bindings(
    fetch_jwks = function(...) list(keys = list(jwk)),
    .package = "shinyOAuth"
  )
  expect_identical(
    shinyOAuth:::validate_jarm_response(client, response)[["code"]],
    "ok"
  )
  sig[1] <- as.raw(bitwXor(as.integer(sig[1]), 1L))
  expect_error(
    shinyOAuth:::validate_jarm_response(
      client,
      paste(input, shinyOAuth:::base64url_encode(sig), sep = ".")
    ),
    "signature"
  )
  jwk[["x"]] <- shinyOAuth:::base64url_encode(raw(31))
  expect_error(shinyOAuth:::jwk_to_pubkey(jwk), "32 bytes")
  jwk[["crv"]] <- "Ed448"
  expect_error(shinyOAuth:::jwk_to_pubkey(jwk), "only Ed25519")
})

test_that("the GET wrapper verifies JARM before handing off to the module", {
  client <- make_jarm_test_client()
  key <- openssl::rsa_keygen()
  ui <- oauth_ui(shiny::fluidPage(), "auth", client)
  url <- prepare_call(client, valid_browser_token())
  jwt <- make_signed_jarm(
    list(
      iss = client@provider@issuer,
      aud = "abc",
      exp = as.numeric(Sys.time()) + 120,
      state = parse_query_param(url, "state"),
      code = "ok"
    ),
    key,
    kid = "sig-1"
  )
  fetched <- NULL
  local_mocked_bindings(fetch_jwks = function(...) {
    fetched <<- Sys.getpid()
    list(keys = list(make_jarm_public_jwk(key)))
  })
  req <- callback_rejection_request(paste0("response=", jwt), path = "/")
  result <- ui(req)
  expect_identical(fetched, Sys.getpid())
  expect_match(result[["headers"]][["Location"]], "shinyOAuth_form_post")
})

test_that("JARM bridges reserve generic response values only on the callback route", {
  client <- make_jarm_test_client()
  client@redirect_uri <- "http://localhost:8100/app/callback"
  for (ui in list(
    oauth_ui(shiny::fluidPage("app"), "auth", client),
    oauth_ui(shiny::fluidPage("app"), clients = list(auth = client))
  )) {
    get <- function(path, query) {
      callback_rejection_terminal(
        ui,
        callback_rejection_request(query, path = path)
      )
    }
    expect_equal(get("/app/", "response=ok")[["status"]], 200L)
    expect_equal(get("/app/callback", "response=ok")[["status"]], 400L)
    expect_equal(get("/app/", "response=abc.def.ghi")[["status"]], 400L)
    expect_equal(get("/app/", "response=ok&state=state")[["status"]], 400L)
  }
})
