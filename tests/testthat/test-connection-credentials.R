test_that("encrypted credential schemas retain token continuity without live objects", {
  client <- connection_test_client(
    make_test_client(),
    c(api = "https://api.example/v1")
  )
  signing_key <- openssl::rsa_keygen()
  initial_id <- jose::jwt_encode_sig(
    jose::jwt_claim(sub = "synthetic-subject", iat = 1000),
    signing_key
  )
  latest_id <- jose::jwt_encode_sig(
    jose::jwt_claim(sub = "synthetic-subject", iat = 2000),
    signing_key
  )
  token <- OAuthToken(
    access_token = "synthetic-access",
    token_type = "Bearer",
    refresh_token = "synthetic-refresh",
    expires_at = 1789064672.1234567,
    original_id_token = initial_id,
    id_token = latest_id,
    id_token_validated = TRUE,
    granted_scopes = c("read", "write"),
    granted_scopes_verified = FALSE,
    userinfo = list(sub = "synthetic-subject", roles = character()),
    cnf = list(jkt = "synthetic-key-reference"),
    extra_fields = list(
      patient = NULL, list = list(1L, FALSE, NULL),
      nested = jsonlite::parse_json('{"obj":{},"arr":[]}', simplifyVector = FALSE)
    ),
    initial_extra_fields = list(
      patient = "synthetic-patient",
      encounter = "synthetic-encounter"
    )
  )
  owner <- strrep("a", 32)
  id <- strrep("b", 32)
  key <- openssl::rand_bytes(32L)
  sealed <- connection_credentials_seal(token, owner, id, client, key, 1000)
  expect_false(grepl("synthetic", sealed, fixed = TRUE))
  wrapper <- state_test_unwrap(sealed)
  expect_identical(wrapper[["v"]], 2L)
  for (field in c("ct", "tg", "iv")) {
    altered <- wrapper
    altered[[field]] <- base64url_encode(state_test_flip_byte(
      base64url_decode_raw(wrapper[[field]])
    ))
    expect_error(
      connection_credentials_open(state_test_wrap(altered), owner, id, client, key),
      "unavailable or incompatible", class = "shinyOAuth_token_error"
    )
  }
  restored <- connection_credentials_open(sealed, owner, id, client, key)
  expect_identical(
    connection_credentials_open(
      sealed,
      owner,
      id,
      client,
      key,
      expected_fingerprint = connection_client_fingerprint(client)
    )[["token"]]@access_token,
    token@access_token
  )
  expect_identical(restored[["authenticated_at"]], 1000L)
  for (field in connection_token_fields) {
    expect_identical(
      S7::prop(restored[["token"]], field),
      S7::prop(token, field)
    )
  }
  expect_false(identical(
    sealed,
    connection_credentials_seal(token, owner, id, client, key, 1000)
  ))
  expect_error(
    connection_credentials_open(sealed, strrep("c", 32), id, client, key),
    "unavailable or incompatible"
  )
  expect_error(
    connection_credentials_open(sealed, owner, strrep("c", 32), client, key),
    "unavailable or incompatible"
  )
  expect_error(
    connection_credentials_open(
      sealed,
      owner,
      id,
      client,
      openssl::rand_bytes(32L)
    ),
    "unavailable or incompatible"
  )
  changed <- connection_test_client(client, c(api = "https://api.example/v2"))
  expect_error(
    connection_credentials_open(
      sealed,
      owner,
      id,
      client,
      key,
      expected_fingerprint = connection_client_fingerprint(changed)
    ),
    "unavailable or incompatible"
  )
  expect_error(
    connection_credentials_open(sealed, owner, id, changed, key),
    "unavailable or incompatible"
  )
  expect_error(
    connection_credentials_open(paste0("x", sealed), owner, id, client, key),
    "unavailable or incompatible"
  )
  expect_error(
    connection_credentials_seal(token, owner, id, client, "password", 1000),
    "32-byte raw key"
  )
})

test_that("GCM credential ciphertext fits the exact plaintext limit", {
  skip_on_cran()
  client <- connection_test_client(make_test_client(), c(api = "https://api.example/v1"))
  token <- OAuthToken(
    access_token = "synthetic-access", token_type = "Bearer",
    extra_fields = list(note = "")
  )
  owner <- strrep("a", 32)
  id <- strrep("b", 32)
  key <- openssl::rand_bytes(32L)
  empty <- connection_credentials_seal(token, owner, id, client, key, 1000)
  payload <- state_decrypt_gcm(empty, connection_credential_key(key))
  overhead <- nchar(jsonlite::toJSON(
    payload, auto_unbox = TRUE, digits = NA, null = "null"
  ), type = "bytes")
  # JSON escaping reaches the serialized limit within the plain-data byte budget.
  remaining <- 1024^2 - overhead
  token@extra_fields <- list(note = paste0(
    strrep("\n", remaining %/% 2L), strrep("x", remaining %% 2L)
  ))
  sealed <- connection_credentials_seal(token, owner, id, client, key, 1000)
  wrapper <- jsonlite::fromJSON(rawToChar(base64url_decode_raw(sealed)))
  expect_length(
    base64url_decode_raw(wrapper[["ct"]]),
    1024^2
  )
  restored <- connection_credentials_open(sealed, owner, id, client, key)
  expect_identical(restored[["token"]]@extra_fields, token@extra_fields)
  token@extra_fields <- list(note = paste0(token@extra_fields[["note"]], "x"))
  expect_error(
    connection_credentials_seal(token, owner, id, client, key, 1000),
    "credential data exceeds the size limit"
  )
})

test_that("plain-data encoding preserves vector shapes and rejects executable objects", {
  value <- list(
    null = NULL,
    empty = list(),
    object = stats::setNames(list(), character()),
    chars = character(),
    numbers = numeric(),
    scalar = "one",
    array = c("one", "two"),
    named = c(a = 1L, b = NA_integer_),
    logical = c(TRUE, FALSE, NA),
    double = c(
      1.25,
      1789064672.1234567,
      # Decimal round-trips can move these timestamps by one ULP on Apple ARM.
      1789412683 + seq_len(64) * 2^-22,
      .Machine[["double.xmin"]],
      .Machine[["double.xmin"]] * .Machine[["double.eps"]],
      .Machine[["double.xmax"]],
      NA_real_,
      Inf,
      -Inf,
      NaN
    )
  )
  json <- jsonlite::toJSON(
    connection_data_encode(value),
    auto_unbox = TRUE,
    null = "null"
  )
  expect_identical(
    connection_data_decode(jsonlite::fromJSON(json, simplifyVector = FALSE)),
    value
  )
  expect_error(
    connection_data_encode(list(callback = function() NULL)),
    "plain data"
  )
  expect_error(connection_data_encode(list(store = new.env())), "plain data")
  expect_error(
    connection_data_encode(list(client = make_test_client())),
    "plain data"
  )
  expect_error(
    connection_data_encode(setNames(list(1L, 2L), c("same", "same"))),
    "duplicate"
  )
  expect_error(
    connection_data_encode(list(big = strrep("x", 600000))),
    "size limit"
  )
  deep <- NULL
  for (i in seq_len(18)) {
    deep <- list(deep)
  }
  expect_error(connection_data_encode(deep), "plain data")
})

test_that("restoration rejects changed transport policy and sender keys", {
  local_options(shinyOAuth.tls_min_version = NULL)
  client <- make_test_client()
  client@dpop_private_key <- openssl::rsa_keygen()
  client <- connection_test_client(client, c(api = "https://api.example/v1"))
  owner <- strrep("a", 32)
  id <- strrep("b", 32)
  key <- openssl::rand_bytes(32L)
  token <- OAuthToken(
    access_token = "synthetic-access",
    token_type = "DPoP",
    expires_at = Inf,
    cnf = list(jkt = state_policy_dpop_key_thumbprint(client))
  )
  sealed <- connection_credentials_seal(token, owner, id, client, key, 1000)
  client@dpop_private_key <- openssl::rsa_keygen()
  replacement <- connection_test_client(
    client,
    c(api = "https://api.example/v1")
  )
  expect_error(
    connection_credentials_open(sealed, owner, id, replacement, key),
    "unavailable or incompatible"
  )
  local_options(shinyOAuth.tls_min_version = "1.3")
  expect_error(
    connection_credentials_open(sealed, owner, id, client, key),
    "unavailable or incompatible"
  )
})

test_that("stored SMART scope policy compares normalized permissions as a set", {
  client <- smart_client(
    smart_client_fixture(), "example", "https://app.example/callback",
    scopes = c("user/*.r", "user/Patient.s"), required_scopes = character()
  )
  token <- smart_update_token_context(client, OAuthToken(
    access_token = "example", token_type = "Bearer",
    expires_at = as.numeric(Sys.time()) + 600,
    granted_scopes = c("user/Patient.s", "user/Observation.rs"),
    granted_scopes_verified = TRUE
  ))
  key <- openssl::rand_bytes(32)
  roundtrip <- function(scopes) {
    sealed <- connection_credentials_seal(
      token, "example-owner-0001", "example-connection-0001", client, key,
      as.numeric(Sys.time()), authorization_scopes = scopes
    )
    connection_credentials_open(
      sealed, "example-owner-0001", "example-connection-0001", client, key
    )
  }
  policy <- c("user/Patient.s", "user/Observation.r")
  expect_no_error(roundtrip(policy))
  expect_no_error(roundtrip(rev(policy)))
  expect_error(roundtrip(c(policy, "user/Observation.s")), "credential|policy")
})
