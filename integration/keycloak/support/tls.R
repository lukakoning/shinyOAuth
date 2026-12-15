# 1 Local certificates and TLS requests ----------------------------------------

normalize_existing_path <- function(path) {
  if (
    !is.character(path) || length(path) != 1L || is.na(path) || !nzchar(path)
  ) {
    return(NA_character_)
  }
  if (!file.exists(path)) {
    return(NA_character_)
  }
  normalizePath(path, winslash = "/", mustWork = TRUE)
}

is_existing_path_string <- function(path) {
  is.character(path) &&
    length(path) == 1L &&
    !is.na(path) &&
    nzchar(path) &&
    file.exists(path)
}

get_keycloak_tls_path <- function(envvar, filename) {
  env_path <- normalize_existing_path(Sys.getenv(envvar, unset = ""))
  if (is_existing_path_string(env_path)) {
    return(env_path)
  }

  candidates <- c(
    file.path("integration", "keycloak", "tls", filename),
    file.path("tls", filename)
  )

  for (candidate in candidates) {
    resolved <- normalize_existing_path(candidate)
    if (is_existing_path_string(resolved)) {
      return(resolved)
    }
  }

  NA_character_
}

get_keycloak_tls_ca_file <- function() {
  get_keycloak_tls_path("SHINYOAUTH_KEYCLOAK_CA_FILE", "ca-cert.pem")
}

get_keycloak_tls_client_cert_file <- function(
  cert_variant = c("valid", "wrong", "rogue")
) {
  cert_variant <- match.arg(cert_variant)

  switch(
    cert_variant,
    valid = get_keycloak_tls_path(
      "SHINYOAUTH_KEYCLOAK_CLIENT_CERT_FILE",
      "client-cert.pem"
    ),
    wrong = get_keycloak_tls_path(
      "SHINYOAUTH_KEYCLOAK_ATTACKER_CERT_FILE",
      "attacker-cert.pem"
    ),
    rogue = get_keycloak_tls_path(
      "SHINYOAUTH_KEYCLOAK_ROGUE_CLIENT_CERT_FILE",
      "rogue-client-cert.pem"
    )
  )
}

get_keycloak_tls_client_key_file <- function(
  cert_variant = c("valid", "wrong", "rogue")
) {
  cert_variant <- match.arg(cert_variant)

  switch(
    cert_variant,
    valid = get_keycloak_tls_path(
      "SHINYOAUTH_KEYCLOAK_CLIENT_KEY_FILE",
      "client-key.pem"
    ),
    wrong = get_keycloak_tls_path(
      "SHINYOAUTH_KEYCLOAK_ATTACKER_KEY_FILE",
      "attacker-key.pem"
    ),
    rogue = get_keycloak_tls_path(
      "SHINYOAUTH_KEYCLOAK_ROGUE_CLIENT_KEY_FILE",
      "rogue-client-key.pem"
    )
  )
}

req_apply_keycloak_ca <- function(req) {
  url <- req[["url"]] %||% NA_character_
  ca_file <- get_keycloak_tls_ca_file()

  if (
    is.character(url) &&
      length(url) == 1L &&
      !is.na(url) &&
      nzchar(url) &&
      grepl("^https://", url) &&
      is.character(ca_file) &&
      length(ca_file) == 1L &&
      !is.na(ca_file) &&
      nzchar(ca_file)
  ) {
    req <- httr2::req_options(req, cainfo = ca_file)
    if (identical(.Platform[["OS.type"]], "windows")) {
      req <- httr2::req_options(req, ssl_options = 2L)
    }
  }

  req
}

req_apply_keycloak_client_certificate <- function(
  req,
  cert_variant = c("valid", "wrong", "rogue")
) {
  cert_variant <- match.arg(cert_variant)

  httr2::req_options(
    req_apply_keycloak_ca(req),
    sslcert = get_keycloak_tls_client_cert_file(cert_variant),
    sslkey = get_keycloak_tls_client_key_file(cert_variant)
  )
}

tls_client_thumbprint <- function(cert_variant = c("valid", "wrong", "rogue")) {
  cert_variant <- match.arg(cert_variant)
  shinyOAuth:::tls_client_cert_thumbprint_s256(
    get_keycloak_tls_client_cert_file(cert_variant)
  )
}

get_mtls_endpoint_url <- function(provider, endpoint) {
  aliases <- provider@mtls_endpoint_aliases %||% list()
  alias <- aliases[[endpoint]] %||% NA_character_
  if (
    is.character(alias) &&
      length(alias) == 1L &&
      !is.na(alias) &&
      nzchar(alias)
  ) {
    return(alias)
  }

  switch(
    endpoint,
    token_endpoint = provider@token_url,
    userinfo_endpoint = provider@userinfo_url,
    introspection_endpoint = provider@introspection_url,
    revocation_endpoint = provider@revocation_url,
    stop("Unsupported mTLS endpoint: ", endpoint, call. = FALSE)
  )
}

perform_mtls_code_login <- function(
  client,
  username = "alice",
  password = username
) {
  auth_url <- shinyOAuth::prepare_call(
    client,
    browser_token = "__SKIPPED__"
  )
  login <- perform_login_form_as(
    auth_url,
    username = username,
    password = password,
    redirect_uri = client@redirect_uri
  )
  state <- get_state_store_entry(client, auth_url)

  list(
    auth_url = auth_url,
    code = login[["code"]],
    state_payload = login[["state_payload"]],
    state = state,
    code_verifier = state[["entry"]][[
      "pkce_code_verifier",
      exact = TRUE
    ]],
    browser_token = state[["entry"]][[
      "browser_token",
      exact = TRUE
    ]]
  )
}

raw_mtls_token_request <- function(
  provider,
  params,
  cert_variant = c("valid", "wrong", "rogue", "none"),
  token_url = NULL
) {
  cert_variant <- match.arg(cert_variant)
  token_url <- token_url %||% get_mtls_endpoint_url(provider, "token_endpoint")

  req <- httr2::request(token_url) |>
    req_apply_keycloak_ca() |>
    httr2::req_error(is_error = function(resp) FALSE) |>
    httr2::req_headers(Accept = "application/json") |>
    httr2::req_method("POST")

  if (!identical(cert_variant, "none")) {
    req <- req_apply_keycloak_client_certificate(req, cert_variant)
  }

  req <- do.call(httr2::req_body_form, c(list(req), params))
  req |> httr2::req_perform()
}

raw_mtls_auth_code_exchange <- function(
  client,
  code_login,
  cert_variant = c("valid", "wrong", "rogue", "none"),
  client_id = client@client_id
) {
  cert_variant <- match.arg(cert_variant)
  params <- list(
    grant_type = "authorization_code",
    code = code_login[["code"]],
    redirect_uri = client@redirect_uri,
    code_verifier = code_login[["code_verifier"]],
    client_id = client_id
  )

  raw_mtls_token_request(
    provider = client@provider,
    params = params,
    cert_variant = cert_variant
  )
}

raw_mtls_client_credentials_request <- function(
  client,
  cert_variant = c("valid", "wrong", "rogue", "none"),
  scope = NULL,
  client_id = client@client_id
) {
  cert_variant <- match.arg(cert_variant)
  params <- list(
    grant_type = "client_credentials",
    client_id = client_id
  )
  if (is.character(scope) && length(scope) > 0L && any(nzchar(scope))) {
    params[["scope"]] <- paste(scope, collapse = " ")
  }

  raw_mtls_token_request(
    provider = client@provider,
    params = params,
    cert_variant = cert_variant
  )
}

raw_mtls_userinfo_request <- function(
  client,
  access_token,
  token_type = "Bearer",
  cert_variant = c("valid", "wrong", "rogue", "none")
) {
  cert_variant <- match.arg(cert_variant)
  provider <- if (S7::S7_inherits(client, shinyOAuth::OAuthClient)) {
    client@provider
  } else {
    client
  }
  userinfo_url <- get_mtls_endpoint_url(provider, "userinfo_endpoint")

  req <- httr2::request(userinfo_url) |>
    req_apply_keycloak_ca() |>
    httr2::req_error(is_error = function(resp) FALSE) |>
    httr2::req_headers(
      Accept = "application/json",
      Authorization = paste(token_type, access_token)
    )

  if (!identical(cert_variant, "none")) {
    req <- req_apply_keycloak_client_certificate(req, cert_variant)
  }

  req |> httr2::req_perform()
}

safe_resp_body_json <- function(resp) {
  parsed <- try(
    httr2::resp_body_json(resp, simplifyVector = TRUE),
    silent = TRUE
  )
  if (inherits(parsed, "try-error") || !is.list(parsed)) {
    return(list())
  }
  parsed
}

expect_mtls_invalid_client <- function(resp) {
  testthat::expect_true(httr2::resp_status(resp) %in% c(400L, 401L))
  body <- safe_resp_body_json(resp)
  combo <- paste(
    body[["error"]] %||% "",
    body[["error_description"]] %||% ""
  )
  testthat::expect_match(
    combo,
    "invalid_client|unauthorized_client|invalid_client_credentials",
    ignore.case = TRUE
  )
  invisible(resp)
}

expect_mtls_sender_constraint_rejection <- function(resp) {
  testthat::expect_identical(httr2::resp_status(resp), 401L)

  body <- safe_resp_body_json(resp)
  challenge <- httr2::resp_header(resp, "www-authenticate") %||% ""
  combo <- paste(body[["error"]] %||% "", challenge)

  testthat::expect_match(challenge, "Bearer", ignore.case = TRUE)
  testthat::expect_match(combo, "invalid_token", fixed = TRUE)
  invisible(resp)
}
