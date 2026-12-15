# 1 Provider and client fixtures -----------------------------------------------

make_provider_for_issuer <- function(
  issuer = get_issuer(),
  token_auth_style = "body",
  allowed_token_types = c("Bearer"),
  use_par = FALSE,
  jarm_tolerate_duplicate_top_level_iss = TRUE,
  ...
) {
  prov <- shinyOAuth::oauth_provider_oidc_discover(
    issuer = issuer,
    token_auth_style = token_auth_style,
    allowed_token_types = allowed_token_types,
    jarm_tolerate_duplicate_top_level_iss = jarm_tolerate_duplicate_top_level_iss,
    ...
  )
  # The test realm registers public PKCE clients in realm-shinyoauth.json.
  # Keycloak omits their "none" method from its discovery document. Add only
  # that known registration to the local fixture, preserving the other methods.
  if (issuer %in% c(get_issuer(), get_https_issuer())) {
    auth <- prov@endpoint_auth_metadata
    for (endpoint in c("token", "revocation")) {
      auth[[endpoint]][["methods"]] <- union(
        auth[[endpoint]][["methods"]],
        "none"
      )
    }
    prov@endpoint_auth_metadata <- auth
  }
  if (!isTRUE(use_par)) {
    prov@par_url <- NA_character_
  }
  prov
}

make_provider <- function(
  token_auth_style = "body",
  allowed_token_types = c("Bearer"),
  use_par = FALSE,
  jarm_tolerate_duplicate_top_level_iss = TRUE,
  ...
) {
  make_provider_for_issuer(
    issuer = get_issuer(),
    token_auth_style = token_auth_style,
    allowed_token_types = allowed_token_types,
    use_par = use_par,
    jarm_tolerate_duplicate_top_level_iss = jarm_tolerate_duplicate_top_level_iss,
    ...
  )
}

make_mtls_provider <- function(
  token_auth_style = "tls_client_auth",
  allowed_token_types = c("Bearer"),
  use_par = FALSE,
  ...
) {
  make_provider_for_issuer(
    issuer = get_https_issuer(),
    use_par = use_par,
    jarm_tolerate_duplicate_top_level_iss = FALSE,
    token_auth_style = token_auth_style,
    allowed_token_types = allowed_token_types,
    id_token_required = TRUE,
    id_token_validation = TRUE,
    ...
  )
}

make_dpop_private_key <- function() {
  openssl::rsa_keygen()
}

get_pjwt_key <- function() {
  path <- NULL
  if (requireNamespace("testthat", quietly = TRUE)) {
    path <- testthat::test_path("keys", "test_rsa")
  }
  if (is.null(path) || !file.exists(path)) {
    path <- file.path("integration", "keycloak", "keys", "test_rsa")
  }
  if (!file.exists(path)) {
    return(NULL)
  }

  key <- try(openssl::read_key(path), silent = TRUE)
  if (inherits(key, "try-error")) {
    return(NULL)
  }

  key
}

get_pjwt_public_key_pem <- function() {
  key <- get_pjwt_key()
  if (is.null(key)) {
    return(NULL)
  }

  paste(capture.output(openssl::write_pem(key[["pubkey"]])), collapse = "\n")
}

keycloak_temp_client_id <- function(prefix) {
  stopifnot(keycloak_nonempty_string(prefix))

  paste0(
    prefix,
    "-",
    tolower(substr(shinyOAuth:::random_urlsafe(12), 1L, 12L))
  )
}

keycloak_default_redirect_uris <- function() {
  list(
    "http://localhost:3000",
    "http://localhost:3000/callback",
    "http://127.0.0.1:3000",
    "http://127.0.0.1:3000/callback",
    "http://localhost:8100",
    "http://localhost:8100/callback",
    "http://127.0.0.1:8100",
    "http://127.0.0.1:8100/callback"
  )
}

keycloak_default_web_origins <- function() {
  list(
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:8100",
    "http://127.0.0.1:8100"
  )
}

keycloak_oidc_client_body <- function(
  client_id,
  public_client = FALSE,
  redirect_uris = keycloak_default_redirect_uris(),
  web_origins = keycloak_default_web_origins(),
  standard_flow_enabled = TRUE,
  implicit_flow_enabled = FALSE,
  service_accounts_enabled = FALSE,
  direct_access_grants_enabled = FALSE,
  client_authenticator_type = "client-secret",
  attributes = list()
) {
  stopifnot(keycloak_nonempty_string(client_id))

  list(
    clientId = client_id,
    protocol = "openid-connect",
    publicClient = isTRUE(public_client),
    redirectUris = redirect_uris,
    webOrigins = web_origins,
    standardFlowEnabled = isTRUE(standard_flow_enabled),
    implicitFlowEnabled = isTRUE(implicit_flow_enabled),
    serviceAccountsEnabled = isTRUE(service_accounts_enabled),
    directAccessGrantsEnabled = isTRUE(direct_access_grants_enabled),
    clientAuthenticatorType = client_authenticator_type,
    attributes = attributes
  )
}

keycloak_create_temp_mtls_jar_client <- function(
  token,
  client_id = keycloak_temp_client_id("shiny-mtls-jar-pjwt"),
  encrypted = FALSE
) {
  public_key_pem <- get_pjwt_public_key_pem()
  if (!keycloak_nonempty_string(public_key_pem)) {
    testthat::skip("private_key_jwt test key not available")
  }

  attributes <- list(
    "pkce.code.challenge.method" = "S256",
    "x509.subjectdn" = paste(
      "CN=shiny-mtls-client,OU=Tests,O=shinyOAuth,",
      "L=Local,ST=NA,C=US",
      sep = ""
    ),
    "x509.allow.regex.pattern.comparison" = "false",
    "tls.client.certificate.bound.access.tokens" = "true",
    "use.jwks.url" = "false",
    "jwt.credential.public.key" = public_key_pem,
    "request.object.signature.alg" = "RS256"
  )

  if (isTRUE(encrypted)) {
    attributes[["request.object.encryption.alg"]] <- "RSA-OAEP"
    attributes[["request.object.encryption.enc"]] <- "A256CBC-HS512"
  }

  keycloak_create_client(
    token = token,
    body = keycloak_oidc_client_body(
      client_id = client_id,
      public_client = FALSE,
      service_accounts_enabled = FALSE,
      client_authenticator_type = "client-x509",
      attributes = attributes
    )
  )
}

make_public_client <- function(
  prov,
  client_id = "shiny-public",
  redirect_uri = "http://localhost:3000/callback",
  scopes = c("openid"),
  dpop_private_key = NULL,
  dpop_private_key_kid = NULL,
  dpop_signing_alg = NULL,
  dpop_require_access_token = FALSE
) {
  shinyOAuth::oauth_client(
    provider = prov,
    client_id = client_id,
    client_secret = "",
    redirect_uri = redirect_uri,
    scopes = scopes,
    dpop_private_key = dpop_private_key,
    dpop_private_key_kid = dpop_private_key_kid,
    dpop_signing_alg = dpop_signing_alg,
    dpop_require_access_token = dpop_require_access_token
  )
}

make_shortlived_public_client <- function(
  prov,
  client_id = "shiny-shortlived",
  redirect_uri = "http://localhost:3000/callback",
  scopes = c("openid"),
  dpop_private_key = NULL,
  dpop_private_key_kid = NULL,
  dpop_signing_alg = NULL,
  dpop_require_access_token = FALSE
) {
  make_public_client(
    prov = prov,
    client_id = client_id,
    redirect_uri = redirect_uri,
    scopes = scopes,
    dpop_private_key = dpop_private_key,
    dpop_private_key_kid = dpop_private_key_kid,
    dpop_signing_alg = dpop_signing_alg,
    dpop_require_access_token = dpop_require_access_token
  )
}

make_dpop_public_client <- function(
  prov,
  client_id = "shiny-dpop-public",
  redirect_uri = "http://localhost:3000/callback",
  scopes = c("openid"),
  dpop_private_key = make_dpop_private_key(),
  dpop_private_key_kid = NULL,
  dpop_signing_alg = NULL,
  dpop_require_access_token = TRUE
) {
  make_public_client(
    prov = prov,
    client_id = client_id,
    redirect_uri = redirect_uri,
    scopes = scopes,
    dpop_private_key = dpop_private_key,
    dpop_private_key_kid = dpop_private_key_kid,
    dpop_signing_alg = dpop_signing_alg,
    dpop_require_access_token = dpop_require_access_token
  )
}

make_dpop_shortlived_public_client <- function(
  prov,
  client_id = "shiny-dpop-shortlived",
  redirect_uri = "http://localhost:3000/callback",
  scopes = c("openid"),
  dpop_private_key = make_dpop_private_key(),
  dpop_private_key_kid = NULL,
  dpop_signing_alg = NULL,
  dpop_require_access_token = TRUE
) {
  make_shortlived_public_client(
    prov = prov,
    client_id = client_id,
    redirect_uri = redirect_uri,
    scopes = scopes,
    dpop_private_key = dpop_private_key,
    dpop_private_key_kid = dpop_private_key_kid,
    dpop_signing_alg = dpop_signing_alg,
    dpop_require_access_token = dpop_require_access_token
  )
}

make_confidential_client <- function(prov) {
  shinyOAuth::oauth_client(
    provider = prov,
    client_id = "shiny-confidential",
    client_secret = "secret",
    redirect_uri = "http://localhost:3000/callback",
    scopes = c("openid")
  )
}

make_mtls_confidential_client <- function(
  prov,
  client_id = "shiny-mtls-confidential",
  redirect_uri = "http://localhost:3000/callback",
  scopes = c("openid"),
  cert_variant = c("valid", "wrong", "rogue")
) {
  cert_variant <- match.arg(cert_variant)

  shinyOAuth::oauth_client(
    provider = prov,
    client_id = client_id,
    client_secret = "",
    redirect_uri = redirect_uri,
    scopes = scopes,
    mtls_client_cert_file = get_keycloak_tls_client_cert_file(cert_variant),
    mtls_client_key_file = get_keycloak_tls_client_key_file(cert_variant),
    mtls_client_ca_file = get_keycloak_tls_ca_file()
  )
}

make_mtls_service_client <- function(
  prov,
  client_id = "shiny-mtls-service",
  redirect_uri = "http://localhost:3000/callback",
  scopes = c("openid"),
  cert_variant = c("valid", "wrong", "rogue")
) {
  cert_variant <- match.arg(cert_variant)

  shinyOAuth::oauth_client(
    provider = prov,
    client_id = client_id,
    client_secret = "",
    redirect_uri = redirect_uri,
    scopes = scopes,
    mtls_client_cert_file = get_keycloak_tls_client_cert_file(cert_variant),
    mtls_client_key_file = get_keycloak_tls_client_key_file(cert_variant),
    mtls_client_ca_file = get_keycloak_tls_ca_file()
  )
}

get_client_secret_jwt_secret <- function() {
  "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_"
}

make_client_secret_jwt_client <- function(prov) {
  shinyOAuth::oauth_client(
    provider = prov,
    client_id = "shiny-csjwt",
    client_secret = get_client_secret_jwt_secret(),
    redirect_uri = "http://localhost:3000/callback",
    scopes = c("openid"),
    client_assertion_alg = "HS256"
  )
}

make_private_key_jwt_client <- function(prov) {
  key <- get_pjwt_key()
  if (is.null(key)) {
    return(NULL)
  }

  shinyOAuth::oauth_client(
    provider = prov,
    client_id = "shiny-pjwt",
    client_secret = "",
    redirect_uri = "http://localhost:3000/callback",
    scopes = c("openid"),
    client_assertion_private_key = key,
    client_assertion_private_key_kid = NA_character_,
    client_assertion_alg = NA_character_
  )
}

make_private_key_jar_client <- function(
  prov,
  client_id = "shiny-jar-pjwt",
  redirect_uri = "http://localhost:3000/callback",
  scopes = c("openid"),
  response_mode = NULL
) {
  key <- get_pjwt_key()
  if (is.null(key)) {
    return(NULL)
  }

  shinyOAuth::oauth_client(
    provider = prov,
    client_id = client_id,
    client_secret = "",
    redirect_uri = redirect_uri,
    scopes = scopes,
    client_assertion_private_key = key,
    client_assertion_private_key_kid = NA_character_,
    client_assertion_alg = NA_character_,
    request_object_mode = "request",
    request_object_signing_alg = "RS256",
    response_mode = response_mode
  )
}

make_private_key_jar_jwe_client <- function(
  prov,
  client_id = "shiny-jar-pjwt-jwe",
  redirect_uri = "http://localhost:3000/callback",
  scopes = c("openid")
) {
  key <- get_pjwt_key()
  if (is.null(key)) {
    return(NULL)
  }

  shinyOAuth::oauth_client(
    provider = prov,
    client_id = client_id,
    client_secret = "",
    redirect_uri = redirect_uri,
    scopes = scopes,
    client_assertion_private_key = key,
    client_assertion_private_key_kid = NA_character_,
    client_assertion_alg = NA_character_,
    request_object_mode = "request",
    request_object_signing_alg = "RS256",
    request_object_encryption_alg = "RSA-OAEP",
    request_object_encryption_enc = "A256CBC-HS512",
    request_object_encryption_kid = get_request_object_encryption_kid()
  )
}

make_mtls_private_key_jar_client <- function(
  prov,
  client_id = "shiny-mtls-jar-pjwt",
  redirect_uri = "http://localhost:3000/callback",
  scopes = c("openid"),
  cert_variant = c("valid", "wrong", "rogue")
) {
  cert_variant <- match.arg(cert_variant)
  key <- get_pjwt_key()
  if (is.null(key)) {
    return(NULL)
  }

  shinyOAuth::oauth_client(
    provider = prov,
    client_id = client_id,
    client_secret = "",
    redirect_uri = redirect_uri,
    scopes = scopes,
    mtls_client_cert_file = get_keycloak_tls_client_cert_file(cert_variant),
    mtls_client_key_file = get_keycloak_tls_client_key_file(cert_variant),
    mtls_client_ca_file = get_keycloak_tls_ca_file(),
    client_assertion_private_key = key,
    client_assertion_private_key_kid = NA_character_,
    request_object_mode = "request",
    request_object_signing_alg = "RS256"
  )
}

make_mtls_private_key_jar_jwe_client <- function(
  prov,
  client_id = "shiny-mtls-jar-pjwt-jwe",
  redirect_uri = "http://localhost:3000/callback",
  scopes = c("openid"),
  cert_variant = c("valid", "wrong", "rogue")
) {
  cert_variant <- match.arg(cert_variant)
  key <- get_pjwt_key()
  if (is.null(key)) {
    return(NULL)
  }

  shinyOAuth::oauth_client(
    provider = prov,
    client_id = client_id,
    client_secret = "",
    redirect_uri = redirect_uri,
    scopes = scopes,
    mtls_client_cert_file = get_keycloak_tls_client_cert_file(cert_variant),
    mtls_client_key_file = get_keycloak_tls_client_key_file(cert_variant),
    mtls_client_ca_file = get_keycloak_tls_ca_file(),
    client_assertion_private_key = key,
    client_assertion_private_key_kid = NA_character_,
    request_object_mode = "request",
    request_object_signing_alg = "RS256",
    request_object_encryption_alg = "RSA-OAEP",
    request_object_encryption_enc = "A256CBC-HS512",
    request_object_encryption_kid = get_request_object_encryption_kid()
  )
}

make_hmac_jar_client <- function(prov) {
  shinyOAuth::oauth_client(
    provider = prov,
    client_id = "shiny-jar-hmac",
    client_secret = "hs256-request-object-secret-32b!",
    redirect_uri = "http://localhost:3000/callback",
    scopes = c("openid"),
    request_object_mode = "request",
    request_object_signing_alg = "HS256"
  )
}

make_hmac_jar_jwe_client <- function(prov) {
  shinyOAuth::oauth_client(
    provider = prov,
    client_id = "shiny-jar-hmac-jwe",
    client_secret = "hs256-request-object-secret-32b!",
    redirect_uri = "http://localhost:3000/callback",
    scopes = c("openid"),
    request_object_mode = "request",
    request_object_signing_alg = "HS256",
    request_object_encryption_alg = "RSA-OAEP",
    request_object_encryption_enc = "A256CBC-HS512",
    request_object_encryption_kid = get_request_object_encryption_kid()
  )
}
