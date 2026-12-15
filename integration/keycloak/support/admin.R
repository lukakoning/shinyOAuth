# 1 Temporary clients and realms -----------------------------------------------

keycloak_admin_token <- function() {
  resp <- httr2::request(
    paste0(keycloak_base_url(), "/realms/master/protocol/openid-connect/token")
  ) |>
    httr2::req_error(is_error = function(resp) FALSE) |>
    httr2::req_body_form(
      grant_type = "password",
      client_id = "admin-cli",
      username = "admin",
      password = "admin"
    ) |>
    httr2::req_perform()

  if (httr2::resp_is_error(resp)) {
    keycloak_skip_or_fail("Keycloak admin token request failed")
  }

  body <- httr2::resp_body_json(resp, simplifyVector = TRUE)
  token <- body[["access_token"]] %||% NA_character_
  if (!keycloak_nonempty_string(token)) {
    keycloak_skip_or_fail(
      "Keycloak admin token response did not include access_token"
    )
  }

  token
}

keycloak_admin_request <- function(method, path, token, body = NULL) {
  req <- httr2::request(paste0(keycloak_base_url(), path)) |>
    httr2::req_auth_bearer_token(token) |>
    httr2::req_error(is_error = function(resp) FALSE) |>
    httr2::req_method(method)

  if (!is.null(body)) {
    req <- httr2::req_body_json(req, body, auto_unbox = TRUE)
  }

  httr2::req_perform(req)
}

keycloak_find_client <- function(token, client_id) {
  stopifnot(keycloak_nonempty_string(client_id))

  resp <- keycloak_admin_request(
    "GET",
    paste0(
      "/admin/realms/shinyoauth/clients?clientId=",
      utils::URLencode(client_id, reserved = TRUE)
    ),
    token = token
  )

  if (httr2::resp_is_error(resp)) {
    keycloak_skip_or_fail("Keycloak admin clients endpoint failed")
  }

  body <- httr2::resp_body_json(resp, simplifyVector = FALSE)
  if (!is.list(body) || length(body) == 0L) {
    return(NULL)
  }

  for (candidate in body) {
    candidate_id <- candidate[["clientId"]] %||% NA_character_
    if (identical(candidate_id, client_id)) {
      return(candidate)
    }
  }

  NULL
}

keycloak_delete_client <- function(token, client_id = NULL, id = NULL) {
  resolved_id <- id %||% NA_character_

  if (
    !keycloak_nonempty_string(resolved_id) &&
      keycloak_nonempty_string(client_id)
  ) {
    client_info <- keycloak_find_client(token, client_id)
    resolved_id <- if (is.list(client_info)) {
      client_info[["id"]] %||% NA_character_
    } else {
      NA_character_
    }
  }

  if (!keycloak_nonempty_string(resolved_id)) {
    return(invisible(FALSE))
  }

  try(
    keycloak_admin_request(
      "DELETE",
      paste0("/admin/realms/shinyoauth/clients/", resolved_id),
      token = token
    ),
    silent = TRUE
  )

  invisible(TRUE)
}

keycloak_create_client <- function(token, body, delete_existing = TRUE) {
  stopifnot(is.list(body))

  client_id <- body[["clientId"]] %||% NA_character_
  if (!keycloak_nonempty_string(client_id)) {
    stop("body[['clientId']] must be a non-empty string", call. = FALSE)
  }

  if (isTRUE(delete_existing)) {
    keycloak_delete_client(token, client_id = client_id)
  }

  resp <- keycloak_admin_request(
    "POST",
    "/admin/realms/shinyoauth/clients",
    token = token,
    body = body
  )

  if (httr2::resp_status(resp) >= 400L) {
    keycloak_skip_or_fail(
      paste(
        "Keycloak did not accept the client fixture:",
        httr2::resp_body_string(resp)
      )
    )
  }

  location <- httr2::resp_header(resp, "location") %||% ""
  created_id <- sub(".*/clients/", "", location)

  if (
    !keycloak_nonempty_string(created_id) || identical(created_id, location)
  ) {
    client_info <- keycloak_find_client(token, client_id)
    created_id <- if (is.list(client_info)) {
      client_info[["id"]] %||% NA_character_
    } else {
      NA_character_
    }
  }

  list(
    id = created_id,
    client_id = client_id,
    response = resp
  )
}

keycloak_realm_issuer <- function(realm) {
  stopifnot(keycloak_nonempty_string(realm))
  paste0(keycloak_base_url(), "/realms/", realm)
}

keycloak_realm_auth_endpoint <- function(realm) {
  paste0(keycloak_realm_issuer(realm), "/protocol/openid-connect/auth")
}

keycloak_delete_realm <- function(token, realm) {
  stopifnot(keycloak_nonempty_string(realm))

  try(
    keycloak_admin_request(
      "DELETE",
      paste0("/admin/realms/", realm),
      token = token
    ),
    silent = TRUE
  )

  invisible(TRUE)
}

keycloak_create_realm <- function(token, body, delete_existing = TRUE) {
  stopifnot(is.list(body))

  realm <- body[["realm"]] %||% NA_character_
  if (!keycloak_nonempty_string(realm)) {
    stop("body[['realm']] must be a non-empty string", call. = FALSE)
  }

  if (isTRUE(delete_existing)) {
    keycloak_delete_realm(token, realm = realm)
  }

  resp <- keycloak_admin_request(
    "POST",
    "/admin/realms",
    token = token,
    body = body
  )

  if (httr2::resp_status(resp) >= 400L) {
    keycloak_skip_or_fail(
      paste(
        "Keycloak did not accept the realm fixture:",
        httr2::resp_body_string(resp)
      )
    )
  }

  list(
    realm = realm,
    issuer = keycloak_realm_issuer(realm),
    auth_endpoint = keycloak_realm_auth_endpoint(realm),
    response = resp
  )
}

keycloak_temp_realm_name <- function(prefix = "shinyoauth-mixup") {
  suffix <- paste(sample(c(letters, 0:9), 8L, replace = TRUE), collapse = "")
  paste(prefix, suffix, sep = "-")
}

keycloak_create_mixup_realm <- function(
  token,
  realm = keycloak_temp_realm_name()
) {
  body <- list(
    realm = realm,
    enabled = TRUE,
    sslRequired = "none",
    loginWithEmailAllowed = TRUE,
    registrationAllowed = FALSE,
    resetPasswordAllowed = TRUE,
    clients = list(
      list(
        clientId = "shiny-public",
        protocol = "openid-connect",
        publicClient = TRUE,
        redirectUris = list(
          "http://localhost:3000",
          "http://localhost:3000/callback",
          "http://127.0.0.1:3000",
          "http://127.0.0.1:3000/callback",
          "http://localhost:8100",
          "http://localhost:8100/callback",
          "http://127.0.0.1:8100",
          "http://127.0.0.1:8100/callback"
        ),
        webOrigins = list(
          "http://localhost:3000",
          "http://127.0.0.1:3000",
          "http://localhost:8100",
          "http://127.0.0.1:8100"
        ),
        standardFlowEnabled = TRUE,
        implicitFlowEnabled = FALSE,
        directAccessGrantsEnabled = FALSE,
        serviceAccountsEnabled = FALSE,
        attributes = list(
          "pkce.code.challenge.method" = "S256"
        )
      )
    ),
    users = list(
      list(
        username = "alice",
        enabled = TRUE,
        emailVerified = TRUE,
        firstName = "Alice",
        lastName = "Mixup",
        email = paste0("alice@", realm, ".example.com"),
        credentials = list(
          list(
            type = "password",
            userLabel = "password",
            value = "alice",
            temporary = FALSE
          )
        )
      )
    )
  )

  keycloak_create_realm(token, body = body, delete_existing = TRUE)
}
