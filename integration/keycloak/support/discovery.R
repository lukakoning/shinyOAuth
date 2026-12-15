# 1 Discovery and signing keys -------------------------------------------------

keycloak_cache <- local({
  env <- new.env(parent = emptyenv())
  env[["discovery"]] <- NULL
  env[["https_discovery"]] <- NULL
  env[["jwks"]] <- NULL
  env
})

get_discovery_document <- function(force = FALSE) {
  if (!isTRUE(force) && !is.null(keycloak_cache[["discovery"]])) {
    return(keycloak_cache[["discovery"]])
  }

  disc_url <- paste0(get_issuer(), "/.well-known/openid-configuration")
  resp <- httr2::request(disc_url) |>
    req_apply_keycloak_ca() |>
    httr2::req_error(is_error = function(resp) FALSE) |>
    httr2::req_headers(Accept = "application/json") |>
    httr2::req_perform()

  if (httr2::resp_is_error(resp)) {
    stop("Keycloak discovery request failed", call. = FALSE)
  }

  keycloak_cache[["discovery"]] <- httr2::resp_body_json(
    resp,
    simplifyVector = TRUE
  )
  keycloak_cache[["discovery"]]
}

get_https_discovery_document <- function(force = FALSE) {
  if (!isTRUE(force) && !is.null(keycloak_cache[["https_discovery"]])) {
    return(keycloak_cache[["https_discovery"]])
  }

  disc_url <- paste0(get_https_issuer(), "/.well-known/openid-configuration")
  resp <- httr2::request(disc_url) |>
    req_apply_keycloak_ca() |>
    httr2::req_error(is_error = function(resp) FALSE) |>
    httr2::req_headers(Accept = "application/json") |>
    httr2::req_perform()

  if (httr2::resp_is_error(resp)) {
    stop("Keycloak HTTPS discovery request failed", call. = FALSE)
  }

  keycloak_cache[["https_discovery"]] <- httr2::resp_body_json(
    resp,
    simplifyVector = TRUE
  )
  keycloak_cache[["https_discovery"]]
}

get_jwks <- function(force = FALSE) {
  if (!isTRUE(force) && !is.null(keycloak_cache[["jwks"]])) {
    return(keycloak_cache[["jwks"]])
  }

  disc <- get_discovery_document(force = force)
  jwks_url <- disc[["jwks_uri"]] %||% NA_character_
  stopifnot(
    is.character(jwks_url) && length(jwks_url) == 1L && nzchar(jwks_url)
  )

  resp <- httr2::request(jwks_url) |>
    req_apply_keycloak_ca() |>
    httr2::req_error(is_error = function(resp) FALSE) |>
    httr2::req_headers(Accept = "application/json") |>
    httr2::req_perform()

  if (httr2::resp_is_error(resp)) {
    stop("Keycloak JWKS request failed", call. = FALSE)
  }

  keycloak_cache[["jwks"]] <- httr2::resp_body_json(resp, simplifyVector = TRUE)
  keycloak_cache[["jwks"]]
}

get_request_object_encryption_kid <- function(alg = "RSA-OAEP") {
  candidates <- try(
    shinyOAuth:::select_candidate_jwks_for_encryption(
      jwks_or_keys = get_jwks(),
      alg = alg
    ),
    silent = TRUE
  )
  if (inherits(candidates, "try-error") || length(candidates) == 0L) {
    return(NA_character_)
  }

  candidate_scores <- vapply(
    candidates,
    shinyOAuth:::rank_request_object_encryption_jwk,
    integer(1),
    alg = alg
  )
  candidates <- candidates[candidate_scores == max(candidate_scores)]

  for (candidate in candidates) {
    kid <- candidate[["kid"]] %||% NA_character_
    if (is.character(kid) && length(kid) == 1L && !is.na(kid) && nzchar(kid)) {
      return(kid)
    }
  }

  NA_character_
}
