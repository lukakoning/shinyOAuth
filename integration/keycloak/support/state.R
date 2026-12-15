# 1 Login state and token assertions -------------------------------------------

#' Decrypt state and get the cache key
#' @return list(sealed, dec, key) where sealed is the raw state param,
#'   dec is the decrypted payload, and key is the cache key
get_state_info <- function(client, auth_url) {
  sealed <- parse_query_param(auth_url, "state")
  if (
    is.character(sealed) &&
      length(sealed) == 1L &&
      !is.na(sealed) &&
      nzchar(sealed)
  ) {
    dec <- shinyOAuth:::state_payload_decrypt_validate(client, sealed)
    key <- shinyOAuth:::state_cache_key(dec[["state"]])
  } else {
    keys <- sort(client@state_store[["keys"]]())
    if (length(keys) != 1L || !nzchar(keys[[1]])) {
      stop(
        "Could not infer a unique state-store key from the authorization URL",
        call. = FALSE
      )
    }
    dec <- NULL
    key <- keys[[1]]
  }
  list(sealed = sealed, dec = dec, key = key)
}

#' Get the state store entry for the given auth URL
get_state_store_entry <- function(client, auth_url) {
  info <- get_state_info(client, auth_url)
  orig <- client@state_store[["get"]](info[["key"]], missing = NULL)
  stopifnot(is.list(orig))
  list(info = info, entry = orig)
}

resolve_state_store_key <- function(state_ref) {
  if (
    is.list(state_ref) &&
      keycloak_nonempty_string(state_ref[["key"]] %||% NA_character_)
  ) {
    return(state_ref[["key"]])
  }

  if (is.list(state_ref)) {
    nested_info <- state_ref[["info"]] %||% NULL
    if (is.list(nested_info)) {
      return(resolve_state_store_key(nested_info))
    }
  }

  if (keycloak_nonempty_string(state_ref)) {
    return(state_ref)
  }

  stop("state_ref must be a state-store key or state-info list", call. = FALSE)
}

#' Expect a pending state-store entry to still exist
#'
#' @param client OAuth client under test.
#' @param state_ref Output from `get_state_info()`, `get_state_store_entry()`, or
#'   a state-store key string.
#' @param info Optional failure message for `testthat`.
#'
#' @return Invisibly returns the cached state-store entry.
#' @keywords internal
#' @noRd
expect_state_store_entry_present <- function(client, state_ref, info = NULL) {
  key <- resolve_state_store_key(state_ref)
  entry <- client@state_store[["get"]](key, missing = NULL)

  testthat::expect_false(
    is.null(entry),
    info = info %||% paste("Expected state-store entry to remain pending:", key)
  )

  invisible(entry)
}

#' Expect a state-store entry to be consumed
#'
#' @param client OAuth client under test.
#' @param state_ref Output from `get_state_info()`, `get_state_store_entry()`, or
#'   a state-store key string.
#' @param info Optional failure message for `testthat`.
#'
#' @return Invisibly returns `NULL`.
#' @keywords internal
#' @noRd
expect_state_store_entry_consumed <- function(client, state_ref, info = NULL) {
  key <- resolve_state_store_key(state_ref)

  testthat::expect_null(
    client@state_store[["get"]](key, missing = NULL),
    info = info %||% paste("Expected state-store entry to be consumed:", key)
  )

  invisible(NULL)
}

# A failed exchange can clear the browser binding. Restore the headless
# binding so replay reaches the state check instead of waiting for a cookie.
expect_consumed_callback_rejected <- function(values, session, query) {
  values[["error"]] <- NULL
  values[["error_description"]] <- NULL
  values[["error_uri"]] <- NULL
  values[["browser_token"]] <- "__SKIPPED__"

  values[[".process_query"]](query)
  session[["flushReact"]]()

  testthat::expect_identical(values[["error"]], "invalid_state")
  testthat::expect_match(
    values[["error_description"]] %||% "",
    "state",
    ignore.case = TRUE
  )
}

#' Expect a specific number of pending state-store entries
#'
#' @param client OAuth client under test.
#' @param n Expected number of pending entries.
#' @param info Optional failure message for `testthat`.
#'
#' @return Invisibly returns the current state-store keys.
#' @keywords internal
#' @noRd
expect_state_store_size <- function(client, n, info = NULL) {
  keys <- client@state_store[["keys"]]()
  testthat::expect_equal(
    length(keys),
    n,
    info = info %||% paste("Expected", n, "pending state-store entr(y/ies)")
  )

  invisible(keys)
}

#' Replace state store entry with a modified copy
set_state_store_entry <- function(client, key, new_entry) {
  client@state_store[["set"]](key = key, value = new_entry)
}

decode_compact_jwt_payload <- function(jwt) {
  shinyOAuth:::parse_jwt_payload(jwt)
}

#' Normalize scalar or vector token claims to characters
#'
#' Used by the Keycloak protocol-integration tests so JWT claims can be checked
#' consistently regardless of whether a provider returns scalars, vectors, or
#' short lists.
#'
#' @param value Claim value to normalize.
#' @return Character vector containing non-missing, non-empty values.
#' @keywords internal
#' @noRd
normalize_claim_values <- function(value) {
  if (is.null(value)) {
    return(character(0))
  }

  out <- unlist(value, use.names = FALSE)
  out <- as.character(out)
  out <- out[!is.na(out)]
  out[nzchar(out)]
}

#' Assert shared Keycloak login security invariants
#'
#' Used after `oauth_module_server()` finishes a headless protocol login in the
#' Keycloak integration tests.
#'
#' @param authenticated Module `authenticated` flag.
#' @param error Module `error` value.
#' @param error_description Module `error_description` value.
#' @param error_uri Module `error_uri` value.
#' @param token [shinyOAuth::OAuthToken] returned by the module.
#' @param client [shinyOAuth::OAuthClient] used for the login.
#' @param expected_scopes Expected scopes. Defaults to `client@scopes`.
#' @param expected_username Optional expected `preferred_username`.
#' @return No return value; called for its expectations.
#' @keywords internal
#' @noRd
expect_keycloak_module_login_invariants <- function(
  authenticated,
  error,
  error_description,
  error_uri,
  token,
  client,
  expected_scopes = client@scopes,
  expected_username = NULL
) {
  testthat::expect_true(isTRUE(authenticated))
  testthat::expect_null(error)
  testthat::expect_null(error_description)
  testthat::expect_null(error_uri)
  testthat::expect_false(is.null(token))
  testthat::expect_true(
    is.character(token@access_token) &&
      length(token@access_token) == 1L &&
      !is.na(token@access_token) &&
      nzchar(token@access_token)
  )

  allowed_token_types <- normalize_claim_values(
    client@provider@allowed_token_types
  )
  if (length(allowed_token_types) > 0L) {
    testthat::expect_true(
      tolower(token@token_type %||% "") %in% tolower(allowed_token_types),
      info = paste0(
        "Unexpected token_type: ",
        token@token_type %||% "<missing>"
      )
    )
  }

  expect_oidc_claims <-
    "openid" %in%
    normalize_claim_values(client@scopes) ||
    isTRUE(client@provider@id_token_required) ||
    isTRUE(client@provider@id_token_validation) ||
    isTRUE(client@provider@use_nonce)

  id_claims <- list()
  if (isTRUE(expect_oidc_claims)) {
    testthat::expect_true(
      is.character(token@id_token) &&
        length(token@id_token) == 1L &&
        !is.na(token@id_token) &&
        nzchar(token@id_token)
    )
    testthat::expect_true(isTRUE(token@id_token_validated))

    id_claims <- token@id_token_claims
    testthat::expect_identical(
      id_claims[["iss"]] %||% NA_character_,
      client@provider@issuer
    )
    testthat::expect_true(
      client@client_id %in%
        normalize_claim_values(
          id_claims[["aud"]] %||% NULL
        )
    )
    testthat::expect_true(
      is.character(id_claims[["sub"]]) &&
        length(id_claims[["sub"]]) == 1L &&
        !is.na(id_claims[["sub"]]) &&
        nzchar(id_claims[["sub"]])
    )

    if (isTRUE(client@provider@use_nonce)) {
      testthat::expect_true(
        is.character(id_claims[["nonce"]]) &&
          length(id_claims[["nonce"]]) == 1L &&
          !is.na(id_claims[["nonce"]]) &&
          nzchar(id_claims[["nonce"]])
      )
    }

    max_age_info <- shinyOAuth:::inspect_auth_max_age(
      client@provider@extra_auth_params
    )
    if (!is.null(max_age_info[["value"]])) {
      auth_time <- suppressWarnings(as.numeric(
        id_claims[["auth_time"]] %||% NA_real_
      ))
      testthat::expect_true(is.finite(auth_time))
    }
  }

  if (isTRUE(client@provider@userinfo_required)) {
    userinfo <- token@userinfo %||% list()
    testthat::expect_true(is.list(userinfo) && length(userinfo) > 0L)
    testthat::expect_true(
      is.character(userinfo[["sub"]]) &&
        length(userinfo[["sub"]]) == 1L &&
        !is.na(userinfo[["sub"]]) &&
        nzchar(userinfo[["sub"]])
    )

    if (length(id_claims) > 0L && isTRUE(token@id_token_validated)) {
      testthat::expect_identical(
        userinfo[["sub"]],
        id_claims[["sub"]]
      )
    }

    if (
      is.character(expected_username) &&
        length(expected_username) == 1L &&
        !is.na(expected_username) &&
        nzchar(expected_username)
    ) {
      testthat::expect_identical(
        userinfo[["preferred_username"]],
        expected_username
      )
    }
  }

  expected_scopes <- normalize_claim_values(expected_scopes)
  if (length(expected_scopes) > 0L) {
    testthat::expect_true(
      all(expected_scopes %in% normalize_claim_values(token@granted_scopes))
    )
  }
}

access_token_cnf_jkt <- function(access_token) {
  payload <- decode_compact_jwt_payload(access_token)
  cnf <- payload[["cnf"]] %||% list()
  cnf[["jkt"]] %||% NA_character_
}

access_token_cnf_x5t_s256 <- function(access_token) {
  payload <- decode_compact_jwt_payload(access_token)
  cnf <- payload[["cnf"]] %||% list()
  cnf[["x5t#S256"]] %||% NA_character_
}
