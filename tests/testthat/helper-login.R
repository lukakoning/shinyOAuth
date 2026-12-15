## Helpers for login/callback tests

# NOTE: decode = FALSE by default because most usages extract `state` which
# is then passed back to route_callback_query(). Keeping the value URL-encoded
# ensures shiny::parseQueryString correctly parses special characters.
# For other parameters like redirect_uri or code, pass decode = TRUE.
parse_query_param <- function(url, name, decode = FALSE) {
  q <- sub("^[^?]*\\?", "", url)
  if (identical(q, url) || !nzchar(q)) {
    return(NA_character_)
  }
  parts <- strsplit(q, "&", fixed = TRUE)[[1]]
  kv <- strsplit(parts, "=", fixed = TRUE)
  if (decode) {
    vals <- vapply(
      kv,
      function(p) if (length(p) > 1) utils::URLdecode(p[2]) else "",
      ""
    )
    names(vals) <- vapply(kv, function(p) utils::URLdecode(p[1]), "")
  } else {
    vals <- vapply(
      kv,
      function(p) if (length(p) > 1) p[2] else "",
      ""
    )
    names(vals) <- vapply(kv, function(p) p[1], "")
  }
  if (!name %in% names(vals)) {
    return(NA_character_)
  }

  vals[[name]] %||% NA_character_
}

valid_browser_token <- function() paste(rep("ab", 64), collapse = "")

#' Confirm the current browser cookie in a module test
#'
#' Send the browser token and its matching request ID in a single input update.
#'
#' @param session Mock Shiny session.
#' @param browser_ack Pending cookie request from the login module.
#' @return The result of the mock session input update.
#' @keywords internal
#' @noRd
acknowledge_browser_cookie <- function(session, browser_ack) {
  session[["setInputs"]](
    shinyOAuth_sid = browser_ack[["token"]],
    shinyOAuth_cookie_ack = list(requestId = browser_ack[["id"]])
  )
}

#' Stub a successful bearer token exchange
#'
#' Use this for fixed responses when a test only needs a successful code
#' exchange. Keep custom exchange functions for assertions about the request.
#'
#' @param access_token Token string returned to the caller.
#' @param expires_in Token lifetime in seconds.
#' @param scope Optional space-separated scopes in the response.
#' @param id_token Optional ID token returned with the access token.
#' @return A test double for `swap_code_for_token_set()`.
#' @keywords internal
#' @noRd
mock_bearer_exchange <- function(
  access_token,
  expires_in = 3600,
  scope = NULL,
  id_token = NULL
) {
  function(...) {
    response <- list(
      access_token = access_token,
      token_type = "Bearer",
      expires_in = expires_in
    )
    if (!is.null(scope)) {
      response[["scope"]] <- scope
    }
    if (!is.null(id_token)) {
      response[["id_token"]] <- id_token
    }
    response
  }
}

#' Build a JWT with an empty signature
#'
#' Use this when only the payload matters or a test expects an unsigned token to
#' be rejected.
#'
#' @param payload Claims to encode.
#' @param alg Algorithm declared in the header. The signature is always empty.
#' @return Compact JWT string.
#' @keywords internal
#' @noRd
build_dummy_jwt <- function(payload = list(sub = "user1"), alg = "none") {
  header <- list(alg = alg, typ = "JWT")
  encoded_header <- shinyOAuth:::base64url_encode(charToRaw(jsonlite::toJSON(
    header,
    auto_unbox = TRUE
  )))
  encoded_payload <- shinyOAuth:::base64url_encode(charToRaw(jsonlite::toJSON(
    payload,
    auto_unbox = TRUE
  )))

  paste0(encoded_header, ".", encoded_payload, ".")
}

#' Return claims for tests that assume successful verification
#'
#' Use this in place of validate_id_token() only when testing behavior after
#' signature verification.
#'
#' @param client Client passed by the caller.
#' @param id_token JWT containing the claims needed for the test.
#' @param ... Other validation arguments accepted by the test double.
#' @return Decoded claims with the signature verification marker.
#' @keywords internal
#' @noRd
mock_verified_id_token <- function(client, id_token, ...) {
  claims <- shinyOAuth:::parse_jwt_payload(id_token)
  attr(claims, "signature_verified") <- TRUE
  invisible(claims)
}

# Centralized polling helper for async test assertions.
# Polls `condition_fn` until it returns TRUE, flushing the Shiny reactive loop
# and `later` callbacks each iteration.
# Timeout (seconds) defaults to env var SHINYOAUTH_TEST_POLL_TIMEOUT, then 5s.
# Poll interval defaults to env var SHINYOAUTH_TEST_POLL_INTERVAL, then 0.05s.
poll_for_async <- function(
  condition_fn,
  session = NULL,
  timeout = NULL,
  interval = NULL
) {
  timeout <- timeout %||%
    as.numeric(Sys.getenv("SHINYOAUTH_TEST_POLL_TIMEOUT", unset = "5"))
  interval <- interval %||%
    as.numeric(Sys.getenv("SHINYOAUTH_TEST_POLL_INTERVAL", unset = "0.05"))

  deadline <- Sys.time() + timeout
  while (!isTRUE(condition_fn()) && Sys.time() < deadline) {
    later::run_now(interval)
    if (!is.null(session)) {
      session[["flushReact"]]()
    }
    Sys.sleep(interval / 5)
  }
}

make_test_provider <- function(
  use_pkce = TRUE,
  use_nonce = FALSE,
  userinfo_signed_jwt_required = FALSE
) {
  # Provide issuer when nonce is requested to satisfy fail-fast validation
  issuer <- if (isTRUE(use_nonce) || isTRUE(userinfo_signed_jwt_required)) {
    "https://issuer.example.com"
  } else {
    NA_character_
  }
  oauth_provider(
    name = "example",
    auth_url = "https://example.com/auth",
    token_url = "https://example.com/token",
    userinfo_url = if (isTRUE(userinfo_signed_jwt_required)) {
      "https://example.com/userinfo"
    } else {
      NA_character_
    },
    introspection_url = NA_character_,
    issuer = issuer,
    use_nonce = use_nonce,
    use_pkce = use_pkce,
    pkce_method = "S256",
    userinfo_required = if (isTRUE(userinfo_signed_jwt_required)) {
      TRUE
    } else {
      FALSE
    },
    userinfo_signed_jwt_required = userinfo_signed_jwt_required,
    id_token_required = FALSE,
    id_token_validation = FALSE,
    userinfo_id_token_match = FALSE,
    extra_auth_params = list(),
    extra_token_params = list(),
    extra_token_headers = character(),
    token_auth_style = "body",
    jwks_cache = cachem::cache_mem(max_age = 60),
    jwks_pins = character(),
    jwks_pin_mode = "any",
    id_token_allowed_algs = c("RS256", "ES256"),
    # Disable token_type enforcement in test helper; tested separately in test-token-type-policy.R
    allowed_token_types = character(),
    leeway = 60
  )
}

make_test_client <- function(
  use_pkce = TRUE,
  use_nonce = FALSE,
  userinfo_signed_jwt_required = FALSE,
  state_max_age = 600,
  state_payload_max_age = 300,
  scopes = NULL,
  resource = character(0),
  claims = NULL,
  claims_validation = "none",
  userinfo_jwt_required_time_claims = character(0),
  required_acr_values = character(0),
  response_mode = NULL,
  introspect = FALSE,
  introspect_elements = character(0)
) {
  prov <- make_test_provider(
    use_pkce = use_pkce,
    use_nonce = use_nonce,
    userinfo_signed_jwt_required = userinfo_signed_jwt_required
  )
  # Enforced UserInfo fixtures need the same fetch path as real clients.
  if (
    !identical(claims_validation, "none") &&
      claims_request_target_has_enforceable_requirements(claims, "userinfo")
  ) {
    prov@userinfo_url <- "https://example.com/userinfo"
    prov@userinfo_required <- TRUE
  }
  # For an effective OIDC provider, default to "openid" scope to silence the
  # auto-prepend warning in ensure_openid_scope().
  if (is.null(scopes)) {
    scopes <- if (shinyOAuth:::provider_uses_oidc(prov)) {
      "openid"
    } else {
      character(0)
    }
  }
  oauth_client(
    provider = prov,
    client_id = "abc",
    client_secret = "", # public client
    redirect_uri = "http://localhost:8100",
    scopes = scopes,
    resource = resource,
    claims = claims,
    response_mode = response_mode,
    claims_validation = claims_validation,
    userinfo_jwt_required_time_claims = userinfo_jwt_required_time_claims,
    required_acr_values = required_acr_values,
    state_store = cachem::cache_mem(max_age = state_max_age),
    state_payload_max_age = state_payload_max_age,
    state_entropy = 64,
    state_key = paste0(
      "0123456789abcdefghijklmnopqrstuvwxyz",
      "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    ),
    introspect = introspect,
    introspection_checks = introspect_elements
  )
}

#' Control completion of asynchronous login or refresh work
#'
#' Return the pending promise from a mocked dispatcher. Resolve or reject it
#' after changing the module state to exercise a particular ordering.
#'
#' @return An environment containing the promise and its resolve and reject
#'   functions.
#' @keywords internal
#' @noRd
make_deferred_promise <- function() {
  control <- new.env(parent = emptyenv())
  control[["promise"]] <- promises::promise(function(resolve, reject) {
    control[["resolve"]] <- resolve
    control[["reject"]] <- reject
  })
  control
}
