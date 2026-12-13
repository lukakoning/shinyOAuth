# 1 Prepare an authorization ---------------------------------------------------

#' Prepare an OAuth 2.0 authorization request and build its URL
#'
#' Prepare a login request and return the URL to open in the user's browser.
#' Use this when your application controls the browser redirect and callback
#' handling itself but needs shinyOAuth to construct the OAuth 2.0 authorization
#' request. Pair it with [handle_callback()] to complete the code flow.
#'
#' In a Shiny app using [oauth_module_server()], call `auth[["request_login"]]()`
#' to start login through the module, which manages both operations and the
#' reactive session state.
#'
#' The helper records one-time state and creates any required PKCE and nonce
#' values. Custom callers must preserve the browser binding and process the
#' returning callback themselves.
#' For an explicitly configured POST client, use [prepare_authorization_request()]
#' instead. This URL-only helper rejects POST before storing a transaction.
#'
#' @param client An [OAuthClient] object.
#' @param browser_token Browser-bound token used to tie the login attempt to the
#'   current browser session.
#' @param request_uri_publisher Optional function used when
#'   `request_object_mode = "request_uri"`. It must accept
#'   `request_object`, `request_handle_id`, `expires_at`, and `oauth_client`
#'   arguments and return an absolute HTTPS request-object URL that the
#'   provider can fetch. For OpenID Connect, an optional fragment must be the
#'   unpadded base64url SHA-256 digest of the published Request Object.
#' @return A length-1 string containing the authorization URL to send the user
#'   to. When PAR is used, the returned string also carries
#'   `shinyOAuth.par_request_uri`, `shinyOAuth.par_expires_in`, and
#'   `shinyOAuth.par_expires_at` attributes so callers can tell when the pushed
#'   authorization request should be regenerated.
#'
#' @example inst/examples/call_methods.R
#'
#' @param oauth_client Compatibility alias for `client`. Supply only one spelling.
#' @export
prepare_call <- function(
  client,
  browser_token,
  request_uri_publisher = NULL,
  oauth_client = NULL
) {
  oauth_client <- resolve_argument_alias(
    client,
    oauth_client,
    missing(client),
    missing(oauth_client),
    "client",
    "oauth_client"
  )
  start_authorization(oauth_client, browser_token, request_uri_publisher)
}

#' Start an authorization transaction
#'
#' Bind the login to its browser and generate one-time state. A Shiny session
#' can defer building the request to register state or hand work to a worker.
#'
#' @param oauth_client Client starting the login.
#' @param browser_token Browser binding for this transaction.
#' @param request_uri_publisher Optional publisher for a signed request.
#' @param .requested_max_age Optional override for the maximum age of the login.
#' @param .defer_build Return prepared state for registration or worker
#'   dispatch.
#' @param .transaction_context Optional owner and session information.
#' @param .smart_launch Optional SMART launch parameters.
#' @param .authorization_request Whether the caller can send a POST request.
#' @param .requested_scopes Optional scope limit for a replacement login.
#' @param .target_limits Optional per-resource limits.
#' @param .accepted_extra_scopes Extra permissions accepted during
#'   reauthorization.
#' @param .preflight Check the encoded state without saving it or contacting the
#'   provider.
#' @return A URL or POST request, prepared state for a deferred build, or
#'   invisible NULL for a preflight check.
#' @keywords internal
#' @noRd
start_authorization <- function(
  oauth_client,
  browser_token,
  request_uri_publisher = NULL,
  .requested_max_age = NULL,
  .defer_build = FALSE,
  .transaction_context = NULL,
  .smart_launch = NULL,
  .authorization_request = FALSE,
  .requested_scopes = NULL,
  .target_limits = NULL,
  .accepted_extra_scopes = NULL,
  .preflight = FALSE
) {
  # Verify input  --------------------------------------------------------------

  # Verify oauth_client
  S7::check_is_S7(oauth_client, OAuthClient)
  if (
    !isTRUE(.defer_build) &&
      !isTRUE(.authorization_request) &&
      identical(oauth_client@authorization_method, "POST")
  ) {
    err_config(
      "POST authorization requires prepare_authorization_request() or request_login(); prepare_call() returns a URL only"
    )
  }
  smart_prepare_launch(oauth_client, .transaction_context, .smart_launch)
  if (client_uses_smart(oauth_client) && !is.null(.requested_max_age)) {
    err_config("SMART remote freshness overrides are not supported")
  }
  transaction_context <- authorization_context_json(.transaction_context)

  # Verify browser_token
  if (is.null(browser_token) && isTRUE(allow_skip_browser_token())) {
    browser_token <- "__SKIPPED__"
  } else if (is.null(browser_token)) {
    err_invalid_state(
      "`browser_token` is NULL",
      context = list(phase = "prepare_call")
    )
  }
  validate_browser_token(browser_token)

  flow_trace_id <- gen_trace_id()
  if (!is.null(.target_limits)) {
    .target_limits <- token_target_reauthorization_limits(
      oauth_client,
      .target_limits
    )
  }
  effective_scopes <- effective_client_scopes(oauth_client)
  configured_scopes <- NULL
  if (!is.null(.requested_scopes)) {
    .requested_scopes <- authorization_scope_limit(
      oauth_client,
      .requested_scopes
    )
    configured_scopes <- effective_scopes
    effective_scopes <- .requested_scopes
  }
  # An empty retained grant is a bound, not permission to accept new defaults.
  empty_extra_scope_limit <- !is.null(.accepted_extra_scopes) &&
    !length(effective_scopes)
  .accepted_extra_scopes <- authorization_extra_scope_limit(
    oauth_client,
    .accepted_extra_scopes,
    effective_scopes
  )
  if (
    length(.accepted_extra_scopes) &&
      is.null(.requested_scopes) &&
      length(effective_scopes)
  ) {
    err_input("Extra scope evidence requires a reauthorization scope limit")
  }
  requested_max_age <- provider_auth_max_age(oauth_client@provider)
  if (!is.null(.requested_max_age)) {
    max_age_info <- inspect_auth_max_age(list(max_age = .requested_max_age))
    if (!is.null(max_age_info[["error"]])) {
      err_input(max_age_info[["error"]])
    }
    requested_max_age <- max_age_info[["value"]]
  }
  request_mode <- oauth_client@request_object_mode %||% "parameters"
  request_object_used <-
    is.character(request_mode) &&
    length(request_mode) == 1L &&
    !is.na(request_mode) &&
    request_mode %in% c("request", "request_uri")
  request_uri_used <-
    is.character(request_mode) &&
    length(request_mode) == 1L &&
    !is.na(request_mode) &&
    identical(request_mode, "request_uri")
  par_used <-
    is_valid_string(oauth_client@provider@par_url %||% NA_character_) &&
    !isTRUE(request_uri_used)
  with_trace_id(
    flow_trace_id,
    with_otel_span(
      "shinyOAuth.login.request",
      {
        login_span_headers <- otel_capture_context()

        # State, code_challenge & code_verifier, nonce -----------------------------

        # State is a random value that we send with the initial auth request
        # We expect to see it back later during the callback

        state <- random_urlsafe(n = oauth_client@state_entropy %||% 64)

        # Ensure state meets minimal criteria (minimal length, URL-safe)
        validate_state(state)

        # PKCE is a mechanism to ensure that the entity that initiates the
        #   authorization request is the same entity that completes the flow
        # We sent a code_challenge now, and later a code_verifier, to proof our
        #   identity during the token exchange step
        # This prevents code interception attacks

        pkce_code_challenge <- NULL
        pkce_code_verifier <- NULL
        pkce_method <- NULL
        if (isTRUE(oauth_client@provider@use_pkce)) {
          method <- oauth_client@provider@pkce_method %||% "S256"
          if (method == "S256") {
            pkce_code_verifier <- gen_code_verifier(64)
            sha256 <- openssl::sha256(charToRaw(pkce_code_verifier))
            # RFC 7636 requires base64url-encoded SHA-256 without padding
            pkce_code_challenge <- base64url_encode(sha256)
            pkce_method <- "S256"
          } else if (method == "plain") {
            pkce_code_verifier <- gen_code_verifier(64)
            pkce_code_challenge <- pkce_code_verifier
            pkce_method <- "plain"
          } else {
            err_pkce(paste0("Unsupported PKCE method: ", method))
          }
        }

        # Nonce is a random value that we sent with the initial auth request
        # We expect to see it back later in the OIDC ID token

        nonce <- NULL
        if (oauth_client@provider@use_nonce) {
          nonce <- random_urlsafe(n = 32)
        }

        # Create + seal authenticated payload ------------------------------------

        # We seal the payload using authenticated encryption for confidentiality and
        #   integrity via an authentication tag, preventing tampering.
        # We will include some details about the provider & client, to prevent
        #   possible mixups if multiple clients/providers are in use
        # We will include an issued_at timestamp, as extra protection against replay
        #   attacks (won't accept payloads older than some threshold)

        payload <- compact_list(list(
          state = state,
          client_id = oauth_client@client_id,
          redirect_uri = oauth_client@redirect_uri,
          scopes = effective_scopes,
          configured_scopes = configured_scopes,
          accepted_extra_scopes = if (
            length(.accepted_extra_scopes) || empty_extra_scope_limit
          ) {
            connection_data_encode(.accepted_extra_scopes)
          },
          target_limits = if (is.null(.target_limits)) {
            NULL
          } else {
            connection_data_encode(.target_limits)
          },
          max_age = requested_max_age,
          provider = oauth_client@provider |> provider_fingerprint(),
          client_policy = state_client_policy_fingerprint(oauth_client),
          transaction_context_digest = authorization_context_digest(
            transaction_context
          ),
          issued_at = as.numeric(Sys.time()),
          trace_id = flow_trace_id,
          otel_login_span_headers = login_span_headers
        )) |>
          state_encrypt_gcm(key = oauth_client@state_key)

        encrypted_state_payload <- payload
        if (identical(oauth_client@state_transport, "reference")) {
          payload <- state
        }

        # Apply both callback and envelope budgets before persisting the login
        # or sending a PAR/Request Object. The finalizer rechecks freshness.
        if (
          nchar(payload, type = "bytes") > oauth_callback_limits()[["state"]]
        ) {
          err_config(
            "Generated state exceeds shinyOAuth.callback_max_state_bytes; reduce login state or increase the callback limit within the state envelope limits.",
            context = list(phase = "prepare_call::state_size")
          )
        }
        state_decrypt_gcm(encrypted_state_payload, key = oauth_client@state_key)

        # Replacement preflight uses the exact state encoder and both size
        # policies, but creates no pending login and performs no provider work.
        if (isTRUE(.preflight)) {
          return(invisible(NULL))
        }

        # Store in state store -----------------------------------------------------

        # We will need these values later, when we get the callback
        # - Browser token is needed to identify the user/session
        #   We use it to check if browser initiating the flow is the same
        #   as the one completing it
        # - PKCE code verifier is needed to complete the PKCE proof (see above)
        # - Nonce is needed to validate the OIDC ID token (if applicable) (see above)
        # Note: write AFTER successful encryption so we don't leave stale entries if
        # encryption fails due to invalid/misconfigured state_key.
        # Note: 'cachem' requires lowercase letters/numbers in keys; derive a lowercase-hex
        # key from the high-entropy state to store associated values
        tryCatch(
          {
            oauth_client@state_store[["set"]](
              key = state_cache_key(state),
              value = state_store_seal(
                c(
                  list(
                    browser_token = browser_token,
                    pkce_code_verifier = pkce_code_verifier,
                    nonce = nonce
                  ),
                  if (identical(oauth_client@state_transport, "reference")) {
                    list(state_payload = encrypted_state_payload)
                  },
                  if (!is.null(transaction_context)) {
                    list(
                      transaction_context = transaction_context
                    )
                  }
                ),
                oauth_client,
                state
              )
            )
          },
          error = function(e) {
            # Surface cache backend failures as state errors with context
            err_invalid_state(
              sprintf(
                "Failed to persist state in state_store (%s)",
                class(e)[[1L]]
              ),
              context = list(phase = "prepare_call::state_store_set")
            )
          }
        )

        prepared <- list(
          trace_id = flow_trace_id,
          otel_headers = login_span_headers,
          state_key = state_cache_key(state),
          build_args = list(
            payload = payload,
            scopes = effective_scopes,
            pkce_code_challenge = pkce_code_challenge,
            pkce_method = pkce_method,
            nonce = nonce,
            requested_max_age = requested_max_age,
            request_handle_id = state_cache_key(state)
          ),
          audit_context = list(
            provider = oauth_client@provider@name %||% NA_character_,
            issuer = oauth_client@provider@issuer %||% NA_character_,
            client_id_digest = string_digest(oauth_client@client_id),
            state_digest = string_digest(state),
            browser_token_digest = string_digest(browser_token),
            pkce_method = pkce_method %||% NA_character_,
            par_used = isTRUE(par_used),
            request_object_used = isTRUE(request_object_used),
            request_uri_used = isTRUE(request_uri_used),
            nonce_present = isTRUE(oauth_client@provider@use_nonce),
            scopes_count = length(effective_scopes),
            redirect_uri = oauth_client@redirect_uri %||% NA_character_
          )
        )
        if (!is.null(.smart_launch)) {
          prepared[["build_args"]][[".smart_launch"]] <- .smart_launch
        }
        if (isTRUE(.defer_build)) {
          prepared
        } else {
          tryCatch(
            finish_prepared_authorization(
              build_prepared_authorization(oauth_client, prepared),
              oauth_client,
              prepared,
              request_uri_publisher
            ),
            error = function(e) {
              try(
                oauth_client@state_store[["remove"]](prepared[["state_key"]]),
                silent = TRUE
              )
              stop(e)
            }
          )
        }
      },
      attributes = otel_client_attributes(
        client = oauth_client,
        phase = "login.request",
        extra = list(
          oauth.used_pkce = isTRUE(oauth_client@provider@use_pkce),
          oauth.nonce_enabled = isTRUE(oauth_client@provider@use_nonce),
          oauth.scopes.requested = otel_scope_string(effective_scopes),
          oauth.scopes.requested_count = otel_scope_count(effective_scopes),
          oauth.claims.requested = otel_claims_requested(oauth_client@claims),
          oauth.claims.targets = otel_claim_targets(oauth_client@claims),
          oauth.claims.targets_count = otel_claim_target_count(
            oauth_client@claims
          ),
          oauth.required_acr_values = otel_required_acr_values(
            oauth_client@required_acr_values %||% character(0)
          ),
          oauth.required_acr_values_count = otel_count_items(
            oauth_client@required_acr_values %||% character(0)
          ),
          oauth.max_age.requested = otel_requested_max_age(
            oauth_client@provider,
            requested_max_age = requested_max_age
          ),
          oauth.request_object_used = isTRUE(request_object_used),
          oauth.request_uri_used = isTRUE(request_uri_used),
          oauth.extra_auth_params_count = otel_count_items(
            oauth_client@provider@extra_auth_params
          )
        )
      ),
      parent = NA
    )
  )
}


# 2 Handle a direct callback ---------------------------------------------------

#' Validate an OAuth 2.0 callback and retrieve tokens
#'
#' Check a returning login request and exchange the provider's temporary
#' authorization code for an [OAuthToken] (OAuth 2.0 Authorization Code flow).
#' Use this in a custom callback handler after starting authorization with
#' [prepare_call()]. It applies shinyOAuth's state, token, and configured
#' identity checks while your application manages the HTTP callback and stores
#' the returned token. [oauth_module_server()] handles these responsibilities
#' for Shiny sessions.
#'
#' @details
#' Pass the returned `code`, the callback's `state`, and the
#' browser token saved for this login. This helper accepts direct code/state
#' callbacks only. For signed responses using JWT Secured Authorization
#' Response Mode (JARM; `"jwt"`, `"query.jwt"`, or
#' `"form_post.jwt"`), use [oauth_module_server()] and, for POST responses,
#' [oauth_form_post_ui()]. There is no public JARM resume API.
#'
#' @param client An [OAuthClient] object.
#' @param code Authorization code received from the provider on a classic
#'   direct callback.
#' @param state Encrypted state payload returned by the provider on a classic
#'   direct callback, unchanged from the value sent by [prepare_call()].
#' @param browser_token Browser token present in the user's session. This is
#'   usually managed by [oauth_module_server()].
#' @param shiny_session Optional captured Shiny session details for audit events,
#'   normally supplied by the module.
#'
#' @param iss Optional RFC 9207 callback issuer (`iss`) from the authorization
#'   response. Pass this when one callback URL can receive responses from more
#'   than one authorization server. If `client@enforce_callback_issuer`
#'   is `TRUE`, this parameter is required and must match the configured
#'   provider issuer before any token exchange occurs.
#'
#'   This low-level API cannot verify which redirect URI received the response.
#'   Clients configured with `authorization_server_mode = "multi_redirect_uri"`
#'   must use [oauth_module_server()] instead.
#'
#' @return An [OAuthToken] object. If callback validation, token exchange, or
#'   token verification fails, the function raises an error.
#'
#' @example inst/examples/call_methods.R
#'
#' @param oauth_client Compatibility alias for `client`. Supply only one spelling.
#' @param payload Compatibility alias for `state`. Supply only one spelling.
#' @export
handle_callback <- function(
  client,
  code,
  state,
  browser_token,
  shiny_session = NULL,
  iss = NULL,
  oauth_client = NULL,
  payload = NULL
) {
  payload <- resolve_argument_alias(
    state,
    payload,
    missing(state),
    missing(payload),
    "state",
    "payload"
  )
  oauth_client <- resolve_argument_alias(
    client,
    oauth_client,
    missing(client),
    missing(oauth_client),
    "client",
    "oauth_client"
  )
  validate_direct_callback(oauth_client, code, payload, browser_token, iss)
  hint <- otel_callback_parent_hint(oauth_client, payload)
  with_callback_trace(oauth_client, hint, shiny_session, {
    enforce_callback_issuer(oauth_client = oauth_client, iss = iss)
    complete_authorization(
      oauth_client = oauth_client,
      code = code,
      payload = payload,
      browser_token = browser_token,
      trace_id_seeded = is_valid_string(hint[["trace_id"]] %||% NA_character_),
      shiny_session = shiny_session
    )
  })
}

#' Check the direct code and state transport
#'
#' Reject modes that require a signed response or a browser-visible redirect
#' URI. Limit the incoming fields before reading trace context.
#'
#' @param oauth_client Client handling the callback.
#' @param code Authorization code.
#' @param payload Encrypted state or a reference.
#' @param browser_token Browser binding from the session.
#' @param iss Optional issuer.
#' @return No return value.
#' @keywords internal
#' @noRd
validate_direct_callback <- function(
  oauth_client,
  code,
  payload,
  browser_token,
  iss
) {
  jarm_transport <- resolve_jarm_callback_transport(oauth_client)
  if (!is.null(jarm_transport)) {
    err_config(c(
      paste(
        "handle_callback() does not accept direct code/state callbacks for",
        "JARM clients."
      ),
      "i" = paste0(
        "Configured response_mode ",
        sQuote(jarm_transport[["mode"]]),
        " requires the callback JWT in the response parameter to be",
        " validated before code/state are processed."
      ),
      "i" = if (identical(jarm_transport[["transport"]], "form_post")) {
        paste(
          "Use oauth_form_post_ui() with oauth_module_server() so the",
          "validated form_post handle resumes through the internal",
          "prevalidated callback path."
        )
      } else {
        paste(
          "Use oauth_module_server() so the JARM response is validated",
          "before callback processing continues."
        )
      }
    ))
  }

  if (
    identical(
      oauth_client@authorization_server_mode,
      "multi_redirect_uri"
    )
  ) {
    err_config(c(
      "`handle_callback()` cannot verify the received redirect URI required by `multi_redirect_uri` mode.",
      "i" = "Use oauth_module_server(), which routes callbacks by the browser-visible canonical scheme, authority, and path."
    ))
  }

  validate_callback_fields(code, payload, browser_token)
  if (!is.null(iss)) {
    validate_untrusted_query_param(
      "iss",
      iss,
      max_bytes = oauth_callback_limits()[["iss"]]
    )
  }

  invisible(NULL)
}

#' Trace the code exchange for a direct callback
#'
#' Keep the span attached to the original login. A routed callback can already
#' have an enclosing span.
#'
#' @param oauth_client Client that initiated the login.
#' @param callback_hint Trace context from the callback state, or NULL if the
#'   caller owns the span.
#' @param shiny_session Optional session context.
#' @param expr Code exchange to trace.
#' @return The result of the code exchange.
#' @keywords internal
#' @noRd
with_callback_trace <- function(
  oauth_client,
  callback_hint,
  shiny_session,
  expr
) {
  if (is.null(callback_hint)) {
    return(force(expr))
  }
  async_attr <- isTRUE(tryCatch(
    shiny_session[["is_async"]],
    error = function(...) {
      NULL
    }
  )) ||
    isTRUE(get_async_session_context()[["is_async"]]) ||
    isTRUE(is_async_worker_context())

  with_trace_id(
    callback_hint[["trace_id"]] %||% NULL,
    with_otel_span(
      "shinyOAuth.callback",
      expr,
      attributes = otel_client_attributes(
        client = oauth_client,
        shiny_session = shiny_session,
        async = async_attr,
        phase = "callback",
        extra = list(
          oauth.introspect = isTRUE(oauth_client@introspect),
          oauth.introspect_elements = otel_introspect_elements(
            oauth_client@introspect_elements %||% character(0)
          ),
          oauth.introspect_elements_count = otel_count_items(
            oauth_client@introspect_elements %||% character(0)
          ),
          oauth.userinfo.required = isTRUE(
            oauth_client@provider@userinfo_required
          ),
          oauth.userinfo.id_token_match_required = isTRUE(
            oauth_client@provider@userinfo_id_token_match
          ),
          oauth.id_token.validation_enabled = isTRUE(
            oauth_client@provider@id_token_validation
          )
        )
      ),
      parent = if (!is.null(callback_hint[["parent"]])) {
        callback_hint[["parent"]]
      } else if (isTRUE(async_attr)) {
        NULL
      } else {
        NA
      }
    )
  )
}


# 3 Check the callback issuer --------------------------------------------------

#' Enforce the callback issuer
#'
#' Checks the callback `iss` value against the configured provider issuer when
#' issuer enforcement is enabled. Used by [handle_callback()] and
#' [oauth_module_server()] before any token exchange starts.
#'
#' @param oauth_client [OAuthClient] carrying the enforcement flag and provider
#'   issuer.
#' @param iss Optional `iss` value from the callback query.
#' @return Invisibly returns `iss` on success. Otherwise this function raises a
#'   typed error.
#' @keywords internal
#' @noRd
enforce_callback_issuer <- function(
  oauth_client,
  iss = NULL
) {
  S7::check_is_S7(oauth_client, class = OAuthClient)

  if (!(is.null(iss) || is_valid_string(iss))) {
    err_input("`iss` must be NULL or a non-empty string.")
  }

  should_enforce_callback_issuer <- isTRUE(
    oauth_client@enforce_callback_issuer
  )
  expected_issuer <- oauth_client@provider@issuer %||% NA_character_
  if (
    isTRUE(should_enforce_callback_issuer) &&
      !is_valid_string(expected_issuer)
  ) {
    provider_name <- oauth_client@provider@name %||% "(unnamed)"
    err_config(
      c(
        "`enforce_callback_issuer` = `TRUE` requires the provider to have a configured `issuer`.",
        "x" = paste0(
          "Provider `",
          provider_name,
          "` does not expose a stable issuer identifier."
        ),
        "i" = "Disable `enforce_callback_issuer` or use an issuer-configured OIDC/discovery provider."
      )
    )
  }

  if (isTRUE(should_enforce_callback_issuer) && is.null(iss)) {
    err_invalid_state(
      "Callback missing required iss parameter (RFC 9207)",
      context = list(
        callback_error = "issuer_missing",
        expected_issuer = expected_issuer
      )
    )
  }

  if (
    (isTRUE(should_enforce_callback_issuer) ||
      isTRUE(oauth_client@compare_callback_issuer)) &&
      !is.null(iss) &&
      is_valid_string(expected_issuer) &&
      !identical(iss, expected_issuer)
  ) {
    err_invalid_state(
      "Callback iss parameter does not match expected issuer (RFC 9207)",
      context = list(
        callback_error = "issuer_mismatch",
        expected_issuer = expected_issuer,
        callback_issuer = iss
      )
    )
  }

  invisible(iss)
}
