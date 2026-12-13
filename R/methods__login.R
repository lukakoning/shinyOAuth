# This file contains the functions that run the login and callback flow
# Used for building the browser redirect, processing the provider callback,
# exchanging the returned code for tokens, and validating identity data

# 1 Authorization request ------------------------------------------------------

## 1.1 Entry point -------------------------------------------------------------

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
  prepare_call_internal(oauth_client, browser_token, request_uri_publisher)
}

prepare_call_internal <- function(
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

## 1.2 Request construction helpers --------------------------------------------

#' Check whether a client requests specific ID token authentication contexts
#'
#' A specific claim reserves the acr_values hint even without an allowlist.
#' @param client OAuth client.
#' @return Whether the claim requests one or more values.
#' @keywords internal
#' @noRd
client_requests_specific_acr <- function(client) {
  acr <- extract_target_claims(client@claims, "id_token")[["acr"]]
  length(extract_requested_claim_values(acr)) > 0L
}

#' Check for a published Request Object that conflicts with required PAR
#'
#' A client-published request URI cannot be pushed to a PAR endpoint.
#' @param client OAuth client.
#' @return Whether the authorization request cannot be sent.
#' @keywords internal
#' @noRd
request_uri_par_conflict <- function(client) {
  identical(client@request_object_mode, "request_uri") &&
    isTRUE(client@provider@par_required)
}

#' Build authorization request parameters
#'
#' Creates the parameter set sent to the provider's authorization endpoint for
#' plain redirects, signed request objects, and PAR flows. Used by
#' `build_auth_url()` once state, scope, PKCE, and nonce inputs are ready.
#'
#' @param oauth_client [OAuthClient] configuration.
#' @param payload Sealed state payload sent as the `state` parameter.
#' @param scopes Requested scopes, defaulting to the client's effective scopes
#'   when omitted.
#' @param pkce_code_challenge PKCE challenge when PKCE is enabled.
#' @param pkce_method PKCE method when PKCE is enabled.
#' @param nonce OIDC nonce when the provider requires one.
#' @param requested_max_age Normalized OIDC maximum authentication age to send
#'   and bind into the authorization transaction.
#' @return A named list of authorization parameters with `NULL` entries
#'   removed.
#' @keywords internal
#' @noRd
build_authorization_params <- function(
  oauth_client,
  payload,
  scopes,
  pkce_code_challenge,
  pkce_method,
  nonce,
  requested_max_age = provider_auth_max_age(oauth_client@provider),
  .smart_launch = NULL
) {
  S7::check_is_S7(oauth_client, class = OAuthClient)

  if (!is_valid_string(payload)) {
    err_invalid_state(
      "build_authorization_params: 'payload' must be a valid string"
    )
  }

  if (isTRUE(oauth_client@provider@use_pkce)) {
    if (
      !is_valid_string(pkce_code_challenge) || !is_valid_string(pkce_method)
    ) {
      err_invalid_state(
        paste(
          "build_authorization_params: PKCE is enabled but",
          "'pkce_code_challenge' or 'pkce_method' is missing or invalid"
        )
      )
    }
  } else if (!is.null(pkce_code_challenge) || !is.null(pkce_method)) {
    err_invalid_state(
      paste(
        "build_authorization_params: PKCE is disabled but",
        "'pkce_code_challenge' or 'pkce_method' was provided"
      )
    )
  }

  if (isTRUE(oauth_client@provider@use_nonce)) {
    if (!is_valid_string(nonce)) {
      err_invalid_state(
        paste(
          "build_authorization_params: Nonce is enabled but",
          "'nonce' is missing or invalid"
        )
      )
    }
  } else if (!is.null(nonce)) {
    err_invalid_state(
      "build_authorization_params: Nonce is disabled but 'nonce' was provided"
    )
  }

  if (missing(scopes)) {
    scopes <- effective_client_scopes(oauth_client)
  }

  params <- list(
    response_type = "code",
    client_id = oauth_client@client_id,
    redirect_uri = oauth_client@redirect_uri,
    state = payload
  )

  if (client_has_dpop(oauth_client)) {
    params[["dpop_jkt"]] <- compute_jwk_thumbprint(
      dpop_public_jwk(resolve_dpop_private_key(oauth_client))
    )
  }

  if (isTRUE(oauth_client@provider@use_pkce)) {
    params[["code_challenge"]] <- pkce_code_challenge
    params[["code_challenge_method"]] <- pkce_method
  }
  if (isTRUE(oauth_client@provider@use_nonce)) {
    params[["nonce"]] <- nonce
  }

  scopes <- as_scope_tokens(scopes %||% NULL)
  if (length(scopes) > 0) {
    params[["scope"]] <- paste(
      token_target_authorization_parameters(oauth_client, scopes),
      collapse = " "
    )
  }
  if (
    token_targets_configured(oauth_client) &&
      identical(oauth_client@provider@token_target_mode, "rfc8707")
  ) {
    params[["resource"]] <- unique(vapply(
      oauth_client@token_targets,
      function(item) item[["resource"]],
      ""
    ))
  } else if (length(oauth_client@resource) > 0) {
    params[["resource"]] <- oauth_client@resource
  }

  if (
    client_uses_smart(oauth_client) && provider_uses_oidc(oauth_client@provider) &&
      "offline_access" %in% scopes &&
      !identical(oauth_client@smart[["offline_access_consent"]], "preauthorized")
  ) {
    params[["prompt"]] <- "consent"
  }

  # OIDC claims parameter (OIDC Core Section 5.5): JSON-encode claim lists while
  # preserving explicit null values used to request claims without parameters.
  if (!is.null(oauth_client@claims)) {
    params[["claims"]] <- claims_request_json(oauth_client@claims)
  }

  # OIDC Core allows acr_values as a voluntary hint to the provider.
  racr <- oauth_client@required_acr_values %||% character(0)
  specific_acr <- client_requests_specific_acr(oauth_client)
  if (length(racr) > 0 && !specific_acr) {
    params[["acr_values"]] <- paste(racr, collapse = " ")
  }

  response_mode_info <- resolve_oauth_client_response_mode(oauth_client)
  if (!is.null(response_mode_info[["error"]])) {
    err_config(response_mode_info[["error"]])
  }

  explicit_response_mode <- response_mode_info[["explicit_mode"]]
  extra <- response_mode_info[["extra_auth_params"]]

  # Send the same normalized max_age value that is sealed into state. This
  # avoids differences between accepted R input types and wire serialization.
  max_age_info <- inspect_auth_max_age(extra)
  if (!is.null(max_age_info[["error"]])) {
    err_config(max_age_info[["error"]])
  }
  if (length(max_age_info[["index"]]) == 1L) {
    names(extra)[[max_age_info[["index"]]]] <- "max_age"
    extra[[max_age_info[["index"]]]] <- max_age_info[["value"]]
  }
  if (!is.null(requested_max_age)) {
    requested_max_age_info <- inspect_auth_max_age(list(
      max_age = requested_max_age
    ))
    if (!is.null(requested_max_age_info[["error"]])) {
      err_config(requested_max_age_info[["error"]])
    }
    if (length(max_age_info[["index"]]) == 1L) {
      extra[[max_age_info[["index"]]]] <-
        requested_max_age_info[["value"]]
    } else {
      extra[["max_age"]] <- requested_max_age_info[["value"]]
    }
  }

  if (length(extra) > 0) {
    # Block overrides for security-critical parameters unless explicitly
    # unblocked. Allowing callers to replace these can break state binding,
    # redirect_uri validation, PKCE integrity, or PAR request indirection.
    default_blocked_params <- c(
      "state",
      "redirect_uri",
      "response_type",
      "client_id",
      "request_uri",
      "request",
      "scope",
      "nonce",
      "code_challenge",
      "code_challenge_method",
      "claims"
    )
    if (client_has_dpop(oauth_client)) {
      default_blocked_params <- c(default_blocked_params, "dpop_jkt")
    }
    if (length(racr) > 0 || specific_acr) {
      default_blocked_params <- c(default_blocked_params, "acr_values")
    }
    unblocked <- tolower(trimws(getOption(
      "shinyOAuth.unblock_auth_params",
      character()
    )))
    blocked_params <- union(
      immutable_oauth_params(),
      setdiff(default_blocked_params, unblocked)
    )

    conflicts <- intersect(tolower(trimws(names(extra))), blocked_params)
    if (length(conflicts) > 0) {
      err_config(c(
        paste0(
          "OAuthProvider.extra_auth_params must not override core OAuth parameters: ",
          paste(conflicts, collapse = ", ")
        ),
        "i" = "These parameters are managed internally to ensure OAuth security.",
        "i" = "Set scopes via oauth_client(..., scopes = ...) and redirect_uri via oauth_client(..., redirect_uri = ...).",
        "i" = "To unblock, set `options(shinyOAuth.unblock_auth_params = c(...))`"
      ))
    }
    params <- merge_oauth_extra_params(params, extra)
  }

  if (!is.null(explicit_response_mode)) {
    params[["response_mode"]] <- explicit_response_mode
  }

  # Drop NULLs before building query strings or form bodies.
  if (!is.null(.smart_launch)) {
    params[["launch"]] <- .smart_launch
  }
  compact_list(params)
}

#' Send a pushed authorization request
#'
#' Posts the prepared authorization parameters to the provider's PAR endpoint
#' and validates the returned `request_uri` payload. Used by `build_auth_url()`
#' when the provider requires or supports PAR.
#'
#' @param client [OAuthClient] used to resolve endpoints and client
#'   authentication.
#' @param params Prepared authorization parameters to POST.
#' @param shiny_session Optional Shiny session context for telemetry.
#' @return A list with `request_uri` and `expires_in`.
#' @keywords internal
#' @noRd
push_authorization_request <- function(client, params, shiny_session = NULL) {
  auth_client <- endpoint_auth_client(client, "par")
  endpoint <- resolve_provider_endpoint_url(
    client@provider,
    "par_endpoint",
    prefer_mtls = client_uses_mtls_endpoint(auth_client)
  ) %||%
    NA_character_
  if (!is_valid_string(endpoint)) {
    err_config(
      "Pushed authorization requests require provider@par_url"
    )
  }

  if ("request_uri" %in% tolower(trimws(names(params) %||% character(0)))) {
    err_config(
      "Pushed authorization request parameters must not include request_uri"
    )
  }

  with_otel_span(
    "shinyOAuth.login.par",
    {
      req <- httr2::request(endpoint)
      prepared <- apply_direct_client_auth(
        req = req,
        params = params,
        client = auth_client,
        context = "pushed_authorization_request"
      )
      req <- prepared[["req"]]
      params <- prepared[["params"]]
      req <- req_apply_authorization_server_mtls(req, auth_client)

      req <- add_req_defaults(req, client = client)
      req <- req_no_redirect(req)

      extra_headers <- as.list(auth_client@provider@extra_token_headers)
      if (length(extra_headers) > 0) {
        req <- do.call(httr2::req_headers, c(list(req), extra_headers))
      }

      req <- req_body_form_encoded(req, compact_list(params))
      req <- req_refresh_jwt_client_assertion_on_retry(
        req = req,
        params = params,
        client = auth_client,
        context = "pushed_authorization_request",
        body_mode = "encoded"
      )
      req <- httr2::req_method(req, "POST")

      request_started_at <- as.numeric(Sys.time())
      resp <- with_otel_span(
        "shinyOAuth.login.par.http",
        {
          # A successful PAR allocates a fresh, normally single-use
          # request_uri, so do not replay it after transport or transient HTTP
          # failures. req_with_dpop_retry() still performs the one bounded
          # replay required to answer a DPoP nonce challenge.
          resp <- req_with_dpop_retry(
            req,
            client,
            idempotent = FALSE,
            track_start = TRUE
          )
          otel_record_http_result(resp)
          resp
        },
        attributes = otel_http_attributes(
          method = "POST",
          url = endpoint,
          extra = c(
            list(oauth.phase = "login.par"),
            otel_mtls_endpoint_alias_attributes(
              provider = client@provider,
              endpoint = "par_endpoint",
              url = endpoint
            )
          )
        ),
        options = list(kind = "client"),
        mark_ok = FALSE
      )

      reject_redirect_response(resp, context = "pushed_authorization_request")
      if (httr2::resp_is_error(resp)) {
        err_http(
          "Pushed authorization request failed",
          resp,
          context = list(phase = "pushed_authorization_request")
        )
      }

      status <- httr2::resp_status(resp)
      if (!identical(as.integer(status), 201L)) {
        err_http(
          c(
            "x" = "Pushed authorization request response must use HTTP 201 Created",
            "i" = "RFC 9126 Section 2.2 requires status code 201 for successful PAR responses."
          ),
          resp,
          context = list(phase = "pushed_authorization_request")
        )
      }

      check_resp_body_size(resp, context = "pushed authorization request")
      content_type <- tolower(httr2::resp_header(resp, "content-type") %||% "")
      if (!grepl("^application/json(?:\\s*;|$)", content_type, perl = TRUE)) {
        err_parse(
          c(
            "x" = "Pushed authorization request response was not JSON",
            "i" = paste0("Content-Type: ", content_type %||% "")
          ),
          context = list(
            phase = "pushed_authorization_request",
            content_type = content_type
          )
        )
      }
      body_text <- httr2::resp_body_string(resp)
      out <- try_parse_token_response_json(body_text, resp = resp)
      if (!isTRUE(out[["ok"]])) {
        err_parse("Failed to parse pushed authorization request response")
      }
      if (!isTRUE(out[["is_object"]])) {
        err_parse(
          "Pushed authorization request response JSON must be a JSON object"
        )
      }
      out <- out[["value"]]

      request_uri <- out[["request_uri"]] %||% NULL
      expires_in <- out[["expires_in"]] %||% NULL

      if (!is_valid_string(request_uri)) {
        err_token(
          "Pushed authorization request response missing request_uri"
        )
      }
      if (
        !is_absolute_uri(request_uri) || grepl("#", request_uri, fixed = TRUE)
      ) {
        err_token(
          "Pushed authorization request response request_uri must be an absolute URI without a fragment"
        )
      }
      if (
        !is.numeric(expires_in) ||
          length(expires_in) != 1L ||
          !is.finite(expires_in) ||
          expires_in <= 0
      ) {
        err_token(
          "Pushed authorization request response missing valid expires_in"
        )
      }
      if (!isTRUE(expires_in == floor(expires_in))) {
        err_token(
          "Pushed authorization request response expires_in must be a positive integer"
        )
      }

      started_at <- attr(
        resp,
        "shinyOAuth.request_started_at",
        exact = TRUE
      ) %||%
        request_started_at
      if (as.numeric(Sys.time()) >= started_at + expires_in) {
        err_token(
          "Pushed authorization request URI expired before it could be used"
        )
      }
      structure(
        list(request_uri = request_uri, expires_in = expires_in),
        shinyOAuth.par_started_at = started_at
      )
    },
    attributes = otel_client_attributes(
      client = client,
      shiny_session = shiny_session,
      phase = "login.par",
      extra = list(
        oauth.client_auth_style = otel_client_auth_style(auth_client),
        oauth.extra_auth_params_count = otel_count_items(
          client@provider@extra_auth_params
        ),
        oauth.extra_token_headers_count = otel_count_items(
          auth_client@provider@extra_token_headers
        )
      )
    )
  )
}

#' Attach PAR metadata to a browser authorization URL
#'
#' Preserves the PAR response lifetime alongside the returned redirect URL so
#' manual callers can regenerate stale request URIs before sending the browser.
#' Used by `build_auth_url()` after a successful pushed authorization request.
#'
#' @param auth_url Length-1 authorization URL string.
#' @param par_resp List returned by `push_authorization_request()`.
#' @param issued_at Conservative request start time in seconds since the Unix
#'   epoch. Defaults to the successful PAR attempt's recorded start time.
#' @return `auth_url`, with PAR metadata attributes attached when possible.
#' @keywords internal
#' @noRd
attach_par_auth_url_metadata <- function(
  auth_url,
  par_resp,
  issued_at = attr(par_resp, "shinyOAuth.par_started_at", exact = TRUE)
) {
  if (
    (!is_valid_string(auth_url) && !is.list(auth_url)) || !is.list(par_resp)
  ) {
    return(auth_url)
  }

  request_uri <- par_resp[["request_uri"]] %||% NULL
  expires_in <- par_resp[["expires_in"]] %||% NULL

  if (!is_valid_string(request_uri)) {
    return(auth_url)
  }
  if (
    !is.numeric(expires_in) ||
      length(expires_in) != 1L ||
      !is.finite(expires_in) ||
      expires_in <= 0
  ) {
    return(auth_url)
  }

  expires_in <- as.numeric(expires_in)
  issued_at_num <- suppressWarnings(as.numeric(issued_at))
  expires_at <- if (length(issued_at_num) == 1L && is.finite(issued_at_num)) {
    structure(
      issued_at_num + as.numeric(expires_in),
      class = c("POSIXct", "POSIXt"),
      tzone = "UTC"
    )
  } else {
    NULL
  }
  if (!is.null(expires_at) && Sys.time() >= expires_at) {
    err_token(
      "Pushed authorization request URI expired before it could be used"
    )
  }

  structure(
    auth_url,
    `shinyOAuth.par_request_uri` = request_uri,
    `shinyOAuth.par_expires_in` = expires_in,
    `shinyOAuth.par_expires_at` = expires_at
  )
}

#' Build the browser authorization URL
#'
#' Chooses between plain query parameters, by-value Request Objects,
#' caller-managed `request_uri` values, and PAR, then returns the final browser
#' redirect URL for the login step. Used by
#' [prepare_call()] and module login helpers before the browser is redirected.
#'
#' @param oauth_client [OAuthClient] configuration.
#' @param payload Sealed state payload.
#' @param scopes Requested scopes.
#' @param pkce_code_challenge PKCE challenge when PKCE is enabled.
#' @param pkce_method PKCE method when PKCE is enabled.
#' @param nonce OIDC nonce when required.
#' @param requested_max_age Normalized OIDC maximum authentication age to send
#'   in the authorization request.
#' @param request_uri_publisher Optional function used to publish Request
#'   Objects when `request_object_mode = "request_uri"`.
#' @param request_handle_id Optional stable handle identifier for
#'   `request_uri_publisher` implementations.
#' @return A length-1 authorization URL string. When PAR is used, the string
#'   also carries `shinyOAuth.par_request_uri`,
#'   `shinyOAuth.par_expires_in`, and `shinyOAuth.par_expires_at`
#'   attributes.
#' @keywords internal
#' @noRd
build_auth_url <- function(
  oauth_client,
  payload,
  scopes,
  pkce_code_challenge,
  pkce_method,
  nonce,
  requested_max_age = provider_auth_max_age(oauth_client@provider),
  request_uri_publisher = NULL,
  request_handle_id = NULL,
  .request_object = NULL,
  .request_object_expires_at = NULL,
  .defer_publication = FALSE,
  .smart_launch = NULL
) {
  # Keep request composition (PAR/JAR included) identical for both browser
  # methods. Only the final serialization changes.
  authorization_url_append <- function(url, params) {
    result <- authorization_front_channel(oauth_client, url, params)
    if (request_object_used) {
      attr(result, "shinyOAuth.request_expires_at") <- request_expires_at
    }
    result
  }
  warn_if_request_uri_is_long <- function(request_uri) {
    request_uri_len <- nchar(enc2utf8(request_uri), type = "bytes")

    if (!isTRUE(request_uri_len > 512L)) {
      return(invisible(NULL))
    }

    warn_pkg(
      "request_uri exceeds RFC 9101 guidance",
      c(
        "!" = paste0(
          "The published `request_uri` is ",
          request_uri_len,
          " bytes long."
        ),
        "i" = paste(
          "RFC 9101 Section 5.2 recommends keeping request_uri values at or",
          "below 512 ASCII characters for interoperability."
        )
      ),
      .frequency = "once",
      .frequency_id = "shinyOAuth_request_uri_over_512"
    )

    invisible(NULL)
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
  if (request_uri_par_conflict(oauth_client)) {
    err_config(
      paste(
        "build_auth_url: request_object_mode = 'request_uri' cannot",
        "be used when the provider requires PAR"
      )
    )
  }
  par_used <-
    is_valid_string(oauth_client@provider@par_url %||% NA_character_) &&
    !isTRUE(request_uri_used)

  params <- build_authorization_params(
    oauth_client = oauth_client,
    payload = payload,
    scopes = scopes,
    pkce_code_challenge = pkce_code_challenge,
    pkce_method = pkce_method,
    nonce = nonce,
    requested_max_age = requested_max_age,
    .smart_launch = .smart_launch
  )
  # Validate known inner values before signing, publishing or sending PAR.
  # Final outer composition also validates request/request_uri once available.
  query_problem <- authorization_query_resolution(
    oauth_client@provider@auth_url,
    params,
    require_managed = TRUE
  )[["problem"]]
  if (!is.null(query_problem)) {
    err_config(query_problem)
  }
  front_channel_mode <-
    oauth_client@provider@authorization_request_front_channel_mode %||% "compat"
  oidc_outer_params_required <-
    provider_uses_oidc(oauth_client@provider) &&
    (isTRUE(request_uri_used) ||
      (isTRUE(request_object_used) && !isTRUE(par_used)))
  if (
    identical(front_channel_mode, "minimal") &&
      isTRUE(oidc_outer_params_required)
  ) {
    err_config(
      paste(
        "build_auth_url: OpenID Connect request and caller-managed request_uri transports require",
        "authorization_request_front_channel_mode = 'compat';",
        "use PAR if you need a minimal browser URL"
      )
    )
  }
  front_channel_params <- if (
    identical(front_channel_mode, "compat") &&
      provider_uses_oidc(oauth_client@provider)
  ) {
    compact_list(list(
      client_id = oauth_client@client_id,
      response_type = params[["response_type"]] %||% NULL,
      scope = params[["scope"]] %||% NULL
    ))
  } else {
    list(client_id = oauth_client@client_id)
  }

  if (isTRUE(request_object_used)) {
    issued_at <- floor(as.numeric(Sys.time()))
    request_expires_at <- .request_object_expires_at %||%
      as.POSIXct(
        issued_at + oauth_client@request_object_ttl,
        origin = "1970-01-01"
      )
    request_object <- .request_object %||%
      build_authorization_request_object(oauth_client, params, issued_at)
    if (Sys.time() >= request_expires_at) {
      err_invalid_state("Prepared Request Object expired")
    }

    if (isTRUE(request_uri_used)) {
      if (isTRUE(.defer_publication)) {
        return(list(
          request_object = request_object,
          expires_at = request_expires_at
        ))
      }
      if (!is.function(request_uri_publisher)) {
        err_config(
          paste(
            "build_auth_url: request_object_mode = 'request_uri'",
            "requires a request_uri_publisher"
          )
        )
      }

      request_uri <- tryCatch(
        {
          request_uri_publisher(
            request_object = request_object,
            request_handle_id = request_handle_id,
            expires_at = request_expires_at,
            oauth_client = oauth_client
          )
        },
        error = function(e) {
          err_config(c(
            "x" = "Failed to publish request_uri authorization request",
            "i" = conditionMessage(e)
          ))
        }
      )

      if (!is_valid_string(request_uri)) {
        err_config(
          "build_auth_url: request_uri_publisher must return a non-empty absolute URL"
        )
      }

      parsed_request_uri <- try(httr2::url_parse(request_uri), silent = TRUE)
      if (
        inherits(parsed_request_uri, "try-error") ||
          !nzchar(parsed_request_uri[["scheme"]] %||% "") ||
          !nzchar(parsed_request_uri[["hostname"]] %||% "")
      ) {
        err_config(
          "build_auth_url: request_uri_publisher must return a non-empty absolute URL"
        )
      }

      endpoint <- request_uri
      if (
        provider_uses_oidc(oauth_client@provider) &&
          has_uri_fragment(request_uri)
      ) {
        endpoint <- sub("#.*$", "", request_uri)
        digest <- base64url_encode(openssl::sha256(charToRaw(request_object)))
        if (!identical(request_uri, paste0(endpoint, "#", digest))) {
          err_config(
            "Published request_uri fragment does not match the Request Object digest"
          )
        }
      }
      validate_endpoint(
        endpoint,
        getOption("shinyOAuth.allowed_hosts", default = NULL)
      )
      require_https_request_uri(
        endpoint,
        subject = "request_uri_publisher() result"
      )
      warn_if_request_uri_is_long(request_uri)

      return(authorization_url_append(
        oauth_client@provider@auth_url,
        c(
          front_channel_params,
          list(request_uri = request_uri)
        )
      ))
    }

    if (isTRUE(par_used)) {
      par_started_at <- as.numeric(Sys.time())
      par_resp <- push_authorization_request(
        client = oauth_client,
        params = list(
          client_id = oauth_client@client_id,
          request = request_object
        )
      )

      if (!is_valid_string(par_resp[["request_uri"]])) {
        err_config("build_auth_url: PAR response missing valid request_uri")
      }
      warn_if_request_uri_is_long(par_resp[["request_uri"]])

      auth_url <- authorization_url_append(
        oauth_client@provider@auth_url,
        c(
          front_channel_params,
          list(request_uri = par_resp[["request_uri"]])
        )
      )

      return(attach_par_auth_url_metadata(
        auth_url,
        par_resp,
        issued_at = attr(
          par_resp,
          "shinyOAuth.par_started_at",
          exact = TRUE
        ) %||%
          par_started_at
      ))
    }

    return(authorization_url_append(
      oauth_client@provider@auth_url,
      c(
        front_channel_params,
        list(request = request_object)
      )
    ))
  }

  # Request Objects above carry a JSON number. Plain OAuth fields need
  # decimal seconds, independent of R's scipen and OutDec settings.
  if (!is.null(params[["max_age"]])) {
    params[["max_age"]] <- format(
      params[["max_age"]],
      scientific = FALSE,
      trim = TRUE,
      decimal.mark = ".",
      digits = 15
    )
  }
  if (isTRUE(par_used)) {
    par_started_at <- as.numeric(Sys.time())
    par_resp <- push_authorization_request(
      client = oauth_client,
      params = params
    )

    if (!is_valid_string(par_resp[["request_uri"]])) {
      err_config("build_auth_url: PAR response missing valid request_uri")
    }

    auth_url <- authorization_url_append(
      oauth_client@provider@auth_url,
      c(
        front_channel_params,
        list(request_uri = par_resp[["request_uri"]])
      )
    )

    return(attach_par_auth_url_metadata(
      auth_url,
      par_resp,
      issued_at = attr(par_resp, "shinyOAuth.par_started_at", exact = TRUE) %||%
        par_started_at
    ))
  }

  authorization_url_append(oauth_client@provider@auth_url, params)
}

#' Recover callback parent tracing context
#'
#' Attempts to recover tracing metadata from the sealed login state so callback
#' spans can attach to the original login request. Used by [handle_callback()]
#' and [oauth_module_server()] when callback work resumes later in the flow.
#'
#' @param oauth_client [OAuthClient] used to validate and decrypt state.
#' @param encrypted_payload Encrypted callback state string.
#' @return A list with `trace_id` and `parent` entries.
#' @keywords internal
#' @noRd
otel_callback_parent_hint <- function(oauth_client, encrypted_payload) {
  S7::check_is_S7(oauth_client, class = OAuthClient)

  if (!otel_tracing_enabled()) {
    return(list(trace_id = NULL, parent = NULL))
  }

  if (!is_valid_string(encrypted_payload)) {
    return(list(trace_id = NULL, parent = NULL))
  }

  payload_ok <- tryCatch(
    {
      validate_untrusted_query_param(
        "state",
        encrypted_payload,
        max_bytes = oauth_callback_limits()[["state"]]
      )
      TRUE
    },
    error = function(...) FALSE
  )
  if (!isTRUE(payload_ok)) {
    return(list(trace_id = NULL, parent = NULL))
  }

  payload <- tryCatch(
    {
      pld <- if (identical(oauth_client@state_transport, "reference")) {
        state_payload_decrypt_validate(oauth_client, encrypted_payload)
      } else {
        state_decrypt_gcm(encrypted_payload, key = oauth_client@state_key)
      }
      payload_verify_issued_at(oauth_client, pld)
      if (
        !is_valid_string(pld[["client_id"]] %||% NULL) ||
          !identical(
            pld[["client_id"]],
            oauth_client@client_id
          )
      ) {
        NULL
      } else if (
        !is_valid_string(pld[["redirect_uri"]] %||% NULL) ||
          !identical(
            pld[["redirect_uri"]],
            oauth_client@redirect_uri
          )
      ) {
        NULL
      } else {
        pld
      }
    },
    error = function(...) NULL
  )
  if (is.null(payload)) {
    return(list(trace_id = NULL, parent = NULL))
  }

  list(
    trace_id = payload[["trace_id"]] %||% NULL,
    parent = otel_span_context_from_headers(
      payload[["otel_login_span_headers"]] %||% NULL
    )
  )
}


# 2 Callback handling ----------------------------------------------------------

## 2.1 Entry point -------------------------------------------------------------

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
  handle_direct_callback(
    oauth_client,
    code,
    payload,
    browser_token,
    shiny_session,
    iss
  )
}

#' Validate a direct callback and notify its owner after state consumption
#' @param oauth_client Client handling the callback.
#' @param code Authorization code.
#' @param payload Encrypted state.
#' @param browser_token Secret identifying the initiating browser.
#' @param shiny_session Optional audit context.
#' @param iss Authorization server issuer, if supplied.
#' @param on_state_validated Optional function called with the verified payload.
#' @return An OAuthToken for the completed login.
#' @keywords internal
#' @noRd
handle_direct_callback <- function(
  oauth_client,
  code,
  payload,
  browser_token,
  shiny_session = NULL,
  iss = NULL,
  on_state_validated = NULL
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

  validate_untrusted_query_param(
    "code",
    code,
    max_bytes = oauth_callback_limits()[["code"]]
  )
  validate_untrusted_query_param(
    "state",
    payload,
    max_bytes = oauth_callback_limits()[["state"]]
  )
  validate_untrusted_query_param(
    "browser_token",
    browser_token,
    max_bytes = oauth_callback_limits()[["browser_token"]]
  )
  if (!is.null(iss)) {
    validate_untrusted_query_param(
      "iss",
      iss,
      max_bytes = oauth_callback_limits()[["iss"]]
    )
  }

  callback_hint <- otel_callback_parent_hint(oauth_client, payload)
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
      {
        enforce_callback_issuer(
          oauth_client = oauth_client,
          iss = iss
        )
        handle_callback_internal(
          oauth_client = oauth_client,
          code = code,
          payload = payload,
          browser_token = browser_token,
          decrypted_payload = NULL,
          state_store_values = NULL,
          trace_id_seeded = is_valid_string(
            callback_hint[["trace_id"]] %||% NA_character_
          ),
          shiny_session = shiny_session,
          .on_state_validated = on_state_validated
        )
      },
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

#' Finish callback processing from validated inputs
#'
#' Completes callback handling once callback values are available, optionally
#' reusing pre-decrypted state and already-consumed state-store values from the
#' main thread. Used by [handle_callback()] directly and by async module flows
#' after the main process has already consumed state.
#'
#' @param oauth_client [OAuthClient] configuration.
#' @param code Authorization code returned by the provider.
#' @param payload Encrypted state payload returned by the provider.
#' @param browser_token Browser-bound session token that must match stored
#'   state.
#' @param decrypted_payload Optional pre-decrypted state payload.
#' @param state_store_values Optional pre-fetched state-store record.
#' @param trace_id_seeded Whether the surrounding callback span already started
#'   with the recovered shinyOAuth trace id.
#' @param shiny_session Optional Shiny session context.
#' @param .transaction_context Internal context already checked by the manager
#'   against the intended owner and session generation.
#' @return An [OAuthToken] object on success. Otherwise this function raises a
#'   typed error.
#' @keywords internal
#' @noRd
handle_callback_internal <- function(
  oauth_client,
  code,
  payload,
  browser_token,
  decrypted_payload = NULL,
  state_store_values = NULL,
  trace_id_seeded = FALSE,
  shiny_session = NULL,
  .transaction_context = NULL,
  .on_state_validated = NULL
) {
  # Type checks ----------------------------------------------------------------

  S7::check_is_S7(oauth_client, class = OAuthClient)

  # Read introspection settings from client (already validated by OAuthClient)
  introspect <- isTRUE(oauth_client@introspect)

  # Validate required callback params without leaking raw assertion messages
  if (!is_valid_string(code)) {
    err_invalid_state("Callback missing authorization code")
  }
  if (!is_valid_string(payload)) {
    err_invalid_state("Callback missing state payload")
  }
  # (Browser token gets validated below)

  # Defensive: avoid hashing/storing arbitrarily large query-derived inputs.
  # This duplicates the check in oauth_module_server's .process_query() by
  # design, so that direct callers of handle_callback() are also protected.
  validate_untrusted_query_param(
    "code",
    code,
    max_bytes = oauth_callback_limits()[["code"]]
  )
  validate_untrusted_query_param(
    "state",
    payload,
    max_bytes = oauth_callback_limits()[["state"]]
  )
  # Browser token is not query-derived in the module, but handle_callback() is
  # exported and may be called directly with attacker-controlled inputs.
  # Cap it before any hashing/auditing to avoid a DoS footgun.
  validate_untrusted_query_param(
    "browser_token",
    browser_token,
    max_bytes = oauth_callback_limits()[["browser_token"]]
  )

  # Decrypt & verify payload ---------------------------------------------------

  # Allow callers to provide a pre-decrypted/validated payload to support
  # async flows that prefetch state on the main thread.
  if (!is.null(decrypted_payload)) {
    payload <- state_payload_revalidate(
      oauth_client,
      decrypted_payload,
      shiny_session = shiny_session,
      audit_success = FALSE
    )
  } else {
    payload <- with_otel_span(
      "shinyOAuth.callback.validate",
      {
        # Payload-validation failures are audited inside
        # state_payload_decrypt_validate(); success is emitted only after the
        # browser token and single-use state checks succeed.
        payload <- state_payload_decrypt_validate(
          oauth_client,
          payload,
          shiny_session = shiny_session,
          audit_success = FALSE
        )
        if (!isTRUE(trace_id_seeded)) {
          otel_set_span_attributes(
            attributes = list(
              shinyoauth.trace_id = payload[["trace_id"]] %||%
                NULL
            )
          )
        }
        payload
      },
      attributes = otel_client_attributes(
        client = oauth_client,
        shiny_session = shiny_session,
        phase = "callback.state_payload"
      )
    )
  }

  with_trace_id(
    payload[["trace_id"]] %||% NULL,
    {
      if (is.null(decrypted_payload) && !isTRUE(trace_id_seeded)) {
        otel_set_span_attributes(
          attributes = list(
            shinyoauth.trace_id = payload[["trace_id"]] %||%
              NULL
          )
        )
      }

      # Audit: callback received
      try(
        {
          audit_event(
            "callback_received",
            context = list(
              provider = oauth_client@provider@name %||% NA_character_,
              issuer = oauth_client@provider@issuer %||% NA_character_,
              client_id_digest = string_digest(oauth_client@client_id),
              code_digest = string_digest(code),
              state_digest = string_digest(
                payload[["state"]] %||% payload
              ),
              browser_token_digest = string_digest(browser_token)
            ),
            shiny_session = shiny_session
          )
        },
        silent = TRUE
      )

      # Retrieve state_info from state store ---------------------------------------
      # State is the key; value is a list with browser_token, pkce_code_verifier, nonce
      state_store_preconsumed <- !is.null(state_store_values)
      if (is.null(state_store_values)) {
        state_store_values <- with_otel_span(
          "shinyOAuth.callback.validate",
          {
            state_store_get(
              oauth_client,
              payload[["state"]],
              shiny_session = shiny_session
            )
          },
          attributes = otel_client_attributes(
            client = oauth_client,
            shiny_session = shiny_session,
            phase = "callback.state_store_lookup"
          )
        )
      }

      state_reference_verify_record(oauth_client, payload, state_store_values)
      state_record_verify_authorization_context(
        state_store_values,
        payload[["transaction_context_digest"]]
      )
      if (
        !identical(
          state_store_values[["transaction_context"]],
          .transaction_context
        )
      ) {
        err_invalid_state(
          "Managed authorization requires its verified transaction context"
        )
      }

      # Verify browser token -------------------------------------------------------

      # Verify browser_token matches
      tryCatch(
        with_otel_span(
          "shinyOAuth.callback.validate",
          {
            # First validate the format of the provided browser_token. If validation
            # fails, reclassify to a state error so downstream handling/auditing
            # consistently treats it as a state mismatch rather than PKCE.
            tryCatch(
              validate_browser_token(browser_token),
              error = function(e) {
                err_invalid_state(
                  "Invalid browser token",
                  context = list(
                    original_error_class = paste(class(e), collapse = ", ")
                  )
                )
              }
            )

            # Then verify the browser_token matches what was stored for this state.
            # Use a timing-safe comparison to avoid leaking information via
            # early-exit string comparisons.
            if (
              !constant_time_compare(
                state_store_values[["browser_token"]],
                browser_token
              )
            ) {
              err_invalid_state("Browser token mismatch")
            }
          },
          attributes = otel_client_attributes(
            client = oauth_client,
            shiny_session = shiny_session,
            phase = "callback.browser_token_validation"
          )
        ),
        error = function(e) {
          try(
            audit_event(
              "callback_validation_failed",
              context = list(
                provider = oauth_client@provider@name %||% NA_character_,
                issuer = oauth_client@provider@issuer %||% NA_character_,
                client_id_digest = string_digest(oauth_client@client_id),
                state_digest = string_digest(
                  payload[["state"]] %||% NA_character_
                ),
                browser_token_digest = string_digest(browser_token),
                error_class = paste(class(e), collapse = ", "),
                phase = "browser_token_validation"
              ),
              shiny_session = shiny_session
            ),
            silent = TRUE
          )
          rethrow_with_context(e)
        }
      )

      if (!isTRUE(state_store_preconsumed)) {
        state_store_values <- with_otel_span(
          "shinyOAuth.callback.validate",
          {
            # Centralized auditing for state store consumption occurs in
            # state_store_get_remove().
            state_store_consume_checked(
              oauth_client,
              payload[["state"]],
              expected_record = state_store_values,
              shiny_session = shiny_session,
              .transaction_context = .transaction_context,
              .transaction_context_digest = payload[[
                "transaction_context_digest"
              ]],
              .state_payload = payload
            )
          },
          attributes = otel_client_attributes(
            client = oauth_client,
            shiny_session = shiny_session,
            phase = "callback.state_store_consume"
          )
        )
      }
      audit_callback_validation_success(oauth_client, payload, shiny_session)
      if (!is.null(.on_state_validated)) {
        .on_state_validated(payload)
      }

      # Swap code for token --------------------------------------------------------

      # Now we can call the token endpoint to swap the code for token(s)

      # Verify PKCE code verifier is present if needed
      code_verifier <- state_store_values[["pkce_code_verifier"]]
      tryCatch(
        with_otel_span(
          "shinyOAuth.callback.validate",
          {
            # validate_code_verifier() throws on invalid input; no return value check
            # needed since the function either succeeds or aborts.
            if (isTRUE(oauth_client@provider@use_pkce)) {
              validate_code_verifier(code_verifier)
            }
          },
          attributes = otel_client_attributes(
            client = oauth_client,
            shiny_session = shiny_session,
            phase = "callback.pkce_verifier_validation"
          )
        ),
        error = function(e) {
          try(
            audit_event(
              "callback_validation_failed",
              context = list(
                provider = oauth_client@provider@name %||% NA_character_,
                issuer = oauth_client@provider@issuer %||% NA_character_,
                client_id_digest = string_digest(oauth_client@client_id),
                state_digest = string_digest(
                  payload[["state"]] %||% NA_character_
                ),
                error_class = paste(class(e), collapse = ", "),
                phase = "pkce_verifier_validation"
              ),
              shiny_session = shiny_session
            ),
            silent = TRUE
          )
          rethrow_with_context(e)
        }
      )

      target_request <- token_target_request(
        oauth_client,
        limits = if (is.null(payload[["target_limits"]])) {
          NULL
        } else {
          connection_data_decode(payload[["target_limits"]])
        }
      )
      # Perform token exchange
      token_request_started_at <- as.numeric(Sys.time())
      token_set <- tryCatch(
        {
          exchange_args <- list(
            client = oauth_client,
            code = code,
            code_verifier = code_verifier,
            shiny_session = shiny_session
          )
          if (!is.null(target_request)) {
            exchange_args[["target_request"]] <- target_request
          }
          ts <- do.call(
            call_with_optional_shiny_session,
            c(list(swap_code_for_token_set), exchange_args)
          )
          ts <- token_target_response(oauth_client, ts, target_request)
          try(
            audit_event(
              "token_exchange",
              context = list(
                provider = oauth_client@provider@name %||% NA_character_,
                issuer = oauth_client@provider@issuer %||% NA_character_,
                client_id_digest = string_digest(oauth_client@client_id),
                code_digest = string_digest(code),
                used_pkce = isTRUE(oauth_client@provider@use_pkce),
                received_id_token = isTRUE(is_valid_string(
                  ts[["id_token"]] %||% NA_character_
                )),
                received_refresh_token = isTRUE(is_valid_string(
                  ts[["refresh_token"]] %||% NA_character_
                )),
                expires_in_synthesized = !(is.numeric(ts[[
                  "expires_in",
                  exact = TRUE
                ]]) &&
                  is.finite(ts[["expires_in"]]))
              ),
              shiny_session = shiny_session
            ),
            silent = TRUE
          )
          ts
        },
        error = function(e) {
          try(
            audit_event(
              "token_exchange_error",
              context = list(
                provider = oauth_client@provider@name %||% NA_character_,
                issuer = oauth_client@provider@issuer %||% NA_character_,
                client_id_digest = string_digest(oauth_client@client_id),
                code_digest = string_digest(code),
                error_class = paste(class(e), collapse = ", ")
              ),
              shiny_session = shiny_session
            ),
            silent = TRUE
          )
          rethrow_with_context(e)
        }
      )

      # Note that token_set is a named list with various fields; may include:
      # - access_token
      # - token_type
      # - expires_in
      # - refresh_token
      # - scope
      # - id_token
      # - ... plus any extra fields returned by the provider

      # Capture provider parameters before verify_token_set() adds internal
      # metadata. Only the accepted token is returned to the caller below.
      extra_fields <- token_response_extra_fields(token_set)

      # Validate token_type immediately after token exchange, before any userinfo
      # call. This prevents sending an inappropriate Bearer token to the provider
      # when a non-Bearer token_type (e.g., DPoP) is returned.
      token_set <- apply_missing_token_type_policy(oauth_client, token_set)
      verify_token_type_allowlist(oauth_client, token_set)

      # Verify token ---------------------------------------------------------------
      #
      # Validate ID token signature/claims (including nonce) BEFORE fetching
      # userinfo. This ensures cryptographic validation occurs before making
      # external calls or exposing PII via userinfo endpoint.

      # Verify nonce is present if needed
      nonce <- state_store_values[["nonce"]]
      tryCatch(
        with_otel_span(
          "shinyOAuth.callback.validate",
          {
            # validate_oidc_nonce() throws on invalid input; no return value check
            # needed since the function either succeeds or aborts.
            if (oauth_client@provider@use_nonce) {
              validate_oidc_nonce(nonce)
            }
          },
          attributes = otel_client_attributes(
            client = oauth_client,
            shiny_session = shiny_session,
            phase = "callback.nonce_validation"
          )
        ),
        error = function(e) {
          try(
            audit_event(
              "callback_validation_failed",
              context = list(
                provider = oauth_client@provider@name %||% NA_character_,
                issuer = oauth_client@provider@issuer %||% NA_character_,
                client_id_digest = string_digest(oauth_client@client_id),
                state_digest = string_digest(
                  payload[["state"]] %||% NA_character_
                ),
                error_class = paste(class(e), collapse = ", "),
                phase = "nonce_validation"
              ),
              shiny_session = shiny_session
            ),
            silent = TRUE
          )
          rethrow_with_context(e)
        }
      )

      # Verify token set: validates ID token signature + claims (including nonce),
      # scope reconciliation, and token_type. Userinfo is NOT yet present; the
      # subject match check will run after userinfo is fetched below.
      defer_certificate_binding <- isTRUE(introspect) &&
        client_requires_observed_mtls_cnf(oauth_client) &&
        !is_valid_string(
          token_cnf_x5t_s256(
            access_token = token_set[["access_token"]],
            cnf = token_set[["cnf"]] %||% NULL
          )
        )
      token_set <- verify_token_set(
        oauth_client,
        token_set = token_set,
        nonce = nonce,
        is_refresh = FALSE,
        requested_max_age = payload_requested_max_age(payload),
        requested_scopes = token_target_verification_scopes(
          oauth_client,
          target_request,
          token_set
        ) %||%
          payload[["scopes"]] %||%
          NULL,
        shiny_session = shiny_session,
        defer_certificate_binding = defer_certificate_binding,
        introspection_pending = isTRUE(introspect)
      )
      effective_token_type <- resolve_effective_access_token_type(
        oauth_client,
        token_set = token_set
      )

      token <- OAuthToken(
        access_token = token_set[["access_token"]] %||%
          err_token("Token response missing access_token"),
        token_type = effective_token_type,
        refresh_token = token_set[["refresh_token"]] %||%
          NA_character_,
        expires_at = if (
          is.numeric(token_set[["expires_in"]]) &&
            is.finite(token_set[["expires_in"]])
        ) {
          token_request_started_at +
            as.numeric(
              token_set[["expires_in"]]
            )
        } else {
          resolve_missing_expires_in(
            phase = "exchange_code",
            now = token_request_started_at
          )
        },
        id_token = token_set[["id_token"]] %||% NA_character_,
        original_id_token = token_set[["id_token"]] %||% NA_character_,
        cnf = resolve_token_cnf(
          cnf = token_set[["cnf"]],
          access_token = token_set[["access_token"]]
        ),
        granted_scopes = token_set[["granted_scopes"]] %||%
          character(0),
        granted_scopes_verified = isTRUE(
          token_set[["granted_scopes_verified"]]
        ),
        id_token_validated = isTRUE(token_set[[".id_token_validated"]]),
        extra_fields = extra_fields,
        initial_extra_fields = extra_fields
      )

      intro_res <- NULL
      if (isTRUE(introspect)) {
        intro_res <- call_with_optional_shiny_session(
          introspect_token,
          oauth_client = oauth_client,
          oauth_token = token,
          which = "access",
          async = FALSE,
          shiny_session = shiny_session
        )
        token <- enforce_token_introspection_policy(
          oauth_client = oauth_client,
          token = token,
          introspection_result = intro_res,
          requested_scopes = token_target_verification_scopes(
            oauth_client,
            target_request,
            token_set
          ) %||%
            payload[["scopes"]] %||%
            effective_client_scopes(oauth_client),
          phase = "exchange_code",
          token_response_cnf = token_set[["cnf"]],
          expires_in_missing = is.null(token_set[["expires_in"]]),
          defer_subject_match = TRUE,
          target_request = target_request
        )
        validate_token_cnf_consistency(
          access_token = token@access_token,
          cnf = token_set[["cnf"]],
          introspection_result = intro_res,
          error_context = "token",
          phase = "exchange_code"
        )
        token@cnf <- resolve_token_cnf(
          cnf = token_set[["cnf"]],
          access_token = token@access_token,
          introspection_result = intro_res
        )
        token@token_type <- resolve_effective_access_token_type(
          oauth_client,
          token_set = token_set,
          introspection_result = intro_res,
          phase = "exchange_code"
        )
        validate_token_dpop_binding(
          oauth_client = oauth_client,
          token = token,
          error_context = "token",
          phase = "exchange_code"
        )
        validate_observed_dpop_cnf_required(
          oauth_client = oauth_client,
          token = token,
          introspection_result = intro_res,
          error_context = "token",
          phase = "exchange_code"
        )

        # Introspection can expose a binding even when local observation is
        # optional. Any observed certificate thumbprint must still match.
        validate_token_certificate_binding(
          token = token,
          oauth_client = oauth_client,
          error_context = "token",
          phase = "exchange_code"
        )
      }

      # Fetch userinfo -------------------------------------------------------------

      # Fetch userinfo after token validation. When introspection is enabled,
      # backfill cnf first so certificate-bound opaque tokens can satisfy the
      # initial sender-constraint check and the first automatic userinfo call.

      if (isTRUE(oauth_client@provider@userinfo_required)) {
        userinfo <- call_with_optional_shiny_session(
          fetch_userinfo,
          oauth_client = oauth_client,
          token = token,
          shiny_session = shiny_session
        )
        token_set[["userinfo"]] <- userinfo

        # OIDC Core requires UserInfo subject binding whenever a validated ID
        # token baseline is available. Explicit userinfo_id_token_match = TRUE
        # also fails closed if that baseline is missing.
        enforce_userinfo_id_token_subject_match(
          oauth_client,
          userinfo = userinfo,
          token_set = token_set
        )

        token@userinfo <- userinfo
      }

      # Return ---------------------------------------------------------------------

      # Optional token introspection validation -----------------------------------

      if (isTRUE(introspect)) {
        enforce_token_introspection_subject(
          oauth_client,
          token,
          intro_res
        )
      }

      # Audit: login success with redacted identifiers
      token <- smart_update_token_context(oauth_client, token)
      validate_token_target_grant(
        oauth_client,
        token@granted_scopes,
        target_request
      )
      if (
        is.null(target_request) &&
          (!is.null(payload[["configured_scopes"]]) ||
            !is.null(payload[["accepted_extra_scopes"]]))
      ) {
        validate_refresh_scope_grant(
          oauth_client,
          token@granted_scopes,
          list(
            scopes = payload[["scopes"]],
            required_scopes = oauth_client@required_scopes,
            accepted_extra_scopes = if (
              !is.null(payload[["accepted_extra_scopes"]])
            ) {
              connection_data_decode(payload[["accepted_extra_scopes"]])
            }
          )
        )
      }
      validate_token_acceptance_deadline(token)
      try(
        {
          # Best-effort subject extraction: prefer userinfo via selector, else ID token sub
          # Track source for audit transparency (userinfo is trusted; ID token may not be)
          sub_val <- NA_character_
          sub_source <- NA_character_
          if (!is.null(token@userinfo) && length(token@userinfo)) {
            sub_val <- resolve_userinfo_subject(oauth_client, token@userinfo)
            if (is_valid_string(sub_val)) sub_source <- "userinfo"
          }
          if (!is_valid_string(sub_val)) {
            # Attempt parse id_token payload for sub (without revalidation)
            it <- token@id_token
            if (is_valid_string(it)) {
              pl <- try(parse_jwt_payload(it), silent = TRUE)
              if (!inherits(pl, "try-error")) {
                sub_val <- pl[["sub"]] %||% NA_character_
                if (is_valid_string(sub_val)) {
                  # Mark whether this specific ID token was actually validated
                  id_token_was_validated <- isTRUE(token@id_token_validated)
                  sub_source <- if (id_token_was_validated) {
                    "id_token"
                  } else {
                    "id_token_unverified"
                  }
                }
              }
            }
          }
          audit_event(
            "login_success",
            context = list(
              provider = oauth_client@provider@name %||% NA_character_,
              issuer = oauth_client@provider@issuer %||% NA_character_,
              client_id_digest = string_digest(oauth_client@client_id),
              sub_digest = string_digest(sub_val),
              sub_source = sub_source,
              refresh_token_present = isTRUE(is_valid_string(
                token@refresh_token
              )),
              expires_at = token@expires_at
            ),
            shiny_session = shiny_session
          )
        },
        silent = TRUE
      )

      return(token)
    }
  )
}

#' Resolve the authenticated subject from a userinfo payload
#'
#' Uses the provider's `userinfo_id_selector` when configured, falling back to
#' `userinfo[["sub"]]` only when no selector is configured. Used by login auditing
#' and token-introspection subject checks.
#'
#' @param oauth_client [OAuthClient] carrying the provider selector.
#' @param userinfo Userinfo payload list.
#' @return Scalar character subject, or `NA_character_` when unavailable.
#' @keywords internal
#' @noRd
resolve_userinfo_subject <- function(oauth_client, userinfo) {
  S7::check_is_S7(oauth_client, class = OAuthClient)

  if (!is.list(userinfo) || length(userinfo) == 0L) {
    return(NA_character_)
  }

  selector <- oauth_client@provider@userinfo_id_selector
  if (is.function(selector)) {
    subject <- try(selector(userinfo), silent = TRUE)
    if (
      inherits(subject, "try-error") ||
        is.null(subject) ||
        length(subject) != 1L
    ) {
      return(NA_character_)
    }

    if (!is.character(subject)) {
      subject <- try(as.character(subject), silent = TRUE)
      if (inherits(subject, "try-error") || length(subject) != 1L) {
        return(NA_character_)
      }
    }

    subject <- subject[[1]]
    if (is_valid_string(subject)) {
      return(subject)
    }

    return(NA_character_)
  }

  subject <- userinfo[["sub"]] %||% NA_character_
  if (!is_valid_string(subject)) {
    return(NA_character_)
  }

  as.character(subject)[[1]]
}

#' Enforce the client's token-introspection policy
#'
#' Applies the configured `introspect` and `introspect_elements` requirements
#' to a normalized [introspect_token()] result. Used after initial login and
#' refresh when access-token introspection is required.
#'
#' @param oauth_client [OAuthClient] carrying the introspection policy.
#' @param token [OAuthToken] being validated.
#' @param introspection_result Normalized result list returned by
#'   [introspect_token()].
#' @param phase Optional token-processing phase used in structured token
#'   errors.
#' @param token_response_cnf Optional raw `cnf` claim returned by the token or
#'   refresh response. When supplied, this preserves token-surface provenance
#'   so conflicts with introspection can be rejected before `cnf` values are
#'   collapsed.
#' @param requested_scopes Optional scope baseline to enforce when
#'   `"scope"` is listed in `client@introspect_elements`. Defaults to the
#'   client's effective scopes.
#' @param expires_in_missing Whether the token response omitted its lifetime.
#' @param defer_subject_match Defer subject comparison that needs UserInfo.
#' @param target_request Optional validated target request, used to qualify
#'   Microsoft introspection scopes for the resource being acquired.
#' @return The updated [OAuthToken], with `cnf` and `token_type` augmented from
#'   the introspection response when available.
#' @keywords internal
#' @noRd
enforce_token_introspection_policy <- function(
  oauth_client,
  token,
  introspection_result,
  requested_scopes = NULL,
  phase = NULL,
  token_response_cnf = NULL,
  expires_in_missing = FALSE,
  defer_subject_match = FALSE,
  target_request = NULL
) {
  S7::check_is_S7(oauth_client, class = OAuthClient)
  S7::check_is_S7(token, class = OAuthToken)

  if (!is.list(introspection_result) || length(introspection_result) == 0L) {
    err_token("Invalid token introspection result")
  }

  if (!isTRUE(introspection_result[["supported"]])) {
    err_token(c(
      "x" = "Token introspection required but provider does not support it",
      "i" = "Set `introspect = FALSE` or configure an introspection_url on the provider"
    ))
  }

  if (!isTRUE(introspection_result[["active"]])) {
    err_token(c(
      "x" = "Token introspection indicates the access token is not active",
      "i" = paste0(
        "Introspection status: ",
        introspection_result[["status"]] %||% "unknown"
      )
    ))
  }

  token_cnf_input <- token_response_cnf %||% token@cnf
  validate_token_cnf_consistency(
    access_token = token@access_token,
    cnf = token_cnf_input,
    introspection_result = introspection_result,
    error_context = "token",
    phase = phase
  )
  token@cnf <- resolve_token_cnf(
    cnf = token_cnf_input,
    access_token = token@access_token,
    introspection_result = introspection_result
  )

  raw <- introspection_result[["raw"]] %||% list()
  if (!is.list(raw)) {
    raw <- list()
  }

  if ("exp" %in% names(raw)) {
    exp <- raw[["exp"]]
    if (!is.numeric(exp) || length(exp) != 1L || !is.finite(exp)) {
      err_token("Token introspection exp must be a finite numeric timestamp")
    }
    if (exp <= as.numeric(Sys.time())) {
      err_token("Token introspection exp has already elapsed")
    }
    token@expires_at <- if (isTRUE(expires_in_missing)) {
      exp
    } else {
      min(token@expires_at, exp, na.rm = TRUE)
    }
  }

  introspect_elements <- oauth_client@introspect_elements %||% character(0)
  intro_token_type <- token_type_from_introspection(introspection_result)
  token@token_type <- resolve_effective_access_token_type(
    oauth_client,
    token_set = list(
      token_type = token@token_type,
      access_token = token@access_token,
      cnf = token_cnf_input
    ),
    introspection_result = introspection_result,
    phase = phase
  )

  if ("token_type" %in% introspect_elements) {
    if (!is_valid_string(intro_token_type)) {
      err_token(c(
        "x" = "Token introspection response missing required token_type",
        "i" = paste(
          "Disable this check or ensure your provider returns token_type in",
          "introspection."
        )
      ))
    }
  }

  if ("client_id" %in% introspect_elements) {
    cid <- raw[["client_id"]] %||% NA_character_
    if (!is_valid_string(cid)) {
      err_token(c(
        "x" = "Token introspection response missing required client_id",
        "i" = "Disable this check or ensure your provider returns client_id in introspection"
      ))
    }
    if (
      !identical(as.character(cid)[1], as.character(oauth_client@client_id)[1])
    ) {
      err_claim_validation(
        "Token introspection client_id does not match configured client_id",
        claim = "client_id",
        expected = oauth_client@client_id,
        received = cid,
        error = err_token
      )
    }
  }

  enforce_token_introspection_subject(
    oauth_client,
    token,
    introspection_result,
    defer_userinfo = defer_subject_match
  )

  if ("scope" %in% introspect_elements) {
    scope_validation_mode <- oauth_client@scope_validation %||% "warn"
    requested_scopes <- normalize_scope_tokens(
      requested_scopes %||% effective_client_scopes(oauth_client)
    )
    intro_scope_raw <- raw[["scope"]] %||% NULL
    if (!is.null(intro_scope_raw) && is_valid_string(token@refresh_token)) {
      requested_scopes <- setdiff(
        requested_scopes,
        authorization_refresh_consent(oauth_client, requested_scopes)
      )
    }
    if (token_targets_configured(oauth_client) && !is.null(intro_scope_raw)) {
      # Introspection describes the access token, including when the token
      # endpoint omitted scope. Refresh consent is retained separately.
      requested_scopes <- setdiff(
        requested_scopes,
        intersect("offline_access", token_target_oidc_scopes(oauth_client))
      )
    }
    if ("scope" %in% names(raw)) {
      validate_response_scope(
        intro_scope_raw,
        err_token,
        allow_empty = client_uses_smart_scopes(oauth_client) ||
          length(requested_scopes) == 0L
      )
    }
    if (!is.null(intro_scope_raw) && !is.null(target_request)) {
      # Introspection describes the same selected resource as the token
      # response. Validate its raw shape before applying provider conventions.
      intro_scope_raw <- token_target_response(
        oauth_client,
        list(scope = intro_scope_raw),
        target_request
      )[["scope"]]
    }
    if (client_uses_smart_scopes(oauth_client)) {
      if (is.null(intro_scope_raw)) {
        err_token(
          "SMART introspection scope check requires an explicit scope string"
        )
      }
      smart_verify_scope_grant(
        oauth_client,
        normalize_scope_tokens(intro_scope_raw),
        TRUE,
        token@granted_scopes
      )
    }

    if (!is.null(intro_scope_raw)) {
      token@granted_scopes <- normalize_scope_tokens(intro_scope_raw)
      token@granted_scopes_verified <- TRUE
    }

    if (
      !client_uses_smart_scopes(oauth_client) &&
        !identical(scope_validation_mode, "none") &&
        length(requested_scopes) > 0
    ) {
      if (is.null(intro_scope_raw)) {
        msg <- "Token introspection response missing scope; cannot validate requested scopes"
        if (identical(scope_validation_mode, "strict")) {
          err_token(c(
            "x" = msg,
            "i" = "Set scope_validation = 'warn' or 'none', or disable the scope introspection requirement"
          ))
        } else if (identical(scope_validation_mode, "warn")) {
          warn_pkg(
            "Unable to validate requested scopes from token introspection",
            c(
              "!" = msg,
              "i" = "Set scope_validation = 'none' to suppress this warning"
            ),
            .frequency = "once",
            .frequency_id = "introspection-scope-validation-missing-scope"
          )
        }
      } else {
        intro_scopes <- normalize_scope_tokens(intro_scope_raw)

        missing <- client_scope_coverage(
          oauth_client,
          requested_scopes,
          intro_scopes
        )[[
          "missing"
        ]]
        if (length(missing) > 0) {
          msg <- paste0(
            "Introspected scopes missing requested entries: ",
            paste(missing, collapse = ", ")
          )
          if (identical(scope_validation_mode, "strict")) {
            err_token(c(
              "x" = msg,
              "i" = "Set scope_validation = 'warn' or 'none' to allow reduced scopes"
            ))
          } else if (identical(scope_validation_mode, "warn")) {
            warn_pkg(
              "Introspected scopes missing requested entries",
              c(
                "!" = msg,
                "i" = "Set scope_validation = 'none' to suppress this warning"
              ),
              .frequency = "once",
              .frequency_id = "introspection-scope-validation-missing-scopes"
            )
          }
        }
      }
    }
  }

  token
}


# Compare the subject separately after UserInfo, while requiring a valid sub
# and checking any validated ID-token baseline before resource access.
enforce_token_introspection_subject <- function(
  oauth_client,
  token,
  introspection_result,
  defer_userinfo = FALSE
) {
  introspect_elements <- oauth_client@introspect_elements %||% character(0)
  raw <- introspection_result[["raw"]] %||% list()
  if (!is.list(raw)) {
    raw <- list()
  }
  if ("sub" %in% introspect_elements) {
    intro_sub <- raw[["sub"]] %||% NA_character_
    if (!is_valid_string(intro_sub)) {
      err_token(c(
        "x" = "Token introspection response missing required sub",
        "i" = "Disable this check or ensure your provider returns sub in introspection"
      ))
    }

    expected_sub <- NA_character_
    if (isTRUE(token@id_token_validated) && is_valid_string(token@id_token)) {
      pl <- try(parse_jwt_payload(token@id_token), silent = TRUE)
      if (!inherits(pl, "try-error")) {
        expected_sub <- pl[["sub"]] %||% NA_character_
      }
    }
    if (!is_valid_string(expected_sub) && isTRUE(defer_userinfo)) {
      return(invisible(NULL))
    }
    if (!is_valid_string(expected_sub)) {
      ui <- token@userinfo %||% list()
      if (is.list(ui)) {
        expected_sub <- resolve_userinfo_subject(oauth_client, ui)
      }
    }

    if (!is_valid_string(expected_sub)) {
      err_token(c(
        "x" = "Cannot validate introspection sub: no subject is available from a validated ID token or userinfo",
        "i" = "Enable ID token validation and/or userinfo, or disable the sub requirement"
      ))
    }

    if (!identical(as.character(intro_sub)[1], as.character(expected_sub)[1])) {
      err_token(c(
        "x" = "Token introspection sub does not match authenticated subject",
        "i" = "This may indicate a provider inconsistency or a token mix-up"
      ))
    }
  }

  invisible(NULL)
}


## 2.2 Callback context and issuer guards --------------------------------------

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

# 3 Token exchange and verification --------------------------------------------

## 3.1 Swap code for token set -------------------------------------------------

#' Exchange the authorization code for tokens
#'
#' Performs the first token request after callback validation succeeds. Used by
#' `handle_callback_internal()` once state, browser, and issuer checks pass.
#'
#' @param client [OAuthClient] used for endpoint resolution and client
#'   authentication.
#' @param code Authorization code to exchange.
#' @param code_verifier PKCE verifier, when PKCE is enabled.
#' @param shiny_session Optional Shiny session context.
#' @return A parsed token response list.
#' @keywords internal
#' @noRd
swap_code_for_token_set <- function(
  client,
  code,
  code_verifier,
  shiny_session = NULL,
  target_request = NULL
) {
  S7::check_is_S7(client, class = OAuthClient)

  with_otel_span(
    "shinyOAuth.token.exchange",
    {
      params <- list(
        grant_type = "authorization_code",
        code = code,
        redirect_uri = client@redirect_uri,
        code_verifier = code_verifier
      )
      target_request <- validate_token_target_request(
        client,
        target_request %||% token_target_request(client)
      )
      params <- utils::modifyList(
        params,
        token_target_parameters(client, target_request)
      )
      if (length(client@resource) > 0) {
        params[["resource"]] <- client@resource
      }

      if (length(client@provider@extra_token_params) > 0) {
        params <- merge_token_extra_params(
          params,
          client@provider@extra_token_params
        )
      }

      auth_client <- endpoint_auth_client(client, "token")
      token_url <- resolve_provider_endpoint_url(
        client@provider,
        "token_endpoint",
        prefer_mtls = client_uses_mtls_endpoint(auth_client)
      )

      req <- httr2::request(token_url)
      prepared <- apply_direct_client_auth(
        req = req,
        params = params,
        client = auth_client,
        context = "token_exchange"
      )
      req <- prepared[["req"]]
      params <- prepared[["params"]]
      req <- req_apply_authorization_server_mtls(req, auth_client)

      # Apply defaults first; disable redirects to prevent leaking secrets
      req <- add_req_defaults(req, client = client)
      req <- req_no_redirect(req)

      # Add any extra token headers without using rlang splicing so tests can stub
      extra_headers <- as.list(auth_client@provider@extra_token_headers)
      if (length(extra_headers) > 0) {
        req <- do.call(httr2::req_headers, c(list(req), extra_headers))
      }

      # Drop NULL entries (e.g., code_verifier when PKCE disabled) before adding form body
      params <- compact_list(params)

      # Add form body without using !!! so it works with simple stubs
      req <- req_body_form_encoded(req, params)
      req <- req_refresh_jwt_client_assertion_on_retry(
        req = req,
        params = params,
        client = auth_client,
        context = "token_exchange",
        body_mode = "encoded"
      )
      req <- httr2::req_method(req, "POST")

      resp <- with_otel_span(
        "shinyOAuth.token.exchange.http",
        {
          # Token exchange consumes a single-use authorization code; do not retry.
          # When DPoP is enabled, req_with_dpop_retry() may regenerate the
          # proof once if the authorization server challenges with DPoP-Nonce.
          resp <- req_with_dpop_retry(req, client, idempotent = FALSE)
          otel_record_http_result(resp)
          resp
        },
        attributes = otel_http_attributes(
          method = "POST",
          url = token_url,
          extra = c(
            list(oauth.phase = "token.exchange"),
            otel_mtls_endpoint_alias_attributes(
              provider = client@provider,
              endpoint = "token_endpoint",
              url = token_url
            )
          )
        ),
        options = list(kind = "client"),
        mark_ok = FALSE
      )
      # Security: reject redirect responses to prevent credential leakage
      reject_redirect_response(resp, context = "token_exchange")
      if (httr2::resp_status(resp) != 200L) {
        err_http(
          "Token exchange failed: successful token responses require HTTP 200",
          resp,
          context = list(phase = "exchange_code")
        )
      }

      token_set <- parse_token_response(
        resp,
        allow_empty_scope = client_uses_smart_scopes(client) ||
          length(effective_client_scopes(client)) == 0L
      )

      # Some providers return expires_in as a character string (e.g., form-encoded
      # responses or JSON where the value is quoted). Convert digit-only strings to
      # numeric prior to validation to avoid false negatives.
      if (!is.null(token_set[["expires_in"]])) {
        token_set[["expires_in"]] <- coerce_expires_in(
          token_set[["expires_in"]]
        )
      }

      otel_set_span_attributes(
        attributes = otel_token_response_attributes(
          token_set,
          client = client
        )
      )

      # Verify 'access_token' is present in response
      if (!is_valid_string(token_set[["access_token"]])) {
        err_token("Token response missing access_token")
      }
      if (!is_valid_access_token(token_set[["access_token"]])) {
        err_token("Token response access_token contains invalid characters")
      }

      # If ID token is required, verify it's present
      if (
        (isTRUE(client@provider@id_token_required) ||
          isTRUE(client@provider@id_token_validation)) &&
          !is_valid_string(token_set[["id_token"]])
      ) {
        err_id_token("ID token required but missing from token response")
      }

      # Verify expires at is valid if present
      if (!is.null(token_set[["expires_in"]])) {
        if (
          !is.numeric(token_set[["expires_in"]]) ||
            length(token_set[["expires_in"]]) != 1L ||
            !is.finite(token_set[["expires_in"]]) ||
            token_set[["expires_in"]] < 0
        ) {
          err_token("Invalid expires_in in token response")
        }

        if (token_set[["expires_in"]] <= 0) {
          warn_about_nonpositive_expires_in(
            token_set[["expires_in"]],
            phase = "exchange_code"
          )
        }
      }

      token_set
    },
    attributes = otel_client_attributes(
      client = client,
      shiny_session = shiny_session,
      phase = "token.exchange",
      extra = list(
        oauth.used_pkce = is_valid_string(code_verifier),
        oauth.client_auth_style = otel_client_auth_style(client),
        oauth.extra_token_params_count = otel_count_items(
          client@provider@extra_token_params
        ),
        oauth.extra_token_headers_count = otel_count_items(
          client@provider@extra_token_headers
        )
      )
    )
  )
}


## 3.2 Verify token set --------------------------------------------------------

#' Validate a token response
#'
#' Checks the token response before it is converted to an [OAuthToken],
#' including token type, scope reconciliation, ID token validation, requested
#' claims, and refresh-specific continuity checks. Used by
#' `handle_callback_internal()` and [refresh_token()].
#'
#' @param client [OAuthClient] and provider policy source.
#' @param token_set Token response list to validate.
#' @param nonce Expected nonce for ID token validation.
#' @param is_refresh Whether `token_set` came from a refresh flow.
#' @param original_id_token Previous ID token used for refresh continuity
#'   checks.
#' @param refresh_request_started_at Refresh request start time (Unix seconds),
#'   used to require a newly issued ID token with provider clock leeway.
#' @param requested_max_age Normalized OIDC `max_age` sent in the authorization
#'   request and recovered from the sealed state payload.
#' @param requested_scopes Scopes originally requested, defaulting to the
#'   effective client scopes.
#' @param prior_granted_scopes Previously stored granted scopes to carry
#'   forward when a refresh response omits `scope`.
#' @param shiny_session Optional Shiny session context.
#' @param defer_certificate_binding Logical. When `TRUE`, postpone strict mTLS
#'   certificate-binding checks until the caller has had a chance to backfill
#'   `cnf` from token introspection.
#' @return The validated `token_set` list.
#' @keywords internal
#' @noRd
verify_token_set <- function(
  client,
  token_set,
  nonce,
  is_refresh = FALSE,
  original_id_token = NULL,
  requested_max_age = NULL,
  requested_scopes = NULL,
  prior_granted_scopes = NULL,
  shiny_session = NULL,
  defer_certificate_binding = FALSE,
  introspection_pending = FALSE,
  refresh_request_started_at = NULL
) {
  # Helpers/types --------------------------------------------------------------

  S7::check_is_S7(client, class = OAuthClient)

  if (!is.list(token_set) || length(token_set) == 0) {
    err_token("Invalid token set: must be a non-empty list")
  }
  if (!is_valid_access_token(token_set[["access_token"]])) {
    err_token("Token response access_token contains invalid characters")
  }
  # Refresh may omit an ID token, but a supplied value must not be mistaken
  # for omission and silently inherit the previously validated identity.
  if (
    !is.null(token_set[["id_token"]]) &&
      !is_valid_string(token_set[["id_token"]])
  ) {
    err_id_token("Token response id_token must be a non-empty string")
  }
  token_set[["scope"]] <- normalize_provider_response_scope(
    client@provider,
    token_set[["scope"]]
  )
  token_set <- smart_verify_token_response(client, token_set, is_refresh)

  scope_validation_mode <- client@scope_validation %||% "warn"
  requested_scopes <- normalize_scope_tokens(
    requested_scopes %||% effective_client_scopes(client)
  )
  granted_scope_state <- resolve_granted_scope_state(
    token_scope = smart_response_scope(client, token_set),
    requested_scopes = requested_scopes,
    is_refresh = is_refresh,
    previous_granted_scopes = prior_granted_scopes,
    smart = client_uses_smart_scopes(client)
  )
  granted_scopes <- granted_scope_state[["granted_scopes"]] %||%
    character(0)
  granted_scopes_verified <- isTRUE(
    granted_scope_state[["granted_scopes_verified"]]
  )
  scope_is_omitted <- isTRUE(
    granted_scope_state[["scope_is_omitted"]]
  )
  requested_scope_string <- otel_scope_string(requested_scopes %||% NULL)
  granted_scope_string <- otel_scope_string(granted_scopes %||% NULL)
  granted_scope_count <- {
    if (!length(granted_scopes)) {
      NULL
    } else {
      as.integer(length(granted_scopes))
    }
  }
  phase <- if (isTRUE(is_refresh)) "refresh_token" else "exchange_code"
  id_token_present <- isTRUE(is_valid_string(token_set[["id_token"]]))
  id_token_required <- !isTRUE(is_refresh) &&
    (isTRUE(client@provider@id_token_required) |
      isTRUE(client@provider@id_token_validation) |
      isTRUE(client@provider@userinfo_id_token_match) |
      isTRUE(client@provider@use_nonce) |
      isTRUE(is_valid_string(nonce)) |
      !is.null(requested_max_age))
  racr <- client@required_acr_values %||% character(0)
  should_enforce_id_token_claims <-
    !identical(client@claims_validation %||% "none", "none") &&
    claims_request_target_has_enforceable_requirements(
      client@claims,
      "id_token"
    )

  with_otel_span(
    "shinyOAuth.token.verify",
    local({
      # Initialize before on.exit so cleanup still runs after early aborts.
      id_token_validated <- FALSE

      # Emit these decision attributes once on span exit so exporters do not
      # receive duplicate keys when final values replace the initial defaults.
      on.exit(
        otel_set_span_attributes(
          attributes = compact_list(list(
            oauth.id_token.validated = isTRUE(id_token_validated),
            oauth.scopes.granted = granted_scope_string,
            oauth.scopes.granted_count = granted_scope_count
          ))
        ),
        add = TRUE
      )

      token_set <- apply_missing_token_type_policy(client, token_set)
      verify_token_type_allowlist(client, token_set)
      validate_token_dpop_binding(
        oauth_client = client,
        access_token = token_set[["access_token"]],
        cnf = token_set[["cnf"]] %||% NULL,
        error_context = "token",
        phase = phase
      )
      # Missing binding metadata may wait for required introspection regardless
      # of the access token's representation.
      # Observable contradictions were checked above and must fail immediately.
      if (
        !(isTRUE(introspection_pending) &&
          !token_dpop_cnf_observable(
            access_token = token_set[["access_token"]],
            cnf = token_set[["cnf"]] %||% NULL
          ))
      ) {
        validate_observed_dpop_cnf_required(
          oauth_client = client,
          access_token = token_set[["access_token"]],
          token_type = token_set[["token_type"]] %||% NULL,
          cnf = token_set[["cnf"]] %||% NULL,
          error_context = "token",
          phase = phase
        )
      }
      if (!isTRUE(defer_certificate_binding)) {
        validate_token_certificate_binding(
          access_token = token_set[["access_token"]],
          cnf = token_set[["cnf"]] %||% NULL,
          oauth_client = client,
          error_context = "token",
          phase = phase
        )
      }

      # Scope reconciliation --------------------------------------------------------

      # If requested scopes exist, verify the provider returned them (or a superset).
      # RFC 6749 Section 3.3 allows servers to reduce scopes; behavior is controlled
      # by client@scope_validation: "strict" (error), "warn", or "none" (skip).
      #
      # RFC 6749 Section 5.1 allows the token response to omit scope when the
      # granted scope is identical to the requested scope. RFC 6749 Section 6
      # applies the same rule to refresh responses. We therefore treat an
      # omitted scope as unchanged from the request rather than as an error.
      # Skip explicit scope reconciliation when provider omits scope. Per RFC
      # 6749 Sections 5.1 and 6, omission means unchanged from the requested
      # scope. Explicit empty grants never inherit the requested or prior scopes.
      if (client_uses_smart_scopes(client)) {
        smart_verify_scope_grant(
          client,
          granted_scopes,
          is_refresh,
          prior_granted_scopes
        )
      } else if (
        !identical(scope_validation_mode, "none") &&
          length(requested_scopes) > 0 &&
          !scope_is_omitted
      ) {
        # A refresh token can be issued without repeating OIDC consent in
        # the access token scope. Never add consent to the actual API grant.
        if (is_refresh || is_valid_string(token_set[["refresh_token"]])) {
          requested_scopes <- setdiff(
            requested_scopes,
            authorization_refresh_consent(client, requested_scopes)
          )
        }
        missing <- client_scope_coverage(
          client,
          requested_scopes,
          granted_scopes
        )[[
          "missing"
        ]]
        if (length(missing) > 0) {
          msg <- paste0(
            "Granted scopes missing requested entries: ",
            paste(missing, collapse = ", ")
          )
          if (identical(scope_validation_mode, "strict")) {
            err_token(c(
              "x" = msg,
              "i" = "Set scope_validation = 'warn' or 'none' to allow reduced scopes"
            ))
          } else if (identical(scope_validation_mode, "warn")) {
            warn_pkg(
              "Granted scopes missing requested entries",
              c(
                "!" = msg,
                "i" = "Set scope_validation = 'none' to suppress this warning"
              ),
              .frequency = "once",
              .frequency_id = "scope-validation-missing-scopes"
            )
          }
        }
      }

      token_set[["granted_scopes"]] <- granted_scopes
      token_set[["granted_scopes_verified"]] <- granted_scopes_verified

      # ID token -------------------------------------------------------------------

      # Check that it is present if required
      # Strict refresh policy: if a refresh response includes an ID token, we
      # require an original ID token from the initial login so we can enforce
      # OIDC Core section 12.2 subject continuity (sub MUST match). Without an original
      # token, we cannot bind identity across refresh and must reject.
      if (
        isTRUE(is_refresh) &&
          isTRUE(id_token_present) &&
          !is_valid_string(original_id_token)
      ) {
        err_id_token(
          "Refresh returned an ID token but no original ID token is available to verify sub claim (OIDC 12.2)"
        )
      }

      # ID token is required when (only during initial login, not refresh):
      # - id_token_required = TRUE
      # - id_token_validation = TRUE
      # - userinfo_id_token_match = TRUE (need both to compare subjects)
      # - nonce was sent (must validate nonce claim in ID token)
      # During refresh, none of these apply. OIDC Core Section 12.2 allows refresh
      # responses to omit the ID token. Identity was already established at login.
      if (isTRUE(id_token_required) && !isTRUE(id_token_present)) {
        err_id_token("ID token required but not present")
      }

      # OIDC Core 12.2: During refresh, if a new ID token is returned, its sub
      # claim MUST match the original. We always enforce this sub continuity when
      # a refresh returns an ID token, even if signature/claim validation is
      # disabled (id_token_validation = FALSE).
      expected_sub <- NULL
      original_payload <- NULL
      should_validate_id_token <- isTRUE(id_token_present) &&
        (isTRUE(client@provider@id_token_validation) ||
          isTRUE(client@provider@use_nonce) ||
          isTRUE(is_valid_string(nonce)) ||
          !is.null(requested_max_age))

      id_token <- token_set[["id_token"]]
      if (isTRUE(is_refresh) && isTRUE(id_token_present)) {
        original_payload <- tryCatch(
          parse_jwt_payload(original_id_token),
          error = function(e) NULL
        )
        # Security: if we have an original ID token but can't extract its sub,
        # that's an error - don't silently skip the check.
        if (is.null(original_payload)) {
          err_id_token(
            "Cannot parse original ID token to verify sub claim (OIDC 12.2)"
          )
        }
        if (!is_valid_oidc_sub(original_payload[["sub"]])) {
          err_id_token("Original ID token has an invalid sub claim (OIDC 12.2)")
        }
        expected_sub <- original_payload[["sub"]]

        if (!isTRUE(should_validate_id_token)) {
          # Even when full ID token validation is disabled (id_token_validation = FALSE),
          # we still must enforce OIDC 12.2 subject continuity on refresh when the
          # provider returns an ID token. That requires parsing the (unsigned/unchecked)
          # payload so we can compare its sub claim to the original.
          new_payload <- tryCatch(
            parse_jwt_payload(id_token),
            error = function(e) NULL
          )
          if (is.null(new_payload)) {
            err_id_token(
              "Cannot parse refreshed ID token to verify sub claim (OIDC 12.2)"
            )
          }
          if (!is_valid_oidc_sub(new_payload[["sub"]])) {
            err_id_token(
              "Refreshed ID token has an invalid sub claim (OIDC 12.2)"
            )
          }
          if (!identical(new_payload[["sub"]], expected_sub)) {
            err_id_token(
              "Refresh returned an ID token with sub that does not match the original (OIDC 12.2)"
            )
          }
          compare_refresh_id_token_continuity(
            new_payload,
            original_payload,
            request_started_at = refresh_request_started_at,
            leeway = client@provider@leeway
          )
        }
      }

      # Validate ID token when present and validation is requested.
      # Covers: id_token_validation, use_nonce, or explicit nonce passed.
      if (isTRUE(should_validate_id_token)) {
        # Verifies signature & claims of ID token
        # Will error if invalid
        # OIDC Core Section 3.1.2.1: enforce the max_age value bound to the
        # original authorization transaction, never the worker's live config.
        validation_max_age <- if (isTRUE(is_refresh)) {
          NULL
        } else {
          requested_max_age
        }
        id_token_validation_result <- validate_id_token(
          client,
          id_token,
          expected_nonce = nonce,
          expected_sub = expected_sub,
          expected_access_token = token_set[["access_token"]],
          max_age = validation_max_age
        )

        # If validate_id_token() returned explicit metadata that signature
        # verification was skipped (for example via skip_id_sig in test mode),
        # do not mark the token as cryptographically validated.
        id_token_validated <- !identical(
          attr(id_token_validation_result, "signature_verified", exact = TRUE),
          FALSE
        )

        # OIDC Core 12.2: during refresh, verify iss and aud match the original
        # ID token's actual values (not just the provider config). validate_id_token()
        # already checks iss == provider@issuer and client_id %in% aud, but 12.2
        # additionally requires exact match against the original token's claims.
        # Parse the new token payload directly (rather than depending on the return
        # value of validate_id_token) so the check is robust regardless of mocking.
        if (isTRUE(is_refresh) && !is.null(original_payload)) {
          new_payload_for_refresh <- tryCatch(
            parse_jwt_payload(id_token),
            error = function(e) NULL
          )
          if (is.null(new_payload_for_refresh)) {
            err_id_token(
              "Cannot parse refreshed ID token to verify continuity claims (OIDC 12.2)"
            )
          }
          compare_refresh_id_token_continuity(
            new_payload_for_refresh,
            original_payload,
            request_started_at = refresh_request_started_at,
            leeway = client@provider@leeway
          )
        }
      }

      # Validate requested claims in ID token (OIDC Core Section 5.5) ---------------------

      # When claims_validation is enabled and the client requested essential
      # claims or explicit claim values for id_token, verify the decoded ID token
      # payload satisfies those requests. This applies to both initial login and
      # refresh (if a new ID token is returned).
      if (
        isTRUE(id_token_present) &&
          isTRUE(should_enforce_id_token_claims) &&
          !isTRUE(id_token_validated)
      ) {
        err_id_token(
          "Cannot enforce requested ID token claims without ID token validation"
        )
      }
      if (isTRUE(id_token_present) && isTRUE(id_token_validated)) {
        # Keep authenticated provider normalization for claim-value policy.
        # The fallback supports legacy validators returning only a success flag.
        id_payload <- if (is.list(id_token_validation_result)) {
          id_token_validation_result
        } else {
          parse_jwt_payload(token_set[["id_token"]])
        }
        if (
          !isTRUE(is_refresh) &&
            !is_valid_string(nonce) &&
            "nonce" %in% names(id_payload)
        ) {
          err_id_token(
            "ID token includes a nonce that was not sent at sign-in",
            context = list(claim = "nonce")
          )
        }
        if (!is.null(id_payload)) {
          validate_essential_claims(client, id_payload, "id_token")
        }
      }

      # Validate acr claim against required_acr_values (OIDC Core Sections 2 and 3.1.2.1) ----

      # When the client specifies required_acr_values, verify the ID token's acr
      # claim is present and matches one of the allowlisted values.  This runs on
      # both initial login and refresh (when a new ID token is returned).
      if (
        length(racr) > 0 &&
          isTRUE(id_token_present) &&
          !isTRUE(id_token_validated)
      ) {
        err_id_token(
          "Cannot enforce required_acr_values without ID token validation"
        )
      }
      if (
        length(racr) > 0 &&
          isTRUE(id_token_present) &&
          isTRUE(id_token_validated)
      ) {
        acr_payload <- tryCatch(
          parse_jwt_payload(token_set[["id_token"]]),
          error = function(e) NULL
        )
        if (is.null(acr_payload)) {
          err_id_token(
            "Cannot parse ID token to verify acr claim"
          )
        }
        acr_value <- acr_payload[["acr"]]
        if (is.null(acr_value) || !is_valid_string(acr_value)) {
          err_claim_validation(
            "ID token missing required acr claim (OIDC Core Section 2)",
            claim = "acr",
            expected = racr,
            received = acr_value,
            error = err_id_token
          )
        }
        if (!acr_value %in% racr) {
          err_claim_validation(
            "ID token acr claim is not in the required_acr_values allowlist",
            claim = "acr",
            expected = racr,
            received = acr_value,
            error = err_id_token
          )
        }
      }

      # Validate match between userinfo & ID token ---------------------------------

      # During initial login (is_refresh = FALSE): this check is now performed by
      # handle_callback() AFTER userinfo is fetched, not here. This function is
      # called before userinfo fetch in the new flow, so we skip this check.
      # During refresh, direct callers may provide userinfo alongside the token
      # response. Bind it to any validated ID token baseline in the response,
      # and fail closed when policy explicitly requires that baseline.

      token_set[[".id_token_validated"]] <- id_token_validated
      smart_verify_identity(client, token_set, is_refresh)

      if (isTRUE(is_refresh)) {
        userinfo_present <- is.list(token_set[["userinfo"]]) &&
          length(token_set[["userinfo"]]) > 0

        if (userinfo_present) {
          enforce_userinfo_id_token_subject_match(
            client,
            userinfo = token_set[["userinfo"]],
            token_set = token_set
          )
        }
      }

      token_set
    }),
    attributes = otel_client_attributes(
      client = client,
      shiny_session = shiny_session,
      phase = if (isTRUE(is_refresh)) "refresh.verify" else "callback.verify",
      extra = c(
        list(
          oauth.received_id_token = id_token_present,
          oauth.received_refresh_token = isTRUE(is_valid_string(token_set[[
            "refresh_token"
          ]])),
          oauth.id_token.required = isTRUE(id_token_required),
          oauth.id_token.present = isTRUE(id_token_present),
          oauth.nonce.required = isTRUE(client@provider@use_nonce) ||
            isTRUE(is_valid_string(nonce)),
          oauth.scope.validation_mode = scope_validation_mode,
          oauth.scopes.requested = requested_scope_string,
          oauth.scopes.requested_count = as.integer(length(requested_scopes)),
          oauth.required_acr_values = otel_required_acr_values(racr),
          oauth.required_acr_values_count = otel_count_items(racr),
          oauth.refresh_flow = isTRUE(is_refresh)
        ),
        otel_sender_constraint_token_attributes(
          client = client,
          token_set = token_set
        )
      )
    )
  )
}

#' Enforce the provider token type allowlist
#'
#' Validates the returned `token_type` against the provider policy so later code
#' can trust how the access token must be used. Used by `verify_token_set()` as
#' the token response is normalized.
#'
#' @param client [OAuthClient] whose provider defines allowed token types.
#' @param token_set Token response list containing `token_type`.
#' @return Invisibly returns `TRUE` when the token type policy passes.
#'   Otherwise this function raises a token error.
#' @keywords internal
#' @noRd
verify_token_type_allowlist <- function(client, token_set) {
  S7::check_is_S7(client, class = OAuthClient)

  if (!is.list(token_set)) {
    err_token("Invalid token set: must be a list")
  }

  # Token type guardrail -------------------------------------------------------
  # Policy:
  # - token_type is always required on successful token responses.
  # - If provider@allowed_token_types is non-empty, token_type must also be
  #   one of the allowed values (case-insensitive). DPoP-capable clients
  #   extend that non-empty allowlist with DPoP so the provider can return
  #   either token_type without extra configuration.
  allowed_vec <- client@provider@allowed_token_types %||% character(0)
  if (
    length(allowed_vec) > 0 &&
      client_has_dpop(client) &&
      !any(tolower(allowed_vec) == "dpop")
  ) {
    allowed_vec <- c(allowed_vec, "DPoP")
  }

  tt <- token_set[["token_type"]]
  if (!is.null(tt)) {
    if (!is_valid_string(tt)) {
      err_token("Invalid token_type in token response")
    }
    tt <- as.character(tt)
  } else {
    err_token("Token response missing token_type")
  }

  if (length(allowed_vec) > 0) {
    allowed <- tolower(as.character(allowed_vec))
    if (!tolower(tt) %in% allowed) {
      err_claim_validation(
        "Unsupported token_type received",
        claim = "token_type",
        expected = unique(allowed_vec),
        received = tt,
        error = err_token
      )
    }
  }

  if (
    is_valid_string(tt) && is_dpop_token_type(tt) && !client_has_dpop(client)
  ) {
    err_token(c(
      "x" = "Received token_type = DPoP but OAuthClient has no dpop_private_key configured",
      "i" = "Configure dpop_private_key on the OAuthClient to use DPoP-bound tokens."
    ))
  }

  if (isTRUE(client@dpop_require_access_token)) {
    if (!is_valid_string(tt)) {
      err_token(
        "Token response missing token_type but dpop_require_access_token = TRUE"
      )
    }
    if (!is_dpop_token_type(tt)) {
      err_token(c(
        "x" = "Expected token_type = DPoP",
        "i" = "Set dpop_require_access_token = FALSE to allow Bearer access tokens when using DPoP-bound refresh tokens."
      ))
    }
  }

  invisible(TRUE)
}

# Explicit compatibility policy for providers that omit the required field.
# Check membership so an explicit JSON null cannot activate the fallback.
apply_missing_token_type_policy <- function(client, token_set) {
  if (
    !"token_type" %in% names(token_set) &&
      isTRUE(client@provider@allow_missing_token_type) &&
      !client_has_dpop(client)
  ) {
    token_set[["token_type"]] <- "Bearer"
  }
  token_set
}

#' Parse token_type data from an introspection result
#'
#' @param introspection_result Introspection result object or raw payload list.
#' @return Scalar token type string, or `NA_character_` when absent.
#' @keywords internal
#' @noRd
token_type_from_introspection <- function(introspection_result) {
  if (!is.list(introspection_result)) {
    return(NA_character_)
  }

  raw <- introspection_result[["raw"]] %||% introspection_result
  if (is.data.frame(raw)) {
    raw <- as.list(raw)
  }
  if (!is.list(raw)) {
    return(NA_character_)
  }

  token_type <- raw[["token_type"]] %||% NA_character_
  if (!is_valid_string(token_type)) {
    return(NA_character_)
  }

  as.character(token_type)[[1]]
}

#' Resolve the effective access token type
#'
#' Used after token-response policy checks so later surfaces can reconcile an
#' explicit token-response `token_type` with any authoritative introspection
#' metadata.
#'
#' @param oauth_client [OAuthClient] whose DPoP configuration may imply DPoP.
#' @param token_set Token response list containing `token_type`,
#'   `access_token`, and optional `cnf`.
#' @param introspection_result Optional introspection payload whose
#'   `token_type` may backfill or validate the effective token type.
#' @param phase Optional token-processing phase used in structured token
#'   errors.
#' @return Scalar token type string, or `NA_character_` when no effective type
#'   can be derived.
#' @keywords internal
#' @noRd
resolve_effective_access_token_type <- function(
  oauth_client,
  token_set,
  introspection_result = NULL,
  phase = NULL
) {
  S7::check_is_S7(oauth_client, class = OAuthClient)

  if (!is.list(token_set)) {
    err_token("Invalid token set: must be a list")
  }

  intro_token_type <- token_type_from_introspection(introspection_result)
  effective_token_type <- token_set[["token_type"]] %||%
    NA_character_
  if (
    is_valid_string(effective_token_type) &&
      is_valid_string(intro_token_type) &&
      !identical(
        tolower(as.character(effective_token_type)[[1]]),
        tolower(as.character(intro_token_type)[[1]])
      )
  ) {
    err_token(
      c(
        "x" = "Token introspection token_type conflicts with the token response",
        "!" = paste0(
          "Token response: ",
          as.character(effective_token_type)[[1]],
          "; introspection: ",
          as.character(intro_token_type)[[1]]
        ),
        "i" = "Reject tokens whose sender-constraint metadata disagrees across token surfaces."
      ),
      context = compact_list(list(phase = phase))
    )
  }
  if (
    !is_valid_string(effective_token_type) && is_valid_string(intro_token_type)
  ) {
    verify_token_type_allowlist(
      oauth_client,
      token_set = list(token_type = intro_token_type)
    )
    effective_token_type <- intro_token_type
  }

  if (is_valid_string(effective_token_type)) {
    return(as.character(effective_token_type))
  }

  NA_character_
}

# 4 Refresh continuity helpers -------------------------------------------------

#' Internal: compare original and refreshed ID token continuity claims
#'
#' Used by `swap_code_for_token_set()` during refresh handling to enforce OIDC
#' Core section 12.2 continuity checks for `iss`, `aud`, conditional
#' `auth_time`, and `nonce` when a provider returns a refreshed ID token.
#'
#' @param new_payload Parsed refreshed ID token payload.
#' @param original_payload Parsed original ID token payload.
#' @param request_started_at Refresh request start time, if available.
#' @param leeway Allowed provider clock skew in seconds.
#' @return No return value; raises `err_id_token()` on any continuity mismatch.
#' @keywords internal
#' @noRd
compare_refresh_id_token_continuity <- function(
  new_payload,
  original_payload,
  request_started_at = NULL,
  leeway = 0
) {
  if (!is.null(request_started_at)) {
    if (!jwt_is_single_finite_number(request_started_at)) {
      err_input("Refresh request start time must be a single finite number")
    }
    if (!jwt_is_single_finite_number(new_payload[["iat"]])) {
      err_id_token("Refreshed ID token iat must be a single finite number")
    }
    # Providers commonly issue integer-second timestamps. Round the request
    # down so a same-second token remains valid even with zero clock leeway.
    if (new_payload[["iat"]] < floor(request_started_at) - leeway) {
      err_id_token("Refreshed ID token was issued before the refresh request")
    }
  }
  original_iss <- original_payload[["iss"]]
  original_aud <- normalize_jwt_audience(original_payload[["aud"]])
  new_aud <- normalize_jwt_audience(new_payload[["aud"]])
  original_auth_time <- original_payload[["auth_time"]]
  original_nonce <- original_payload[["nonce"]] %||% NULL

  if (
    is_valid_string(original_iss) &&
      !identical(new_payload[["iss"]] %||% "", original_iss)
  ) {
    err_id_token(
      "Refresh returned an ID token with iss that does not match the original (OIDC 12.2)"
    )
  }
  if (
    is.null(original_aud) ||
      is.null(new_aud) ||
      !identical(sort(new_aud), sort(original_aud))
  ) {
    err_id_token(
      "Refresh returned an ID token with aud that does not match the original (OIDC 12.2)"
    )
  }
  # OIDC Core 12.2 does not require a refreshed ID token to repeat auth_time.
  # If the original omitted it, the login still cannot postdate issuance of
  # the original ID token. That token is retained across successive refreshes.
  if (is.null(original_auth_time) && !is.null(new_payload[["auth_time"]])) {
    if (
      !jwt_is_single_finite_number(new_payload[["auth_time"]]) ||
        !jwt_is_single_finite_number(original_payload[["iat"]]) ||
        new_payload[["auth_time"]] > original_payload[["iat"]] + leeway
    ) {
      err_id_token("Refresh auth_time must not postdate original ID token issuance (OIDC 12.2)")
    }
  }
  # When it does repeat the claim, it must identify the original login time.
  if (
    !is.null(new_payload[["auth_time"]]) &&
      !is.null(original_auth_time)
  ) {
    original_auth_time_val <- suppressWarnings(as.numeric(
      original_auth_time
    ))
    if (
      length(original_auth_time) != 1L ||
        !is.numeric(original_auth_time_val) ||
        !is.finite(original_auth_time_val)
    ) {
      err_id_token(
        "Original ID token auth_time claim must be a single finite number to verify refresh continuity (OIDC 12.2)"
      )
    }
    new_auth_time_val <- suppressWarnings(as.numeric(
      new_payload[["auth_time"]]
    ))
    if (
      length(new_payload[["auth_time"]]) != 1L ||
        !is.numeric(new_auth_time_val) ||
        !is.finite(new_auth_time_val)
    ) {
      err_id_token(
        "Refreshed ID token auth_time claim must be a single finite number (OIDC 12.2)"
      )
    }
    if (!identical(new_auth_time_val, original_auth_time_val)) {
      err_id_token(
        "Refresh returned an ID token with auth_time that does not match the original (OIDC 12.2)"
      )
    }
  }
  if (
    "nonce" %in%
      names(new_payload) &&
      (!is.character(new_payload[["nonce"]]) ||
        length(new_payload[["nonce"]]) != 1L ||
        is.na(new_payload[["nonce"]]) ||
        !identical(new_payload[["nonce"]], original_nonce))
  ) {
    err_id_token(
      "Refresh returned an ID token with nonce that does not match the original (OIDC 12.2)"
    )
  }
}

# State preparation and publication run in the owner process; this middle step
# is safe to dispatch with a serialization-safe client and performs provider IO.
build_prepared_authorization <- function(oauth_client, prepared) {
  with_trace_id(
    prepared[["trace_id"]],
    do.call(
      build_auth_url,
      c(
        list(oauth_client = oauth_client, .defer_publication = TRUE),
        prepared[["build_args"]]
      )
    )
  )
}

finish_prepared_authorization <- function(
  result,
  oauth_client,
  prepared,
  request_uri_publisher = NULL
) {
  with_trace_id(prepared[["trace_id"]], {
    payload <- state_payload_decrypt_validate(
      oauth_client,
      prepared[["build_args"]][["payload"]]
    )
    record <- state_store_get(oauth_client, payload[["state"]])
    state_reference_verify_record(oauth_client, payload, record)
    if (is.list(result) && !is.null(result[["request_object"]])) {
      if (Sys.time() >= result[["expires_at"]]) {
        err_invalid_state("Prepared Request Object expired")
      }
      result <- do.call(
        build_auth_url,
        c(
          list(
            oauth_client = oauth_client,
            .request_object = result[["request_object"]],
            .request_object_expires_at = result[["expires_at"]],
            request_uri_publisher = request_uri_publisher
          ),
          prepared[["build_args"]]
        )
      )
      # Publication runs application code and can outlive the transaction.
      payload_verify_issued_at(oauth_client, payload)
      record <- state_store_get(oauth_client, payload[["state"]])
      state_reference_verify_record(oauth_client, payload, record)
    }
    deadline <- attr(result, "shinyOAuth.request_expires_at", exact = TRUE)
    if (!is.null(deadline)) {
      if (Sys.time() >= deadline) {
        err_invalid_state("Prepared Request Object expired")
      }
      attr(result, "shinyOAuth.request_expires_at") <- NULL
    }
    expiry <- attr(result, "shinyOAuth.par_expires_at", exact = TRUE)
    if (!is.null(expiry) && Sys.time() >= expiry) {
      err_invalid_state("Prepared PAR request expired")
    }
    audit_event("redirect_issued", context = prepared[["audit_context"]])
    result
  })
}
