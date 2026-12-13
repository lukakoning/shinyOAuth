# 1 Authorization parameters ---------------------------------------------------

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
    client_uses_smart(oauth_client) &&
      provider_uses_oidc(oauth_client@provider) &&
      "offline_access" %in% scopes &&
      !identical(
        oauth_client@smart[["offline_access_consent"]],
        "preauthorized"
      )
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


# 2 Build the browser URL ------------------------------------------------------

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


# 3 Publish a prepared request -------------------------------------------------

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
