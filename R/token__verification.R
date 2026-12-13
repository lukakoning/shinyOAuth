# 1 Verify the token response --------------------------------------------------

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


# 2 Resolve the access token type ----------------------------------------------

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


# 3 Check identity continuity on refresh ---------------------------------------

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
      err_id_token(
        "Refresh auth_time must not postdate original ID token issuance (OIDC 12.2)"
      )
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
