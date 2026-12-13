# 1 Client configuration before S7 validation ----------------------------------

#' Resolve response mode and issuer policy together
#'
#' Derive issuer defaults from provider metadata and the selected response mode.
#' Explicit FALSE remains distinct from automatic selection.
#'
#' @param provider Provider for the new client.
#' @param redirect_uri Registered redirect URI.
#' @param response_mode Requested response mode or NULL.
#' @param authorization_server_mode Configured authorization server selection
#'   mode.
#' @param authorization_server_redirect_uris Redirect URIs for distinct servers.
#' @param enforce_callback_issuer Optional requirement for an issuer parameter.
#' @param compare_callback_issuer Optional comparison with the registered
#'   issuer.
#' @return The normalized response mode, issuer checks and redirect
#'   registrations.
#' @keywords internal
#' @noRd
resolve_client_callback_policy <- function(
  provider,
  redirect_uri,
  response_mode,
  authorization_server_mode,
  authorization_server_redirect_uris,
  enforce_callback_issuer,
  compare_callback_issuer
) {
  response_mode_info <- resolve_auth_response_mode(
    response_mode,
    arg = "response_mode",
    context = "OAuthClient"
  )
  if (!is.null(response_mode_info[["error"]])) {
    err_input(response_mode_info[["error"]])
  }
  response_mode <- response_mode_info[["mode"]] %||%
    NA_character_
  response_mode_policy <- resolve_oauth_response_mode(
    response_mode,
    provider@extra_auth_params,
    provider@response_modes_supported
  )
  if (!is.null(response_mode_policy[["error"]])) {
    err_config(response_mode_policy[["error"]])
  }
  jarm_response_mode <- response_mode_policy[["mode"]] %in%
    c("query.jwt", "form_post.jwt")

  auto_enforce_callback_issuer <-
    is.null(enforce_callback_issuer)
  if (
    !auto_enforce_callback_issuer &&
      !is_scalar_logical(enforce_callback_issuer)
  ) {
    err_input(
      "`enforce_callback_issuer` must be NULL or a single non-NA logical."
    )
  }

  resolved_enforce_callback_issuer <- if (
    auto_enforce_callback_issuer &&
      S7::S7_inherits(provider, OAuthProvider)
  ) {
    isTRUE(provider@authorization_response_iss_parameter_supported) &&
      is_valid_string(provider@issuer %||% NA_character_)
  } else {
    isTRUE(enforce_callback_issuer)
  }
  if (
    !is.null(compare_callback_issuer) &&
      !is_scalar_logical(compare_callback_issuer)
  ) {
    err_input(
      "`compare_callback_issuer` must be NULL or a single non-NA logical."
    )
  }
  resolved_compare_callback_issuer <- compare_callback_issuer %||%
    (is_valid_string(provider@issuer) &&
      (auto_enforce_callback_issuer || isTRUE(enforce_callback_issuer)))

  if (identical(authorization_server_mode, "multi_issuer")) {
    if (isTRUE(jarm_response_mode)) {
      if (!is_valid_string(provider@issuer %||% NA_character_)) {
        err_config(c(
          "`authorization_server_mode` = `multi_issuer` requires a configured provider issuer.",
          "i" = "JARM issuer identification validates the response's iss claim against that configured issuer."
        ))
      }
    } else {
      if (!isTRUE(provider@authorization_response_iss_parameter_supported)) {
        err_config(c(
          "`authorization_server_mode` = `multi_issuer` requires advertised RFC 9207 support for direct callbacks.",
          "x" = paste0(
            "Provider ",
            provider@name %||% "(unnamed)",
            " does not advertise authorization_response_iss_parameter_supported = TRUE."
          ),
          "i" = paste(
            "Use a JARM response mode, configure distinct redirect URIs with",
            "authorization_server_mode = 'multi_redirect_uri', or correct",
            "the provider metadata."
          )
        ))
      }
      if (!auto_enforce_callback_issuer && !isTRUE(enforce_callback_issuer)) {
        err_config(c(
          "`enforce_callback_issuer` cannot be disabled in `multi_issuer` mode.",
          "i" = "RFC 9700 requires the authorization-response issuer to be validated in this mode."
        ))
      }
      resolved_enforce_callback_issuer <- TRUE
    }
  }

  authorization_server_redirect_uris <-
    authorization_server_redirect_uris %||% character(0)
  if (identical(authorization_server_mode, "multi_redirect_uri")) {
    validate_distinct_authorization_server_redirect_uris(
      redirect_uri = redirect_uri,
      authorization_server_redirect_uris = authorization_server_redirect_uris
    )
  } else if (length(authorization_server_redirect_uris) > 0L) {
    err_config(c(
      "`authorization_server_redirect_uris` is only used in `multi_redirect_uri` mode.",
      "i" = "Set authorization_server_mode = 'multi_redirect_uri' or remove the redirect URI set."
    ))
  }
  if (
    isTRUE(resolved_enforce_callback_issuer) &&
      S7::S7_inherits(provider, OAuthProvider) &&
      !is_valid_string(provider@issuer %||% NA_character_)
  ) {
    provider_name <- provider@name %||% "(unnamed)"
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

  list(
    response_mode = response_mode,
    enforce_issuer = isTRUE(resolved_enforce_callback_issuer),
    compare_issuer = resolved_compare_callback_issuer,
    redirect_uris = authorization_server_redirect_uris
  )
}

#' Validate sender constraint flags
#'
#' Validate the four flags before scope normalization. Leave the key-dependent
#' default to the constructor.
#'
#' @param dpop_require_access_token Whether to require a DPoP access token or
#'   NULL to infer from the key.
#' @param dpop_require_observed_cnf Whether to require observed DPoP
#'   confirmation.
#' @param mtls_certificate_bound_access_tokens Whether to request certificate
#'   binding.
#' @param mtls_require_observed_cnf Whether to require observed certificate
#'   confirmation.
#' @return No return value.
#' @keywords internal
#' @noRd
validate_client_binding_flags <- function(
  dpop_require_access_token,
  dpop_require_observed_cnf,
  mtls_certificate_bound_access_tokens,
  mtls_require_observed_cnf
) {
  if (
    !is.null(dpop_require_access_token) &&
      !is_scalar_logical(dpop_require_access_token)
  ) {
    err_input(
      "`dpop_require_access_token` must be NULL or a single non-NA logical."
    )
  }
  if (!is_scalar_logical(dpop_require_observed_cnf)) {
    err_input(
      "`dpop_require_observed_cnf` must be a single non-NA logical."
    )
  }
  if (!is_scalar_logical(mtls_certificate_bound_access_tokens)) {
    err_input(
      paste(
        "`mtls_certificate_bound_access_tokens`",
        "must be a single non-NA logical."
      )
    )
  }
  if (!is_scalar_logical(mtls_require_observed_cnf)) {
    err_input(
      "`mtls_require_observed_cnf` must be a single non-NA logical."
    )
  }

  invisible(NULL)
}

#' Resolve the RFC 10070 assertion preset
#'
#' Check shared and endpoint-specific settings against the same issuer and
#' assertion type.
#'
#' @param provider Provider whose issuer identifies the audience.
#' @param endpoint_auth Per-endpoint authentication overrides.
#' @param client_assertion_audience Explicit audience when provided.
#' @param client_assertion_typ Explicit type or NULL for the profile default.
#' @return The required audience and type.
#' @keywords internal
#' @noRd
client_assertion_preset <- function(
  provider,
  endpoint_auth,
  client_assertion_audience,
  client_assertion_typ
) {
  issuer <- provider@issuer
  if (!oauth21_https(issuer) || grepl("[?#{}]|%7[bBdD]", issuer)) {
    err_config(
      "RFC 10070 client authentication requires a concrete HTTPS issuer"
    )
  }
  problem <- endpoint_auth_config_problem(endpoint_auth)
  if (!is.null(problem)) {
    err_config(problem)
  }
  typ <- "client-authentication+jwt"
  settings <- list(
    client_assertion_audience = client_assertion_audience,
    client_assertion_typ = client_assertion_typ
  )
  for (entry in c(list(settings), endpoint_auth)) {
    if (
      !identical(entry[["client_assertion_audience"]] %||% issuer, issuer) ||
        !identical(entry[["client_assertion_typ"]] %||% typ, typ)
    ) {
      err_config(
        "JWT assertion audience or type conflicts with the RFC 10070 preset"
      )
    }
  }
  list(audience = issuer, typ = typ)
}
