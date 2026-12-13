# 1 Registration and callback routing ------------------------------------------

#' Check client registration and key strength
#'
#' Validate the configured targets, provider and credentials used by later
#' checks.
#'
#' @param self The [OAuthClient] being validated.
#' @return The first validation problem or `NULL`.
#' @keywords internal
#' @noRd
client_registration_problem <- function(self) {
  target_problem <- tryCatch(
    {
      validate_token_targets(self)
      NULL
    },
    error = conditionMessage
  )
  if (!is.null(target_problem)) {
    return(target_problem)
  }
  endpoint_problem <- endpoint_auth_config_problem(self@endpoint_auth)
  if (!is.null(endpoint_problem)) {
    return(endpoint_problem)
  }
  if (!S7::S7_inherits(self@provider, OAuthProvider)) {
    return("OAuthClient: provider must be an OAuthProvider object")
  }

  if (
    is_valid_string(self@provider@par_url) &&
      !is.null(self@endpoint_auth[["par"]])
  ) {
    par <- resolve_endpoint_auth_method(
      self@provider,
      "par",
      self@endpoint_auth[["par"]],
      self
    )
    if (!is.null(par[["problem"]])) {
      return(paste("OAuthClient: PAR", par[["problem"]]))
    }
  }

  # Require a non-empty client_id
  if (!is_valid_string(self@client_id)) {
    return("OAuthClient: client_id must be a non-empty string")
  }

  # Enforce RSA signing strength for both explicit and inferred algorithms,
  # including direct S7 construction and later property updates.
  for (field in c("client_assertion_private_key", "dpop_private_key")) {
    configured <- S7::prop(self, field)
    if (is.null(configured)) {
      next
    }
    key <- try(
      normalize_private_key_input(configured, arg_name = field),
      silent = TRUE
    )
    if (!inherits(key, "try-error") && inherits(key, "rsa")) {
      bits <- jwe_rsa_key_size_bits(key)
      if (is.na(bits) || bits < 2048L) {
        return(paste0(
          "OAuthClient: ",
          field,
          " RSA modulus must be at least 2048 bits"
        ))
      }
    }
  }
  NULL
}

#' Check redirect and callback options
#'
#' Check the fixed callback URL, issuer flags and routing mode before
#' resolving the response mode.
#'
#' @param self The [OAuthClient] being validated.
#' @return The first validation problem or `NULL`.
#' @keywords internal
#' @noRd
client_redirect_problem <- function(self) {
  parsed <- try(httr2::url_parse(self@redirect_uri), silent = TRUE)
  if (
    inherits(parsed, "try-error") ||
      !nzchar((parsed[["scheme"]] %||% "")) ||
      !nzchar((parsed[["hostname"]] %||% ""))
  ) {
    return(
      "OAuthClient: redirect_uri must be an absolute URL (including scheme and hostname)"
    )
  }

  # RFC 6749 Section 3.1.2: redirect URI MUST NOT include a fragment
  if (has_uri_fragment(self@redirect_uri)) {
    return(
      "OAuthClient: redirect_uri must not contain a URI fragment (RFC 6749 Section 3.1.2)"
    )
  }

  fixed_query <- oauth_callback_uri_query(self@redirect_uri)
  fixed <- tryCatch(
    oauth_callback_query_pairs(fixed_query),
    error = function(...) NULL,
    warning = function(...) NULL
  )
  if (is.null(fixed)) {
    return(
      "OAuthClient: redirect_uri contains an invalid fixed query name or value"
    )
  }
  if (
    any(
      names(fixed) %in%
        c(
          oauth_module_callback_query_keys,
          "response",
          "scope",
          shiny_request_object_param,
          oauth_callback_rejection_param,
          connection_owner_recovery_param
        )
    )
  ) {
    return(
      "OAuthClient: redirect_uri fixed query must not use callback-reserved parameter names"
    )
  }

  host_problem <- oauth_client_redirect_host_problem(self@redirect_uri)
  if (!is.null(host_problem)) {
    return(host_problem)
  }

  if (
    !(is.logical(self@enforce_callback_issuer) &&
      length(self@enforce_callback_issuer) == 1L &&
      !is.na(self@enforce_callback_issuer))
  ) {
    return(
      "OAuthClient: enforce_callback_issuer must be a single non-NA logical"
    )
  }
  if (
    isTRUE(self@enforce_callback_issuer) &&
      !is_valid_string(self@provider@issuer %||% NA_character_)
  ) {
    return(
      "OAuthClient: enforce_callback_issuer = TRUE requires the provider to have an issuer configured"
    )
  }
  if (!is_scalar_logical(self@compare_callback_issuer)) {
    return(
      "OAuthClient: compare_callback_issuer must be a single non-NA logical"
    )
  }
  if (
    isTRUE(self@compare_callback_issuer) &&
      !is_valid_string(self@provider@issuer)
  ) {
    return(
      "OAuthClient: compare_callback_issuer = TRUE requires a configured issuer"
    )
  }

  authorization_server_modes <- c(
    "single",
    "multi_issuer",
    "multi_redirect_uri"
  )
  if (
    !is_valid_string(self@authorization_server_mode) ||
      !(self@authorization_server_mode %in% authorization_server_modes)
  ) {
    return(paste0(
      "OAuthClient: authorization_server_mode must be one of ",
      paste(sQuote(authorization_server_modes), collapse = ", ")
    ))
  }
  if (
    !is_valid_string(self@authorization_method) ||
      !self@authorization_method %in% c("GET", "POST")
  ) {
    return("OAuthClient: authorization_method must be GET or POST")
  }
  NULL
}

#' Check authorization server routing
#'
#' Check the issuer and redirect requirements of the selected server mode.
#'
#' @param self The [OAuthClient] being validated.
#' @param jarm_response_mode Whether the resolved response mode requires a
#'   signed response.
#' @return The first validation problem or `NULL`.
#' @keywords internal
#' @noRd
client_routing_problem <- function(self, jarm_response_mode) {
  if (identical(self@authorization_server_mode, "multi_issuer")) {
    if (!is_valid_string(self@provider@issuer %||% NA_character_)) {
      return(
        "OAuthClient: multi_issuer mode requires the provider to have an issuer configured"
      )
    }
    if (
      !isTRUE(jarm_response_mode) &&
        !isTRUE(
          self@provider@authorization_response_iss_parameter_supported
        )
    ) {
      return(
        "OAuthClient: multi_issuer direct callbacks require advertised RFC 9207 support"
      )
    }
    if (!isTRUE(jarm_response_mode) && !isTRUE(self@enforce_callback_issuer)) {
      return(
        "OAuthClient: multi_issuer direct callbacks require enforce_callback_issuer = TRUE"
      )
    }
  }
  if (identical(self@authorization_server_mode, "multi_redirect_uri")) {
    redirect_error <- tryCatch(
      {
        validate_distinct_authorization_server_redirect_uris(
          redirect_uri = self@redirect_uri,
          authorization_server_redirect_uris = self@authorization_server_redirect_uris
        )
        NULL
      },
      error = conditionMessage
    )
    if (!is.null(redirect_error)) {
      return(paste0("OAuthClient: ", redirect_error))
    }
  } else if (length(self@authorization_server_redirect_uris) > 0L) {
    return(
      "OAuthClient: authorization_server_redirect_uris is only valid in multi_redirect_uri mode"
    )
  }
  NULL
}


# 2 State transport and storage ------------------------------------------------

#' Check state transport and lifetime
#'
#' Check the transport and freshness window before validating client
#' authentication.
#'
#' @param self The [OAuthClient] being validated.
#' @return The first validation problem or `NULL`.
#' @keywords internal
#' @noRd
client_state_transport_problem <- function(self) {
  # State payload freshness window (issued_at)
  if (
    !is_valid_string(self@state_transport) ||
      !self@state_transport %in% c("encrypted", "reference")
  ) {
    return("OAuthClient: state_transport must be encrypted or reference")
  }
  if (
    identical(self@state_transport, "reference") &&
      !inherits(self@state_store, "cache_mem") &&
      !is.function(self@state_store[["take"]])
  ) {
    return(
      "OAuthClient: reference state transport requires atomic take() for shared stores"
    )
  }
  spma <- suppressWarnings(as.numeric(self@state_payload_max_age))
  if (length(spma) != 1L || !is.finite(spma) || spma <= 0) {
    return(
      "OAuthClient: state_payload_max_age must be a finite positive number of seconds"
    )
  }
  NULL
}

#' Check state keys and cache operations
#'
#' Inspect state generation settings and cache methods without making cache
#' calls.
#'
#' @param self The [OAuthClient] being validated.
#' @return The first validation problem or `NULL`.
#' @keywords internal
#' @noRd
client_state_store_problem <- function(self) {
  # Validate state_entropy: must be a finite length-1 numeric integer in [22, 128]
  ent <- self@state_entropy
  if (is.null(ent) || length(ent) != 1L || is.na(ent)) {
    return(
      "OAuthClient: state_entropy must be a non-NA length-1 numeric value"
    )
  }
  if (!is.numeric(ent) || !is.finite(ent)) {
    return("OAuthClient: state_entropy must be a finite numeric value")
  }
  # Require integer-like (avoid fractional lengths causing truncation surprises)
  if (!isTRUE(all.equal(ent, trunc(ent)))) {
    return(
      "OAuthClient: state_entropy must be an integer number of characters"
    )
  }
  if (ent < 22 || ent > 128) {
    return("OAuthClient: state_entropy must be between 22 and 128")
  }

  # Validate state_key: allow character (>= 32 chars) OR raw (>= 32 bytes)
  sk <- self@state_key
  sk_valid <- (is.character(sk) && is_valid_string(sk, min_char = 32)) ||
    (is.raw(sk) && length(sk) >= 32L)
  if (!sk_valid) {
    return(
      "OAuthClient: state_key must be character (>= 32 chars) or raw (>= 32 bytes)"
    )
  }

  # Duck-type state_store: require [["get"]], [["set"]], and [["remove"]]; [["info"]] optional
  has_get <- !is.null(self@state_store[["get"]]) &&
    is.function(self@state_store[["get"]])
  has_set <- !is.null(self@state_store[["set"]]) &&
    is.function(self@state_store[["set"]])
  has_remove <- !is.null(self@state_store[["remove"]]) &&
    is.function(self@state_store[["remove"]])
  if (!isTRUE(has_get && has_set && has_remove)) {
    return(paste(
      "OAuthClient: state_store must implement cachem methods:",
      "$get(key, missing)",
      "$set(key, value)",
      "$remove(key)",
      sep = " "
    ))
  }

  # Robustness: verify method signatures/compatibility.
  # - [["get"]] must accept a named `missing` argument (or `...`).
  #   Validated via formals inspection (no probe-call) to avoid triggering
  #   side-effects in stateful backends or test wrappers.
  get_formals <- try(formals(self@state_store[["get"]]), silent = TRUE)
  get_args <- if (!inherits(get_formals, "try-error")) {
    names(get_formals)
  } else {
    character()
  }
  if (!("..." %in% get_args || "missing" %in% get_args)) {
    return(
      "OAuthClient: state_store$get must accept argument 'missing' (expected signature get(key, missing = NULL))"
    )
  }

  # - [["set"]] must accept (key, value) either explicitly or via "..."
  #   (do not probe-call to avoid side-effects)
  set_formals <- try(formals(self@state_store[["set"]]), silent = TRUE)
  set_args <- if (!inherits(set_formals, "try-error")) {
    names(set_formals)
  } else {
    character()
  }
  if (
    !("..." %in% set_args || ("key" %in% set_args && "value" %in% set_args))
  ) {
    return("OAuthClient: state_store$set must accept (key, value)")
  }

  # - [["remove"]] must accept a key (explicitly or via "...")
  rm_formals <- try(formals(self@state_store[["remove"]]), silent = TRUE)
  rm_args <- if (!inherits(rm_formals, "try-error")) {
    names(rm_formals)
  } else {
    character()
  }
  # remove() is called positionally; require at least one parameter (any name) or allow ...
  if (!("..." %in% rm_args || length(rm_args) >= 1L)) {
    return("OAuthClient: state_store$remove must accept (key)")
  }

  # Optional [["take"]] for atomic state consumption (preferred for shared stores)
  # Validated via formals inspection (no probe-call) to avoid triggering
  # side-effects in stateful backends or test wrappers.
  if (
    !is.null(self@state_store[["take"]]) &&
      is.function(self@state_store[["take"]])
  ) {
    take_formals <- try(formals(self@state_store[["take"]]), silent = TRUE)
    take_args <- if (!inherits(take_formals, "try-error")) {
      names(take_formals)
    } else {
      character()
    }
    if (!("..." %in% take_args || "missing" %in% take_args)) {
      return(
        "OAuthClient: state_store$take must accept argument 'missing' (expected signature take(key, missing = NULL))"
      )
    }
  }
  NULL
}


# 3 Permissions and token policies ---------------------------------------------

#' Check permissions and requested claims
#'
#' Validate requested scopes, resources, claims and the selected scope
#' policy.
#'
#' @param self The [OAuthClient] being validated.
#' @return The first validation problem or `NULL`.
#' @keywords internal
#' @noRd
client_scopes_problem <- function(self) {
  # Validate scopes
  scopes_valid <- try(validate_scopes(self@scopes), silent = TRUE)
  if (inherits(scopes_valid, "try-error")) {
    return(paste0("OAuthClient: scopes validation error: ", scopes_valid))
  }

  resource_problem <- resource_indicator_problem(self@resource)
  if (!is.null(resource_problem)) {
    return(paste0("OAuthClient: ", resource_problem))
  }

  # Validate claims
  claims_problem <- tryCatch(
    {
      claims_request_json(self@claims)
      NULL
    },
    error = function(e) paste0("OAuthClient: ", conditionMessage(e))
  )
  if (!is.null(claims_problem)) {
    return(claims_problem)
  }

  # Validate scope_validation
  scope_policy_error <- validate_client_scope_policy(self@scope_policy)
  if (!is.null(scope_policy_error)) {
    return(scope_policy_error)
  }
  connection_error <- validate_client_resources(self)
  if (!is.null(connection_error)) {
    return(connection_error)
  }
  smart_error <- smart_validate_client(self)
  if (!is.null(smart_error)) {
    return(smart_error)
  }
  if (
    !is_valid_string(self@scope_validation) ||
      !self@scope_validation %in% c("strict", "warn", "none")
  ) {
    return(
      "OAuthClient: scope_validation must be one of 'strict', 'warn', or 'none'"
    )
  }
  NULL
}

#' Check claims enforcement
#'
#' Check whether ID token and UserInfo requirements can be enforced.
#'
#' @param self The [OAuthClient] being validated.
#' @return The first validation problem or `NULL`.
#' @keywords internal
#' @noRd
client_claims_problem <- function(self) {
  # Validate claims_validation
  if (
    !is_valid_string(self@claims_validation) ||
      !self@claims_validation %in% c("strict", "warn", "none")
  ) {
    return(
      "OAuthClient: claims_validation must be one of 'strict', 'warn', or 'none'"
    )
  }

  if (
    !identical(self@claims_validation, "none") &&
      claims_request_target_has_enforceable_requirements(
        self@claims,
        "id_token"
      )
  ) {
    id_token_will_be_validated <-
      isTRUE(self@provider@id_token_validation) ||
      isTRUE(self@provider@use_nonce)
    if (!isTRUE(id_token_will_be_validated)) {
      return(
        paste(
          "OAuthClient: claims$id_token validation requires the provider to validate ID tokens;",
          "set id_token_validation = TRUE or use_nonce = TRUE"
        )
      )
    }
  }

  if (
    !identical(self@claims_validation, "none") &&
      claims_request_target_has_enforceable_requirements(
        self@claims,
        "userinfo"
      ) &&
      (!isTRUE(self@provider@userinfo_required) ||
        !is_valid_string(self@provider@userinfo_url))
  ) {
    return(paste(
      "OAuthClient: claims$userinfo validation requires the provider to fetch UserInfo;",
      "set userinfo_required = TRUE and configure userinfo_url"
    ))
  }
  NULL
}

#' Check identity requirements
#'
#' Check time claims, trusted audiences and authentication context
#' requirements.
#'
#' @param self The [OAuthClient] being validated.
#' @return The first validation problem or `NULL`.
#' @keywords internal
#' @noRd
client_identity_problem <- function(self) {
  # Validate userinfo_jwt_required_time_claims
  ujrtc <- self@userinfo_jwt_required_time_claims
  if (!is.character(ujrtc)) {
    return(
      paste(
        "OAuthClient: userinfo_jwt_required_time_claims must be a character vector"
      )
    )
  }
  if (anyNA(ujrtc)) {
    return(
      paste(
        "OAuthClient: userinfo_jwt_required_time_claims must not contain NA"
      )
    )
  }
  if (length(ujrtc) > 0 && !all(nzchar(ujrtc))) {
    return(
      paste(
        "OAuthClient: userinfo_jwt_required_time_claims must not contain empty strings"
      )
    )
  }
  invalid_userinfo_temporal_claims <- setdiff(
    unique(tolower(ujrtc)),
    c("exp", "iat", "nbf")
  )
  if (length(invalid_userinfo_temporal_claims) > 0) {
    return(paste0(
      "OAuthClient: invalid userinfo_jwt_required_time_claims value(s): ",
      paste(invalid_userinfo_temporal_claims, collapse = ", "),
      "; allowed values are: exp, iat, nbf"
    ))
  }

  audiences <- self@trusted_id_token_audiences
  if (
    !is.character(audiences) ||
      anyNA(audiences) ||
      !all(nzchar(trimws(audiences)))
  ) {
    return(
      "OAuthClient: trusted_id_token_audiences must be a character vector without NA or empty values"
    )
  }

  # Validate required_acr_values
  racr <- self@required_acr_values
  if (!is.character(racr)) {
    return("OAuthClient: required_acr_values must be a character vector")
  }
  if (anyNA(racr)) {
    return("OAuthClient: required_acr_values must not contain NA")
  }
  if (!all(nzchar(racr))) {
    return("OAuthClient: required_acr_values must not contain empty strings")
  }
  if (length(racr) > 0) {
    acr <- extract_target_claims(self@claims, "id_token")[["acr"]]
    requested <- extract_requested_claim_values(acr)
    if (
      length(requested) &&
        (isTRUE(acr[["essential"]]) ||
          identical(self@claims_validation, "strict")) &&
        !any(racr %in% unlist(requested, use.names = FALSE))
    ) {
      return(
        "OAuthClient: required_acr_values conflicts with the requested acr claim"
      )
    }
    # acr enforcement requires an OIDC-capable provider (issuer + id_token_validation)
    if (!is_valid_string(self@provider@issuer)) {
      return(
        "OAuthClient: required_acr_values requires the provider to have an issuer configured"
      )
    }
    if (!isTRUE(self@provider@id_token_validation)) {
      return(
        "OAuthClient: required_acr_values requires id_token_validation = TRUE on the provider"
      )
    }
  }
  NULL
}

#' Check introspection settings
#'
#' Check the elements to compare and availability of the introspection
#' endpoint.
#'
#' @param self The [OAuthClient] being validated.
#' @return The first validation problem or `NULL`.
#' @keywords internal
#' @noRd
client_introspection_problem <- function(self) {
  # Validate introspect
  if (
    !is.logical(self@introspect) ||
      length(self@introspect) != 1L ||
      is.na(self@introspect)
  ) {
    return("OAuthClient: introspect must be TRUE or FALSE (non-NA)")
  }

  # Validate introspect_elements
  ie <- self@introspect_elements
  if (!is.character(ie)) {
    return("OAuthClient: introspect_elements must be a character vector")
  }
  if (anyNA(ie)) {
    return("OAuthClient: introspect_elements must not contain NA")
  }
  if (!all(nzchar(ie))) {
    return("OAuthClient: introspect_elements must not contain empty strings")
  }
  ie <- unique(ie)
  if (!isTRUE(self@introspect) && length(ie) > 0) {
    return(
      "OAuthClient: introspect_elements was provided but introspect = FALSE; set introspect = TRUE or pass introspect_elements = character(0)"
    )
  }
  if (isTRUE(self@introspect) && length(ie) > 0) {
    allowed_ie <- c("sub", "client_id", "scope", "token_type")
    bad <- setdiff(ie, allowed_ie)
    if (length(bad) > 0) {
      return(
        paste0(
          "OAuthClient: invalid introspect_elements value(s): ",
          paste(bad, collapse = ", "),
          "; allowed: ",
          paste(allowed_ie, collapse = ", ")
        )
      )
    }
  }

  # Fail fast: introspect = TRUE requires introspection_url
  if (isTRUE(self@introspect)) {
    introspection_url <- self@provider@introspection_url %||% NA_character_
    if (!is_valid_string(introspection_url)) {
      return(
        "OAuthClient: introspect = TRUE requires the provider to have an introspection_url configured"
      )
    }
  }
  NULL
}
