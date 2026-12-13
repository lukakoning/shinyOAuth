# 1 Discovery and endpoints ----------------------------------------------------

#' Check provider flags and discovery diagnostics
#'
#' Check the shape of the metadata before using it to evaluate endpoint
#' policies.
#'
#' @param self The [OAuthProvider] being validated.
#' @return The first validation problem or `NULL`.
#' @keywords internal
#' @noRd
provider_metadata_problem <- function(self) {
  if (
    !is_valid_string(self@token_target_mode) ||
      !self@token_target_mode %in% c("none", "rfc8707", "microsoft")
  ) {
    return(
      "OAuthProvider: token_target_mode must be none, rfc8707, or microsoft"
    )
  }
  for (field in oauth_provider_boolean_fields()) {
    if (!is_scalar_logical(S7::prop(self, field))) {
      return(paste0(
        "OAuthProvider: ",
        field,
        " must be a single non-NA logical"
      ))
    }
  }
  endpoint_problem <- endpoint_auth_metadata_problem(
    self@endpoint_auth_metadata
  )
  if (!is.null(endpoint_problem)) {
    return(endpoint_problem)
  }
  problems <- provider_discovery_problems(self)
  if (
    length(problems) &&
      (is.null(names(problems)) ||
        anyDuplicated(names(problems)) ||
        anyNA(c(names(problems), problems)) ||
        !all(nzchar(c(names(problems), problems))))
  ) {
    return(
      "OAuthProvider: discovery_problems must contain named, non-empty messages with unique names"
    )
  }
  NULL
}

#' Check provider endpoints and issuer
#'
#' Check the registered URLs and the rules for comparing issuers.
#'
#' @param self The [OAuthProvider] being validated.
#' @return The first validation problem or `NULL`.
#' @keywords internal
#' @noRd
provider_endpoints_problem <- function(self) {
  # Reuse for all properties (required vs optional mirrors your S7 defs)
  fields <- list(
    auth_url = list(val = self@auth_url, required = TRUE),
    token_url = list(val = self@token_url, required = TRUE),
    userinfo_url = list(val = self@userinfo_url, required = FALSE),
    introspection_url = list(val = self@introspection_url, required = FALSE),
    revocation_url = list(val = self@revocation_url, required = FALSE),
    jwks_uri = list(val = self@jwks_uri, required = FALSE),
    par_url = list(
      val = self@par_url,
      required = FALSE
    ),
    issuer = list(val = self@issuer, required = FALSE)
  )
  for (nm in names(fields)) {
    f <- fields[[nm]]
    msg <- oauth_provider_check_host_field(
      f[["val"]],
      nm,
      f[["required"]]
    )
    if (!is.null(msg)) {
      return(msg)
    }
  }

  query_problem <- authorization_query_resolution(self@auth_url)[["problem"]]
  if (!is.null(query_problem)) {
    return(query_problem)
  }

  # OIDC issuer identifiers must not contain query or fragment components
  if (is_valid_string(self@issuer)) {
    parsed_issuer <- try(httr2::url_parse(self@issuer), silent = TRUE)
    if (
      !inherits(parsed_issuer, "try-error") &&
        (grepl("?", self@issuer, fixed = TRUE) ||
          has_uri_fragment(self@issuer))
    ) {
      return(
        "OAuthProvider: issuer must not contain query or fragment components"
      )
    }
  }

  if (!isTRUE(self@issuer_match %in% c("url", "host", "none"))) {
    return("OAuthProvider: issuer_match must be 'url', 'host', or 'none'")
  }
  if (
    length(self@infer_oidc_from_issuer) != 1L ||
      is.na(self@infer_oidc_from_issuer)
  ) {
    return(
      "OAuthProvider: infer_oidc_from_issuer must be a single non-NA logical"
    )
  }
  NULL
}

#' Check custom token headers and certificate settings
#'
#' Check the headers and mutual TLS aliases used to build endpoint requests.
#'
#' @param self The [OAuthProvider] being validated.
#' @return The first validation problem or `NULL`.
#' @keywords internal
#' @noRd
provider_transport_problem <- function(self) {
  # Validate extra_token_headers: must be named character vector of length n
  # with all non-empty names and scalar (length-1) character values.
  if (length(self@extra_token_headers) > 0) {
    eth <- self@extra_token_headers
    if (!is.character(eth)) {
      return(
        "OAuthProvider: extra_token_headers must be a named character vector"
      )
    }
    nms <- names(eth)
    if (is.null(nms) || !all(nzchar(nms))) {
      return(
        "OAuthProvider: extra_token_headers must have non-empty names for all headers"
      )
    }
    header_problem <- http_headers_problem(eth)
    if (!is.null(header_problem)) {
      return(paste0("OAuthProvider: extra_token_headers: ", header_problem))
    }

    default_reserved_headers <- c("authorization", "cookie")
    unblocked <- tolower(getOption(
      "shinyOAuth.unblock_token_headers",
      character()
    ))
    reserved_header_names <- setdiff(default_reserved_headers, unblocked)
    bad_headers <- intersect(tolower(trimws(nms)), reserved_header_names)
    if (length(bad_headers) > 0) {
      return(sprintf(
        paste0(
          "OAuthProvider: extra_token_headers must not contain reserved headers: %s. ",
          "To unblock, set `options(shinyOAuth.unblock_token_headers = c(...))`"
        ),
        paste(sQuote(bad_headers), collapse = ", ")
      ))
    }

    bad_len <- lengths(eth) != 1L
    if (any(bad_len)) {
      return("OAuthProvider: each extra_token_headers value must be length 1")
    }
    if (any(is.na(eth) | !nzchar(eth))) {
      return(
        "OAuthProvider: extra_token_headers values must be non-empty strings"
      )
    }
  }

  if (length(self@mtls_endpoint_aliases) > 0) {
    aliases <- self@mtls_endpoint_aliases
    if (!is.list(aliases)) {
      return("OAuthProvider: mtls_endpoint_aliases must be a named list")
    }
    alias_names <- names(aliases)
    if (is.null(alias_names) || !all(nzchar(alias_names))) {
      return(
        "OAuthProvider: mtls_endpoint_aliases must have non-empty names for all aliases"
      )
    }

    for (alias_name in alias_names) {
      alias_value <- aliases[[alias_name]]
      if (!is_valid_string(alias_value)) {
        return(sprintf(
          "OAuthProvider: mtls_endpoint_aliases$%s must be a non-empty string",
          alias_name
        ))
      }

      msg <- oauth_provider_check_host_field(
        alias_value,
        paste0("mtls_endpoint_aliases$", alias_name),
        required = TRUE
      )
      if (!is.null(msg)) {
        return(msg)
      }
    }
  }

  if (
    !(is.logical(self@mtls_client_certificate_bound_access_tokens) &&
      length(self@mtls_client_certificate_bound_access_tokens) == 1L &&
      !is.na(self@mtls_client_certificate_bound_access_tokens))
  ) {
    return(
      paste(
        "OAuthProvider: mtls_client_certificate_bound_access_tokens",
        "must be a single non-NA logical"
      )
    )
  }
  NULL
}


# 2 Request parameters and authentication --------------------------------------

#' Check provider authorization parameters
#'
#' Reject unsupported response modes and conflicts with managed request
#' fields.
#'
#' @param self The [OAuthProvider] being validated.
#' @return The first validation problem or `NULL`.
#' @keywords internal
#' @noRd
provider_authorization_params_problem <- function(self) {
  if (length(self@extra_auth_params) > 0) {
    nms <- names(self@extra_auth_params)
    if (is.null(nms) || !all(nzchar(nms))) {
      return(
        "OAuthProvider: extra_auth_params must be a named list (all elements must have names)"
      )
    }
  }

  response_mode_info <- inspect_auth_response_mode(self@extra_auth_params)
  if (!is.null(response_mode_info[["error"]])) {
    return(response_mode_info[["error"]])
  }
  if (!is.character(self@response_modes_supported)) {
    return("OAuthProvider: response_modes_supported must be a character vector")
  }
  if (
    length(self@response_modes_supported) > 0 &&
      any(
        !nzchar(trimws(self@response_modes_supported)) |
          is.na(self@response_modes_supported)
      )
  ) {
    return(
      "OAuthProvider: response_modes_supported must contain only non-empty strings"
    )
  }
  if (
    !is.null(response_mode_info[["mode"]]) &&
      length(self@response_modes_supported) > 0 &&
      !response_mode_info[["mode"]] %in%
        self@response_modes_supported
  ) {
    return(paste0(
      "OAuthProvider: extra_auth_params$response_mode = ",
      sQuote(response_mode_info[["mode"]]),
      " is not advertised in response_modes_supported"
    ))
  }

  max_age_info <- inspect_auth_max_age(self@extra_auth_params)
  if (!is.null(max_age_info[["error"]])) {
    return(max_age_info[["error"]])
  }
  if (!is.null(max_age_info[["value"]]) && !provider_uses_oidc(self)) {
    return("OAuthProvider: max_age requires an OpenID Connect provider")
  }

  default_reserved_auth_keys <- c(
    "response_type",
    "client_id",
    "redirect_uri",
    "request_uri",
    "request",
    "state",
    "scope",
    "code_challenge",
    "code_challenge_method",
    "nonce",
    "claims"
  )
  unblocked_auth <- tolower(trimws(getOption(
    "shinyOAuth.unblock_auth_params",
    character()
  )))
  reserved_auth_keys <- union(
    immutable_oauth_params(),
    setdiff(default_reserved_auth_keys, unblocked_auth)
  )
  if (length(self@extra_auth_params) > 0) {
    nms <- tolower(trimws(names(self@extra_auth_params)))
    bad <- intersect(nms, reserved_auth_keys)
    if (length(bad) > 0) {
      return(sprintf(
        paste0(
          "OAuthProvider: extra_auth_params must not contain reserved keys managed by shinyOAuth: %s. ",
          "To unblock, set options(shinyOAuth.unblock_auth_params = c(...))"
        ),
        paste(sQuote(bad), collapse = ", ")
      ))
    }
  }
  NULL
}

#' Check extra token parameters
#'
#' Check field names and reserve the parameters managed by token exchange.
#'
#' @param self The [OAuthProvider] being validated.
#' @return The first validation problem or `NULL`.
#' @keywords internal
#' @noRd
provider_token_params_problem <- function(self) {
  if (length(self@extra_token_params) > 0) {
    nms <- names(self@extra_token_params)
    if (is.null(nms) || !all(nzchar(nms))) {
      return(
        "OAuthProvider: extra_token_params must be a named list (all elements must have names)"
      )
    }
    if ("scope" %in% tolower(trimws(nms))) {
      return(
        "OAuthProvider: scope is reserved in extra_token_params; use a managed connection's refresh(scopes = ...)"
      )
    }
  }

  default_reserved_token_keys <- c(
    "grant_type",
    "code",
    "refresh_token",
    "redirect_uri",
    "code_verifier",
    "client_id",
    "client_secret",
    "client_assertion",
    "client_assertion_type"
  )
  unblocked_token <- tolower(trimws(getOption(
    "shinyOAuth.unblock_token_params",
    character()
  )))
  reserved_token_keys <- union(
    immutable_oauth_params(),
    setdiff(default_reserved_token_keys, unblocked_token)
  )
  if (length(self@extra_token_params) > 0) {
    nms <- tolower(trimws(names(self@extra_token_params)))
    bad <- intersect(nms, reserved_token_keys)
    if (length(bad) > 0) {
      return(sprintf(
        paste0(
          "OAuthProvider: extra_token_params must not contain reserved keys managed by shinyOAuth: %s. ",
          "To unblock, set options(shinyOAuth.unblock_token_params = c(...))"
        ),
        paste(sQuote(bad), collapse = ", ")
      ))
    }
  }
  NULL
}

#' Check the token authentication method
#'
#' Check the authentication style and its interaction with PKCE.
#'
#' @param self The [OAuthProvider] being validated.
#' @return The first validation problem or `NULL`.
#' @keywords internal
#' @noRd
provider_token_auth_problem <- function(self) {
  tok_style <- normalize_token_auth_style(self@token_auth_style)
  if (
    !isTRUE(
      tok_style %in%
        c(
          "header",
          "body",
          "public",
          "tls_client_auth",
          "self_signed_tls_client_auth",
          "client_secret_jwt",
          "private_key_jwt"
        )
    )
  ) {
    return(paste0(
      "OAuthProvider: token_auth_style must be one of 'header', 'body', 'public', ",
      "'tls_client_auth', 'self_signed_tls_client_auth', 'client_secret_jwt', or 'private_key_jwt' ('none' is accepted as an alias for 'public')"
    ))
  }

  if (identical(tok_style, "public") && !isTRUE(self@use_pkce)) {
    return("OAuthProvider: public clients must enable PKCE")
  }

  if (!is.null(self@pkce_method)) {
    if (!isTRUE(self@pkce_method %in% c("S256", "plain"))) {
      return("OAuthProvider: pkce_method must be 'S256' or 'plain'")
    }
  }
  NULL
}


# 3 Signing keys and response policies -----------------------------------------

#' Check the signing key cache and pins
#'
#' Inspect cache method signatures without calling the backend.
#'
#' @param self The [OAuthProvider] being validated.
#' @return The first validation problem or `NULL`.
#' @keywords internal
#' @noRd
provider_jwks_cache_problem <- function(self) {
  has_get <- !is.null(self@jwks_cache[["get"]]) &&
    is.function(self@jwks_cache[["get"]])
  has_set <- !is.null(self@jwks_cache[["set"]]) &&
    is.function(self@jwks_cache[["set"]])
  if (!isTRUE(has_get && has_set)) {
    return(
      paste(
        "OAuthProvider: jwks_cache must provide $get(key, missing=NULL) and",
        "$set(key, value) methods"
      )
    )
  }
  jget_formals <- try(formals(self@jwks_cache[["get"]]), silent = TRUE)
  jget_args <- if (!inherits(jget_formals, "try-error")) {
    names(jget_formals)
  } else {
    character()
  }
  if (!("..." %in% jget_args || "missing" %in% jget_args)) {
    return(
      "OAuthProvider: jwks_cache$get must accept argument 'missing' (expected signature get(key, missing = NULL))"
    )
  }
  jset_formals <- try(formals(self@jwks_cache[["set"]]), silent = TRUE)
  jset_args <- if (!inherits(jset_formals, "try-error")) {
    names(jset_formals)
  } else {
    character()
  }
  if (
    !("..." %in% jset_args || ("key" %in% jset_args && "value" %in% jset_args))
  ) {
    return("OAuthProvider: jwks_cache$set must accept (key, value)")
  }
  if (
    !is.null(self@jwks_cache[["remove"]]) &&
      is.function(self@jwks_cache[["remove"]])
  ) {
    jrm_formals <- try(formals(self@jwks_cache[["remove"]]), silent = TRUE)
    jrm_args <- if (!inherits(jrm_formals, "try-error")) {
      names(jrm_formals)
    } else {
      character()
    }
    if (!("..." %in% jrm_args || length(jrm_args) >= 1L)) {
      return(
        "OAuthProvider: jwks_cache$remove must accept (key) when provided"
      )
    }
  }
  if (
    !is.null(self@jwks_cache[["set_if_absent"]]) &&
      is.function(self@jwks_cache[["set_if_absent"]])
  ) {
    jsia_formals <- try(
      formals(self@jwks_cache[["set_if_absent"]]),
      silent = TRUE
    )
    jsia_args <- if (!inherits(jsia_formals, "try-error")) {
      names(jsia_formals)
    } else {
      character()
    }
    if (
      !("..." %in% jsia_args || all(c("key", "value", "ttl") %in% jsia_args))
    ) {
      return(
        "OAuthProvider: jwks_cache$set_if_absent must accept (key, value, ttl = NULL) when provided"
      )
    }
  }

  if (!isTRUE(self@jwks_pin_mode %in% c("any", "all"))) {
    return("OAuthProvider: jwks_pin_mode must be 'any' or 'all'")
  }
  if (length(self@jwks_pins) > 0) {
    ok <- vapply(
      self@jwks_pins,
      function(x) {
        is.character(x) && length(x) == 1 && grepl("^[A-Za-z0-9_-]+$", x)
      },
      logical(1)
    )
    if (!all(ok)) {
      return("OAuthProvider: jwks_pins must be base64url strings")
    }
  }
  NULL
}

#' Check provider signature policies
#'
#' Check UserInfo and ID token algorithms and the selected protocol profile.
#'
#' @param self The [OAuthProvider] being validated.
#' @return The first validation problem or `NULL`.
#' @keywords internal
#' @noRd
provider_signature_problem <- function(self) {
  if (!is.null(self@userinfo_allowed_algs)) {
    ua <- self@userinfo_allowed_algs
    if (
      !is.character(ua) ||
        anyNA(ua) ||
        !all(
          toupper(ua) %in%
            c(
              "RS256",
              "RS384",
              "RS512",
              "ES256",
              "ES384",
              "ES512",
              "ED25519",
              "EDDSA"
            )
        )
    ) {
      return(
        "OAuthProvider: userinfo_allowed_algs must contain supported asymmetric signing algorithms"
      )
    }
  }

  if (length(self@allowed_algs) > 0) {
    supported <- c(
      "RS256",
      "RS384",
      "RS512",
      "ES256",
      "ES384",
      "ES512",
      "ED25519",
      "EDDSA",
      "HS256",
      "HS384",
      "HS512"
    )
    aa <- toupper(self@allowed_algs)
    bad <- setdiff(aa, supported)
    if (length(bad) > 0) {
      return(paste0(
        "OAuthProvider: allowed_algs contains unsupported entries: ",
        paste(bad, collapse = ", ")
      ))
    }

    if (any(aa %in% c("HS256", "HS384", "HS512"))) {
      allow_hs <- isTRUE(getOption("shinyOAuth.allow_hs", FALSE))
      if (!allow_hs) {
        return(
          "OAuthProvider: allowed_algs includes HS* but `options(shinyOAuth.allow_hs = TRUE)` is not enabled"
        )
      }
    }
  }

  if (
    !(is.logical(self@par_required) &&
      length(self@par_required) == 1L &&
      !is.na(self@par_required))
  ) {
    return(
      paste(
        "OAuthProvider: par_required",
        "must be a single non-NA logical"
      )
    )
  }
  if (
    isTRUE(self@par_required) &&
      !is_valid_string(self@par_url %||% NA_character_)
  ) {
    return(
      paste(
        "OAuthProvider: par_required = TRUE",
        "requires par_url"
      )
    )
  }
  NULL
}

#' Check provider support for Request Objects
#'
#' Check transport, signing and encryption capabilities before accepting a
#' request policy.
#'
#' @param self The [OAuthProvider] being validated.
#' @return The first validation problem or `NULL`.
#' @keywords internal
#' @noRd
provider_request_object_problem <- function(self) {
  if (
    !(is.character(self@authorization_request_front_channel_mode) &&
      length(self@authorization_request_front_channel_mode) == 1L &&
      !is.na(self@authorization_request_front_channel_mode) &&
      self@authorization_request_front_channel_mode %in% c("compat", "minimal"))
  ) {
    return(
      paste(
        "OAuthProvider: authorization_request_front_channel_mode",
        "must be one of 'compat' or 'minimal'"
      )
    )
  }

  for (field in c(
    "request_parameter_supported",
    "request_uri_parameter_supported",
    "request_uri_registration_required"
  )) {
    value <- S7::prop(self, field)
    if (!(is.logical(value) && length(value) == 1L)) {
      return(paste0(
        "OAuthProvider: ",
        field,
        " must be a scalar logical or NA"
      ))
    }
  }

  if (
    identical(self@request_uri_parameter_supported, FALSE) &&
      isTRUE(self@request_uri_registration_required)
  ) {
    return(
      paste(
        "OAuthProvider: request_uri_parameter_supported = FALSE",
        "is inconsistent with request_uri_registration_required = TRUE"
      )
    )
  }

  problem <- provider_algorithm_fields_problem(
    self,
    c(
      "request_object_signing_alg_values_supported",
      "request_object_encryption_alg_values_supported",
      "request_object_encryption_enc_values_supported"
    )
  )
  if (!is.null(problem)) {
    return(problem)
  }

  if (!is.null(self@request_object_encryption_jwk)) {
    parsed_request_object_encryption_key <- try(
      normalize_jwe_recipient_public_key(
        self@request_object_encryption_jwk,
        arg_name = "request_object_encryption_jwk"
      ),
      silent = TRUE
    )
    if (inherits(parsed_request_object_encryption_key, "try-error")) {
      return(
        paste(
          "OAuthProvider: request_object_encryption_jwk must be a parseable",
          "JWK object, JWK JSON string, openssl::key, or PEM public key"
        )
      )
    }
    request_object_encryption_key_bits <- jwe_rsa_key_size_bits(
      parsed_request_object_encryption_key
    )
    if (
      !inherits(parsed_request_object_encryption_key, "rsa") ||
        is.na(request_object_encryption_key_bits) ||
        request_object_encryption_key_bits < 2048L
    ) {
      return(
        paste(
          "OAuthProvider: request_object_encryption_jwk must be an RSA",
          "public key with a modulus of at least 2048 bits"
        )
      )
    }
  }

  if (
    !(is.logical(self@signed_request_object_required) &&
      length(self@signed_request_object_required) == 1L &&
      !is.na(self@signed_request_object_required))
  ) {
    return(
      "OAuthProvider: signed_request_object_required must be a single non-NA logical"
    )
  }
  if (
    isTRUE(self@signed_request_object_required) &&
      length(self@request_object_signing_alg_values_supported) > 0 &&
      !any(
        toupper(self@request_object_signing_alg_values_supported) != "NONE"
      )
  ) {
    return(
      paste(
        "OAuthProvider: signed_request_object_required = TRUE is inconsistent",
        "with request_object_signing_alg_values_supported = 'none' only"
      )
    )
  }
  NULL
}

#' Check nonce and token response settings
#'
#' Check the issuer, supported algorithms, response flags and token types.
#'
#' @param self The [OAuthProvider] being validated.
#' @return The first validation problem or `NULL`.
#' @keywords internal
#' @noRd
provider_response_problem <- function(self) {
  if (isTRUE(self@use_nonce)) {
    if (!is_valid_string(self@issuer)) {
      return(
        "OAuthProvider: use_nonce = TRUE requires a non-empty provider issuer"
      )
    }
  }

  problem <- provider_algorithm_fields_problem(
    self,
    c(
      "token_endpoint_auth_signing_alg_values_supported",
      "dpop_signing_alg_values_supported",
      "jarm_signing_alg_values_supported",
      "jarm_encryption_alg_values_supported",
      "jarm_encryption_enc_values_supported"
    )
  )
  if (!is.null(problem)) {
    return(problem)
  }

  if (
    !(is.logical(self@jarm_tolerate_duplicate_top_level_iss) &&
      length(self@jarm_tolerate_duplicate_top_level_iss) == 1L &&
      !is.na(self@jarm_tolerate_duplicate_top_level_iss))
  ) {
    return(
      paste(
        "OAuthProvider: jarm_tolerate_duplicate_top_level_iss",
        "must be a single non-NA logical"
      )
    )
  }

  if (
    !is_valid_string(self@token_response_scope_format) ||
      !self@token_response_scope_format %in% c("space", "comma")
  ) {
    return("OAuthProvider: token_response_scope_format must be space or comma")
  }

  if (length(self@allowed_token_types) > 0) {
    att <- self@allowed_token_types
    if (!is.character(att)) {
      return("OAuthProvider: allowed_token_types must be a character vector")
    }
    if (any(is.na(att) | !nzchar(att))) {
      return(
        "OAuthProvider: allowed_token_types must contain only non-empty strings"
      )
    }
  }

  if (isTRUE(self@id_token_validation)) {
    if (!is_valid_string(self@issuer)) {
      return(
        "OAuthProvider: id_token_validation = TRUE requires a non-empty provider issuer"
      )
    }
  }

  if (isTRUE(self@id_token_at_hash_required)) {
    if (!isTRUE(self@id_token_validation)) {
      return(
        "OAuthProvider: id_token_at_hash_required = TRUE requires id_token_validation = TRUE"
      )
    }
  }
  NULL
}

#' Check UserInfo and key pin requirements
#'
#' Check the profile source, subject matching and signing key pins together.
#'
#' @param self The [OAuthProvider] being validated.
#' @return The first validation problem or `NULL`.
#' @keywords internal
#' @noRd
provider_userinfo_problem <- function(self) {
  if (isTRUE(self@userinfo_required)) {
    if (!is_valid_string(self@userinfo_url)) {
      return(
        "OAuthProvider: userinfo_required = TRUE requires a non-empty userinfo_url"
      )
    }
    if (!is_ok_host(self@userinfo_url)) {
      return(
        "OAuthProvider: userinfo_url provided but not accepted as a host (see `?is_ok_host`)"
      )
    }
  }

  if (isTRUE(self@userinfo_signed_jwt_required)) {
    if (
      isTRUE(self@userinfo_required) &&
        !length(setdiff(
          toupper(self@userinfo_allowed_algs %||% self@allowed_algs),
          c("HS256", "HS384", "HS512")
        ))
    ) {
      return(
        "OAuthProvider: required signed UserInfo needs a shared asymmetric signing algorithm"
      )
    }
    if (!is_valid_string(self@userinfo_url) || !is_ok_host(self@userinfo_url)) {
      return(
        "OAuthProvider: userinfo_signed_jwt_required = TRUE requires a valid userinfo_url"
      )
    }
    if (!is_valid_string(self@issuer)) {
      return(
        "OAuthProvider: userinfo_signed_jwt_required = TRUE requires a non-empty issuer (for JWKS verification)"
      )
    }
  }

  selector_id <- self@userinfo_id_selector_policy_id
  if (
    length(selector_id) != 1L ||
      (!is.na(selector_id) && !is_valid_string(selector_id))
  ) {
    return(
      "OAuthProvider: userinfo_id_selector_policy_id must be NA or a non-empty string"
    )
  }

  if (isTRUE(self@userinfo_id_token_match)) {
    if (!(isTRUE(self@id_token_validation) || isTRUE(self@use_nonce))) {
      return(
        "OAuthProvider: userinfo_id_token_match = TRUE requires id_token_validation = TRUE or use_nonce = TRUE"
      )
    }
    if (!is_valid_string(self@userinfo_url) || !is_ok_host(self@userinfo_url)) {
      return(
        "OAuthProvider: userinfo_id_token_match = TRUE requires a valid userinfo_url"
      )
    }
    if (
      is.null(self@userinfo_id_selector) ||
        !is.function(self@userinfo_id_selector)
    ) {
      return(
        "OAuthProvider: userinfo_id_token_match = TRUE requires userinfo_id_selector to be a function"
      )
    }
  }

  if (
    !is.numeric(self@leeway) ||
      length(self@leeway) != 1 ||
      !is.finite(self@leeway) ||
      self@leeway < 0
  ) {
    return(
      "OAuthProvider: leeway must be a single finite non-negative numeric value"
    )
  }

  pin_error <- tryCatch(
    {
      normalize_jwks_host_pin(self@jwks_host_allow_only, function(message) {
        stop(message, call. = FALSE)
      })
      NULL
    },
    error = conditionMessage
  )
  if (!is.null(pin_error)) {
    return(paste0("OAuthProvider: ", pin_error))
  }
  NULL
}

#' Check advertised algorithm names
#'
#' Accept omitted or empty vectors. For populated fields, report the first
#' invalid value in the supplied order.
#'
#' @param self The [OAuthProvider] being validated.
#' @param fields Algorithm metadata property names in validation order.
#' @return The first validation problem or `NULL`.
#' @keywords internal
#' @noRd
provider_algorithm_fields_problem <- function(self, fields) {
  for (field in fields) {
    algorithms <- S7::prop(self, field)
    if (length(algorithms) == 0L) {
      next
    }
    if (!is.character(algorithms)) {
      return(paste("OAuthProvider:", field, "must be a character vector"))
    }
    if (anyNA(algorithms) || !all(nzchar(algorithms))) {
      return(paste(
        "OAuthProvider:",
        field,
        "must contain only non-empty strings"
      ))
    }
  }
  NULL
}
