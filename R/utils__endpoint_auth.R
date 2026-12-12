# Endpoint authentication is resolved into a separate client used only to
# shape the outgoing request. Authorization and identity policies stay on the
# original client; they must not be revalidated against endpoint credentials.
endpoint_auth_config_problem <- function(config) {
  if (
    !is.list(config) ||
      (length(config) &&
        (is.null(names(config)) ||
          anyDuplicated(names(config)) ||
          !all(names(config) %in% c("par", "introspection", "revocation"))))
  ) {
    return(
      "endpoint_auth must be a named list of par/introspection/revocation settings"
    )
  }
  fields <- c(
    "token_auth_style",
    "client_id",
    "client_secret",
    "client_assertion_private_key",
    "client_assertion_private_key_kid",
    "client_assertion_alg",
    "client_assertion_audience",
    "client_assertion_typ",
    "extra_headers",
    "mtls_client_cert_file",
    "mtls_client_key_file",
    "mtls_client_key_password",
    "mtls_client_ca_file"
  )
  for (endpoint in names(config)) {
    entry <- config[[endpoint]]
    if (
      !is.list(entry) ||
        (length(entry) &&
          (is.null(names(entry)) ||
            anyDuplicated(names(entry)) ||
            !all(names(entry) %in% fields)))
    ) {
      return(paste0("endpoint_auth$", endpoint, " contains invalid fields"))
    }
    if (endpoint %in% c("token", "par") && "client_id" %in% names(entry)) {
      return(
        "endpoint_auth cannot change the authorization client_id for token or PAR"
      )
    }
    for (field in setdiff(
      names(entry),
      c("client_assertion_private_key", "extra_headers")
    )) {
      value <- entry[[field]]
      if (!is.character(value) || length(value) != 1L || is.na(value)) {
        return(paste0(
          "endpoint_auth$",
          endpoint,
          "$",
          field,
          " must be a string"
        ))
      }
    }
    if (
      "client_assertion_typ" %in%
        names(entry) &&
        !valid_client_assertion_typ(entry[["client_assertion_typ"]])
    ) {
      return(paste0(
        "endpoint_auth$",
        endpoint,
        "$client_assertion_typ must be a non-empty JWT media type"
      ))
    }
    headers <- entry[["extra_headers"]]
    if (
      !is.null(headers) &&
        (!is.character(headers) ||
          anyNA(headers) ||
          !is.null(http_headers_problem(headers)) ||
          (length(headers) &&
            (is.null(names(headers)) ||
              !all(nzchar(names(headers))) ||
              anyDuplicated(tolower(names(headers))) ||
              any(grepl("[[:cntrl:]]", c(names(headers), headers))) ||
              any(tolower(names(headers)) %in% c("authorization", "cookie")))))
    ) {
      return(
        "endpoint_auth extra_headers must be named, unique safe headers; configure credentials separately"
      )
    }
  }
  NULL
}

endpoint_auth_metadata_problem <- function(metadata) {
  if (
    !is.list(metadata) ||
      (length(metadata) &&
        (is.null(names(metadata)) ||
          anyDuplicated(names(metadata)) ||
          !all(names(metadata) %in% c("token", "introspection", "revocation"))))
  ) {
    return(
      "endpoint_auth_metadata must contain token, introspection or revocation metadata"
    )
  }
  fields <- c("methods", "signing_algs", "require_signing_algs")
  for (entry in metadata) {
    if (
      !is.list(entry) ||
        (length(entry) &&
          (is.null(names(entry)) ||
            anyDuplicated(names(entry)) ||
            !all(names(entry) %in% fields)))
    ) {
      return("endpoint_auth_metadata entries contain invalid fields")
    }
    if (
      "require_signing_algs" %in%
        names(entry) &&
        !is_scalar_logical(entry[["require_signing_algs"]])
    ) {
      return("endpoint_auth_metadata require_signing_algs must be logical")
    }
    for (value in entry[c("methods", "signing_algs")]) {
      if (
        !is.null(value) &&
          (!is.character(value) || anyNA(value) || !all(nzchar(value)))
      ) {
        return("endpoint_auth_metadata values must be string vectors or NULL")
      }
    }
    if ("none" %in% tolower(entry[["signing_algs"]])) {
      return("endpoint_auth_metadata signing algorithms must not include none")
    }
  }
  NULL
}

discover_endpoint_auth_metadata <- function(
  disc,
  oauth_only = FALSE,
  revocation_default = "client_secret_basic"
) {
  out <- list()
  # OIDC Discovery makes the token endpoint algorithm list optional.
  for (endpoint in c("token", "introspection", "revocation")) {
    methods <- disc[[paste0(endpoint, "_endpoint_auth_methods_supported")]]
    if (endpoint == "token") {
      methods <- methods %||% "client_secret_basic"
    } else if (endpoint == "revocation") {
      methods <- methods %||% revocation_default
    }
    methods <- unlist(methods, use.names = FALSE)
    algs <- unlist(
      disc[[paste0(endpoint, "_endpoint_auth_signing_alg_values_supported")]],
      use.names = FALSE
    )
    out[[endpoint]] <- list(methods = methods, signing_algs = algs)
    if (
      (endpoint != "token" || oauth_only) &&
        !length(algs) &&
        any(methods %in% c("private_key_jwt", "client_secret_jwt"))
    ) {
      out[[endpoint]][["require_signing_algs"]] <- TRUE
    }
  }
  out
}

endpoint_auth_signing_algs_problem <- function(provider, endpoint, style) {
  metadata_endpoint <- if (endpoint == "par") "token" else endpoint
  metadata <- provider@endpoint_auth_metadata[[metadata_endpoint]]
  if (
    !isTRUE(metadata[["require_signing_algs"]]) ||
      !style %in% c("private_key_jwt", "client_secret_jwt")
  ) {
    return(NULL)
  }
  algs <- if (metadata_endpoint == "token") {
    provider@token_endpoint_auth_signing_alg_values_supported
  } else {
    metadata[["signing_algs"]]
  }
  if (!length(algs)) {
    return(paste0(
      "JWT client authentication at the ",
      endpoint,
      " endpoint requires ",
      metadata_endpoint,
      "_endpoint_auth_signing_alg_values_supported metadata"
    ))
  }
  NULL
}

endpoint_auth_policy_digest <- function(config) {
  values <- lapply(config, function(entry) {
    key <- entry[["client_assertion_private_key"]]
    if (!is.null(key)) {
      entry[["client_assertion_private_key"]] <- openssl::write_pem(
        normalize_private_key_input(key)[["pubkey"]]
      )
    }
    entry
  })
  state_policy_value_digest(values)
}

#' Resolve the authentication style actually sent with PKCE
#'
#' A body request without a secret sends only the public client ID.
#' @param client OAuth client supplying the default credentials.
#' @param override Optional endpoint-specific credentials.
#' @return Normalized authentication style for these credentials.
#' @keywords internal
#' @noRd
effective_client_auth_style <- function(client, override = list()) {
  style <- normalize_token_auth_style(
    override[["token_auth_style"]] %||% client@provider@token_auth_style
  )
  secret <- override[["client_secret"]] %||% client@client_secret
  if (
    style == "body" &&
      isTRUE(client@provider@use_pkce) &&
      !is_valid_string(secret)
  ) {
    return("public")
  }
  style
}

# Pure method resolver: no temporary S7 mutation, signing probe or request.
resolve_endpoint_auth_method <- function(
  provider,
  endpoint,
  override = list(),
  client = NULL
) {
  # RFC 9126 section 2 applies the token endpoint's method list to PAR.
  metadata_endpoint <- if (endpoint == "par") "token" else endpoint
  methods <- provider@endpoint_auth_metadata[[metadata_endpoint]][["methods"]]
  style <- if (is.null(client)) {
    normalize_token_auth_style(
      override[["token_auth_style"]] %||% provider@token_auth_style
    )
  } else {
    effective_client_auth_style(client, override)
  }
  method <- switch(
    style,
    header = "client_secret_basic",
    body = "client_secret_post",
    public = "none",
    style
  )
  if (length(methods) && !method %in% methods) {
    # The token request always uses the registered method. Only secondary
    # endpoints can select another supported method for their own request.
    if (endpoint == "token" || style == "public") {
      return(list(
        style = style,
        problem = paste(style, "authentication method is not advertised")
      ))
    }
    if (
      is.null(override[["token_auth_style"]]) &&
        "client_secret_basic" %in% methods
    ) {
      style <- "header"
    } else if (
      is.null(override[["token_auth_style"]]) &&
        "client_secret_post" %in% methods
    ) {
      style <- "body"
    } else {
      return(list(
        style = style,
        problem = "authentication method is not advertised"
      ))
    }
  }
  list(
    style = style,
    problem = endpoint_auth_signing_algs_problem(provider, endpoint, style)
  )
}

endpoint_auth_client <- function(client, endpoint) {
  endpoint <- match.arg(
    endpoint,
    c("token", "par", "introspection", "revocation")
  )
  override <- client@endpoint_auth[[endpoint]] %||% list()
  if (endpoint == "token") {
    return(client)
  }
  provider <- client@provider
  endpoint_url <- switch(
    endpoint,
    token = provider@token_url,
    par = provider@par_url,
    introspection = provider@introspection_url,
    revocation = provider@revocation_url
  )
  if (!is_valid_string(endpoint_url)) {
    return(client)
  }
  S7::validate(client)
  metadata <- provider@endpoint_auth_metadata[[endpoint]]
  method <- resolve_endpoint_auth_method(provider, endpoint, override, client)
  if (!is.null(method[["problem"]])) {
    err_config(paste0(
      "endpoint_auth$",
      endpoint,
      ": ",
      method[["problem"]]
    ))
  }
  style <- method[["style"]]
  headers <- override[["extra_headers"]] %||%
    if (endpoint == "token") {
      provider@extra_token_headers
    } else {
      character()
    }
  algs <- if (endpoint %in% c("token", "par")) {
    provider@token_endpoint_auth_signing_alg_values_supported
  } else {
    metadata[["signing_algs"]] %||% character()
  }
  changes <- override[setdiff(
    names(override),
    c("token_auth_style", "extra_headers")
  )]
  if (
    length(algs) &&
      is.null(override[["client_assertion_alg"]]) &&
      !is_valid_string(client@client_assertion_alg) &&
      endpoint %in% c("introspection", "revocation")
  ) {
    preferred <- NA_character_
    compatible <- if (style == "client_secret_jwt") {
      secret <- changes[["client_secret"]] %||% client@client_secret
      compatible_hmac_assertion_algs(secret, algs)
    } else if (style == "private_key_jwt") {
      key <- normalize_private_key_input(
        changes[["client_assertion_private_key"]] %||%
          client@client_assertion_private_key
      )
      preferred <- choose_default_alg_for_private_key(key)
      Filter(
        function(alg) private_key_can_sign_jws_alg(key, alg, typ = "JWT"),
        algs
      )
    } else {
      character()
    }
    if (style %in% c("client_secret_jwt", "private_key_jwt")) {
      if (!length(compatible)) {
        err_config(paste0("No compatible assertion algorithm for ", endpoint))
      }
      # Discovery lists capabilities, not a preference order. Preserve the
      # key's usual default when advertised, even as signing support expands.
      changes[["client_assertion_alg"]] <- if (preferred %in% compatible) {
        preferred
      } else {
        compatible[[1]]
      }
    }
  }
  # Reuse the normal credential validators with an authentication-only client.
  # Copy only fields used by request authentication, assertion audiences and
  # certificate presentation. In particular, OIDC, JAR and SMART registration
  # constraints must not apply to another endpoint's secret or signing key.
  auth_provider <- OAuthProvider(
    name = provider@name,
    auth_url = provider@auth_url,
    token_url = provider@token_url,
    issuer = provider@issuer,
    infer_oidc_from_issuer = FALSE,
    use_pkce = provider@use_pkce,
    pkce_method = provider@pkce_method,
    par_url = provider@par_url,
    introspection_url = provider@introspection_url,
    revocation_url = provider@revocation_url,
    token_auth_style = style,
    extra_token_headers = headers,
    token_endpoint_auth_signing_alg_values_supported = algs,
    mtls_endpoint_aliases = provider@mtls_endpoint_aliases,
    mtls_client_certificate_bound_access_tokens = provider@mtls_client_certificate_bound_access_tokens
  )
  settings <- S7::props(client)[c(
    "client_id",
    "client_secret",
    "redirect_uri",
    "client_assertion_private_key",
    "client_assertion_private_key_kid",
    "client_assertion_alg",
    "client_assertion_audience",
    "client_assertion_typ",
    "mtls_client_cert_file",
    "mtls_client_key_file",
    "mtls_client_key_password",
    "mtls_client_ca_file",
    "mtls_certificate_bound_access_tokens",
    "mtls_require_observed_cnf"
  )]
  settings[names(changes)] <- changes
  do.call(OAuthClient, c(list(provider = auth_provider), settings))
}
