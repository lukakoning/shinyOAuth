# This file contains helpers for OpenID Connect discovery
# OpenID Connect discovery is the standard metadata document that tells a
# client which endpoints and settings a provider supports
# Used for building provider objects from that metadata and checking it for
# safety

# 1 OIDC discovery -------------------------------------------------------------

## 1.1 Provider construction ---------------------------------------------------

#' @title
#' Discover and create an OpenID Connect (OIDC) [OAuthProvider]
#'
#' @description
#' Supply your provider's issuer URL to create an [OAuthProvider] without
#' entering each service URL yourself. The helper downloads the provider's
#' discovery document (OpenID Connect Discovery) and enables OIDC login checks.
#' Pass the result to [oauth_client()].
#'
#' @details
#' This function makes a network request. Call it once during app setup, outside
#' `server()`. Copy the issuer URL exactly from your provider's configuration,
#' including any trailing slash. A full discovery-document URL is also accepted.
#'
#' Discovered token, UserInfo, introspection, and revocation endpoints are
#' copied into the provider when present. Discovering an introspection endpoint
#' does not itself require token introspection; set `introspect = TRUE` on
#' [oauth_client()] when login and refresh must perform that check.
#'
#' Discovery describes the service, not your app registration. Use the client ID
#' and secret or key issued for your app. If the registration is public (no
#' secret), explicitly select `token_auth_style = "public"`. Other authentication
#' choices and metadata restrictions are described below.
#'
#' @section Advanced authentication selection:
#' Automatic selection prefers `"header"`, then `"body"`, then `"public"` when
#' `none` is advertised and PKCE is enabled. JWT and mTLS methods require an
#' explicit choice. Selected methods must match the advertised metadata.
#' If `token_endpoint_auth_methods_supported` is absent, only the OIDC default
#' `client_secret_basic` (`"header"`) is assumed.
#'
#' @section Discovery validation:
#' The discovered issuer must match the requested identifier by default.
#' Endpoints must use HTTPS. Host allowlisting does not permit HTTP: local OIDC
#' development requires `options(shinyOAuth.allow_insecure_oidc_loopback = TRUE)`
#' and a loopback host. `options(shinyOAuth.allowed_hosts)` can further restrict
#' endpoint hosts. Signing-key hosts have their own policy: by default they must
#' match the issuer host; use `jwks_host_allow_only` for a known different host.
#'
#' The document must advertise the code flow (`response_types_supported`
#' includes `"code"`), non-empty `subject_types_supported`, signing algorithm
#' metadata, and a `jwks_uri` even when automatic ID token validation is disabled.
#' Standard OIDC requires RS256 in the signing metadata. Explicit
#' `id_token_profile = "fapi2"` instead requires a FAPI signing capability and
#' restricts negotiation to implemented FAPI algorithms. The permitted algorithms
#' are the intersection of the profile, `id_token_allowed_algs` and the
#' advertised algorithms. With no overlap, the FAPI policy fails at discovery.
#' Standard OIDC records the problem and [oauth_client()] raises it when
#' ID token validation or nonce checking is enabled.
#' Discovery keeps PKCE `S256` and errors when the
#' provider explicitly excludes it, unless you select `pkce_method = "plain"`.
#'
#' @section Advanced metadata:
#' Discovery also records capabilities for PAR, signed/encrypted requests,
#' JARM, DPoP, mTLS, and callback issuer identification. Client construction
#' checks the selected features against this metadata. See [oauth_provider()]
#' for individual fields and the [advanced security vignette](https://lukakoning.github.io/shinyOAuth/articles/advanced-security.html) for setup.
#'
#' When omitted by the provider, OIDC defaults apply: the JAR `request`
#' parameter is unsupported, request URIs are supported, request URI registration is not
#' required, and response modes are `c("query", "fragment")`. A mode still
#' has to be implemented by shinyOAuth to be usable. Caller-published request
#' URI registration must be arranged with the provider; discovery cannot check
#' your registration. PAR-issued handles do not need that client-hosted URI
#' registration.
#'
#' @param issuer The OIDC issuer base URL (including scheme), e.g.,
#'   "https://login.example.com". The standard discovery-document URL ending
#'   in `/.well-known/openid-configuration` is also accepted. Its discovered
#'   issuer must map back to that metadata location; the exact returned issuer,
#'   including any trailing slash, is retained for subsequent validation.
#' @param name Optional friendly provider name. Defaults to the issuer hostname
#' @param use_pkce Logical, whether to use PKCE for this provider. Defaults to
#'   TRUE. Public clients require PKCE. Setting FALSE also prevents automatic
#'   selection of public-client authentication; a confidential-client method
#'   must be available or explicitly configured instead.
#' @param use_nonce Logical, whether to use OIDC nonce. Defaults to TRUE
#' @param id_token_validation Logical, whether to validate ID tokens automatically
#'   for this provider. Defaults to TRUE
#' @param token_auth_style Authentication style for token requests: "header"
#'   (client_secret_basic), "body" (client_secret_post), or "public"
#'   (public client; send `client_id` only). The alias `"none"` is also
#'   accepted for `"public"`. If NULL (default), it is inferred conservatively
#'   from discovery: `"header"` (client_secret_basic) is preferred, followed by
#'   `"body"` (client_secret_post), then `"public"` if `none` is advertised and
#'   PKCE is enabled. Set `token_auth_style = "public"` explicitly for a public
#'   client registration. JWT methods (`"client_secret_jwt"`,
#'   `"private_key_jwt"`) and mTLS methods (`"tls_client_auth"`,
#'   `"self_signed_tls_client_auth"`) must be selected explicitly. See
#'   [oauth_provider()] for the supported methods and their credentials.
#' @param id_token_allowed_algs Character vector of allowed ID token signing algorithms.
#'  Defaults to a broad set of common algorithms, including RSA (RS*), ECDSA
#'  (ES*), Ed25519, and legacy EdDSA. If the discovery document advertises
#'  supported algorithms, the intersection of advertised and caller-provided
#'  algorithms is used to avoid runtime mismatches. If there's no overlap,
#'  the error occurs at discovery for `"fapi2"` or at client configuration
#'  for standard OIDC validation or nonce checks. Neither policy falls back.
#' @param id_token_profile ID-token algorithm policy: `"oidc"` (default)
#'  requires the standard RS256 discovery capability. `"fapi2"` accepts FAPI 2.0
#'  signing metadata without RS256 and restricts the negotiated algorithms to
#'  the implemented FAPI choices ES256, Ed25519 and EdDSA. Caller restrictions
#'  and advertised algorithms still apply. This selects only the ID-token
#'  algorithm policy; configure PAR, client authentication and sender constraint
#'  separately. It does not establish FAPI conformance.
#' @param allowed_token_types Character vector of allowed token types for
#'  access tokens issued by this provider. Defaults to 'Bearer'
#' @param jwks_host_issuer_match When TRUE (default), require the discovered
#'  JWKS host to match the issuer host exactly. `jwks_host_allow_only` takes
#'  precedence and can specify a different exact hostname. `FALSE` disables
#'  issuer-host matching.
#' @param issuer_match Character scalar controlling how strictly to validate the
#'  discovery document's `issuer` against the input `issuer`.
#'
#'  - `"url"` (default): require the issuer used for discovery to match
#'    exactly, including any trailing slash. For a full discovery URL input,
#'    require the discovered issuer's standard metadata location to match that URL.
#'  - `"host"`: compare only scheme + host.
#'  - `"none"`: skip issuer-consistency validation.
#' @param ... Additional fields passed to [oauth_provider()], including
#'   `pkce_method = "plain"` for compatibility with plain-only PKCE metadata.
#'
#' @return [OAuthProvider] object configured from discovery
#'
#' @example inst/examples/oauth_provider.R
#'
#' @param allowed_algs Compatibility alias for `id_token_allowed_algs`. Supply only one spelling.
#' @export
oauth_provider_oidc_discover <- function(
  issuer,
  name = NULL,
  use_pkce = TRUE,
  use_nonce = TRUE,
  id_token_validation = TRUE,
  token_auth_style = NULL,
  id_token_allowed_algs = c(
    "RS256",
    "RS384",
    "RS512",
    "ES256",
    "ES384",
    "ES512",
    "Ed25519",
    "EdDSA"
  ),
  allowed_token_types = c('Bearer'),
  jwks_host_issuer_match = TRUE,
  issuer_match = c("url", "host", "none"),
  ...,
  allowed_algs = NULL,
  id_token_profile = c("oidc", "fapi2")
) {
  if (".oauth_only" %in% ...names()) {
    err_input("Unsupported discovery argument")
  }
  id_token_profile <- match.arg(id_token_profile)
  allowed_algs <- resolve_argument_alias(
    id_token_allowed_algs,
    allowed_algs,
    missing(id_token_allowed_algs),
    missing(allowed_algs),
    "id_token_allowed_algs",
    "allowed_algs"
  )
  issuer_match <- match.arg(issuer_match)

  # Preserve an explicit nonce choice when ID token validation is disabled.
  if (
    missing(use_nonce) &&
      !missing(id_token_validation) &&
      isFALSE(id_token_validation)
  ) {
    use_nonce <- FALSE
  }

  provider_from_discovery(
    issuer,
    name,
    use_pkce,
    token_auth_style,
    allowed_token_types,
    ...,
    use_nonce = use_nonce,
    id_token_validation = id_token_validation,
    issuer_match = issuer_match,
    id_token_profile = id_token_profile,
    jwks_host_issuer_match = jwks_host_issuer_match,
    id_token_allowed_algs = allowed_algs,
    .oauth_only = FALSE
  )
}

#' Build a provider from authorization server metadata
#'
#' Fetch the metadata document and negotiate capabilities for the selected
#' protocol. OAuth discovery supplies no OpenID policy.
#'
#' @param issuer Issuer URL or OpenID configuration URL.
#' @param name Optional provider name.
#' @param use_pkce Whether to negotiate PKCE.
#' @param token_auth_style Requested token authentication method.
#' @param allowed_token_types Access token types accepted by the client.
#' @param ... Additional provider settings.
#' @param use_nonce Whether the login binds a nonce.
#' @param id_token_validation Whether to verify ID tokens.
#' @param issuer_match Issuer comparison policy.
#' @param id_token_profile Signing policy for ID tokens.
#' @param jwks_host_issuer_match Whether to pin the key set host to the issuer.
#' @param id_token_allowed_algs Signing algorithms before metadata negotiation.
#' @param allowed_algs Legacy algorithm argument accepted through OAuth
#'   discovery.
#' @param .oauth_only Use OAuth server metadata instead of OpenID configuration.
#' @param .revocation_default Default revocation authentication method.
#' @return An OAuthProvider with the negotiated settings.
#' @keywords internal
#' @noRd
provider_from_discovery <- function(
  issuer,
  name,
  use_pkce,
  token_auth_style,
  allowed_token_types,
  ...,
  use_nonce = FALSE,
  id_token_validation = FALSE,
  issuer_match = "url",
  id_token_profile = "oidc",
  jwks_host_issuer_match = TRUE,
  id_token_allowed_algs = c(
    "RS256",
    "RS384",
    "RS512",
    "ES256",
    "ES384",
    "ES512",
    "Ed25519",
    "EdDSA"
  ),
  allowed_algs = NULL,
  .oauth_only,
  .revocation_default = "client_secret_basic"
) {
  # OAuth accepts the legacy algorithm argument through its provider overrides.
  if (.oauth_only) {
    id_token_allowed_algs <- resolve_argument_alias(
      id_token_allowed_algs,
      allowed_algs,
      missing(id_token_allowed_algs),
      missing(allowed_algs),
      "id_token_allowed_algs",
      "allowed_algs"
    )
  }
  allowed_algs <- id_token_allowed_algs
  userinfo_default_algs <- allowed_algs
  if (identical(id_token_profile, "fapi2")) {
    fapi_algs <- c("ES256", "ED25519", "EDDSA")
    allowed_algs <- intersect(toupper(allowed_algs), fapi_algs)
    if (!length(allowed_algs)) {
      err_config("No supported FAPI 2.0 ID-token algorithms allowed")
    }
  }
  original_input <- issuer
  if (!.oauth_only) {
    issuer <- .discover_normalize_issuer_input(issuer)
  }
  document_input <- !identical(original_input, issuer)

  # 1) Validate issuer input
  .discover_assert_valid_issuer(issuer)

  # 2) Build and fetch discovery document
  req <- if (.oauth_only) {
    .discover_build_oauth_request(issuer)
  } else {
    .discover_build_request(issuer)
  }
  resp <- .discover_fetch_response(req, issuer)

  # 3) Parse JSON and normalize to list
  disc <- .discover_parse_json(resp)
  .discover_validate_jose_metadata(disc)

  # 3a) Reject incomplete or malformed required OIDC Provider Metadata.
  .discover_validate_required_metadata(
    disc,
    id_token_profile,
    oauth_only = .oauth_only
  )

  # 4) Extract key endpoints
  endpoints <- .discover_extract_endpoints(disc)

  # 5) Resolve issuer (prefer discovery) and normalize host
  expected_issuer <- issuer
  if (document_input && identical(issuer_match, "url")) {
    # Discovery §4.1 removes the issuer's terminal slash when constructing the
    # metadata URL. That URL cannot distinguish the two exact identifiers.
    .discover_assert_valid_issuer(disc[["issuer"]])
    if (!identical(rtrim_slash(disc[["issuer"]]), issuer)) {
      err_config(
        "OIDC discovery issuer mismatch: issuer does not map to the requested metadata location",
        context = list(claim = "iss", reason = "discovery_issuer_mismatch")
      )
    }
    expected_issuer <- disc[["issuer"]]
  }
  iss <- validate_discovery_issuer(
    issuer_input = expected_issuer,
    issuer_discovered = disc[["issuer"]],
    issuer_match = issuer_match
  )
  parsed_iss <- httr2::url_parse(iss)
  iss_host <- .discover_normalize_host(
    parsed_iss[["hostname"]] %||% err_parse("Invalid issuer host")
  )

  # 6) Determine allowed hosts and validate endpoints
  allowed_hosts_vec <- .discover_allowed_hosts()
  .discover_validate_endpoints(endpoints, allowed_hosts_vec)

  # 6a) Read caller overrides before JWKS host-policy checks.
  dots <- list(...)
  jwks_host_allow_only <- normalize_jwks_host_pin(dots[[
    "jwks_host_allow_only"
  ]])

  .discover_validate_jwks_uri(
    disc = disc,
    allowed_hosts_vec = allowed_hosts_vec,
    jwks_host_allow_only = jwks_host_allow_only
  )

  # 8) Enforce JWKS host pinning if enabled or explicitly configured.
  if (isTRUE(jwks_host_issuer_match) || is_valid_string(jwks_host_allow_only)) {
    .discover_enforce_jwks_pinning(
      disc = disc,
      iss = iss,
      iss_host = iss_host,
      allowed_hosts_vec = allowed_hosts_vec,
      jwks_host_allow_only = jwks_host_allow_only,
      jwks_host_issuer_match = jwks_host_issuer_match
    )
  }

  # 9) Infer token auth style when not set
  token_auth_style <- .discover_infer_token_auth_style(
    token_auth_style,
    disc,
    use_pkce,
    iss,
    endpoints[["token_url"]]
  )

  # 10) Resolve PKCE method against discovery metadata
  if (
    .oauth_only &&
      isTRUE(use_pkce) &&
      is.null(disc[["code_challenge_methods_supported"]]) &&
      is.null(dots[["pkce_method"]])
  ) {
    warn_pkg(
      "OAuth discovery omits code_challenge_methods_supported",
      c(
        "i" = "PKCE remains enabled. Confirm server support before setting pkce_method = 'S256'."
      ),
      class = "shinyOAuth_pkce_not_advertised"
    )
  }
  pkce_method <- .discover_resolve_pkce_method(
    disc = disc,
    use_pkce = use_pkce,
    iss = iss,
    iss_host = iss_host,
    pkce_method = dots[["pkce_method"]] %||% NULL
  )

  # UserInfo has independent discovery metadata and must retain the caller's
  # policy before the ID-token intersection narrows it.
  userinfo_allowed_algs <- toupper(
    dots[["userinfo_allowed_algs"]] %||% userinfo_default_algs
  )
  userinfo_allowed_algs <- intersect(
    userinfo_allowed_algs,
    c("RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "ED25519", "EDDSA")
  )
  if (!is.null(disc[["userinfo_signing_alg_values_supported"]])) {
    userinfo_allowed_algs <- intersect(
      userinfo_allowed_algs,
      toupper(unlist(
        disc[["userinfo_signing_alg_values_supported"]],
        use.names = FALSE
      ))
    )
  }
  dots[["userinfo_allowed_algs"]] <- userinfo_allowed_algs

  discovery_problems <- character()
  if (!.oauth_only) {
    if (isFALSE(disc[["claims_parameter_supported"]])) {
      discovery_problems[["claims_parameter_supported"]] <-
        "The provider advertises no support for the OIDC claims parameter"
    }
    allowed_algs <- .discover_negotiate_algs(allowed_algs, disc)
    if (!length(allowed_algs)) {
      problem <- "No supported ID token signing algorithms found via OIDC discovery"
      if (identical(id_token_profile, "fapi2")) {
        err_config(problem)
      }
      discovery_problems[["id_token_signing_alg_values_supported"]] <- problem
    }
  }
  par_required <- .discover_parse_optional_boolean(
    disc,
    "require_pushed_authorization_requests"
  )
  request_object_signing_alg_values_supported <- toupper(as.character(
    unlist(
      disc[["request_object_signing_alg_values_supported"]] %||% character(0),
      use.names = FALSE
    )
  ))
  request_object_encryption_alg_values_supported <- toupper(as.character(
    unlist(
      disc[["request_object_encryption_alg_values_supported"]] %||%
        character(0),
      use.names = FALSE
    )
  ))
  request_object_encryption_enc_values_supported <- toupper(as.character(
    unlist(
      disc[["request_object_encryption_enc_values_supported"]] %||%
        character(0),
      use.names = FALSE
    )
  ))
  signed_request_object_required <- .discover_parse_optional_boolean(
    disc,
    "require_signed_request_object"
  )
  request_parameter_supported <- .discover_parse_nullable_boolean(
    disc,
    "request_parameter_supported",
    default = FALSE
  )
  request_uri_parameter_supported <- .discover_parse_nullable_boolean(
    disc,
    "request_uri_parameter_supported",
    default = TRUE
  )
  request_uri_registration_required <- .discover_parse_nullable_boolean(
    disc,
    "require_request_uri_registration",
    default = FALSE
  )
  response_modes_supported <- as.character(unlist(
    disc[["response_modes_supported"]] %||% c("query", "fragment"),
    use.names = FALSE
  ))
  jarm <- .discover_jarm_metadata(disc)
  discovery_problems <- c(discovery_problems, jarm[["problems"]])
  token_endpoint_auth_signing_alg_values_supported <- toupper(as.character(
    unlist(
      disc[["token_endpoint_auth_signing_alg_values_supported"]] %||%
        character(0),
      use.names = FALSE
    )
  ))
  dpop_signing_alg_values_supported <- toupper(as.character(
    unlist(
      disc[["dpop_signing_alg_values_supported"]] %||% character(0),
      use.names = FALSE
    )
  ))
  authorization_response_iss_parameter_supported <-
    .discover_parse_optional_boolean(
      disc,
      "authorization_response_iss_parameter_supported"
    )
  mtls_endpoint_aliases <- .discover_extract_mtls_endpoint_aliases(disc)
  untrusted_aliases <- .discover_untrusted_mtls_aliases(
    mtls_endpoint_aliases,
    allowed_hosts_vec
  )
  for (alias in untrusted_aliases) {
    discovery_problems[[paste0("mtls_endpoint_aliases.", alias)]] <- paste0(
      "Discovered mTLS endpoint alias ",
      alias,
      " is outside the allowed hosts"
    )
    mtls_endpoint_aliases[[alias]] <- NULL
  }
  tls_client_certificate_bound_access_tokens <-
    .discover_parse_optional_boolean(
      disc,
      "tls_client_certificate_bound_access_tokens"
    )

  # 11b) Forward caller ... args (e.g. userinfo_signed_jwt_required)
  #      Note: userinfo_signing_alg_values_supported in discovery indicates
  #      provider *capability*, not that every client receives signed JWTs.
  #      Whether the userinfo response is application/jwt depends on per-client
  #      configuration at the provider. Therefore we do NOT auto-enable
  #      userinfo_signed_jwt_required from discovery; callers must opt in.
  dots[["pkce_method"]] <- pkce_method

  # 12) Default provider name from issuer when needed
  name <- .discover_default_name(name, iss)

  # 13) Construct provider. Allow explicit caller overrides in ... to replace
  # discovered defaults without passing duplicate named formals through do.call().
  provider_args <- list(
    name = name,
    auth_url = endpoints[["auth_url"]],
    token_url = endpoints[["token_url"]],
    userinfo_url = endpoints[["userinfo_url"]],
    introspection_url = endpoints[["introspection_url"]],
    revocation_url = endpoints[["revocation_url"]],
    par_url = endpoints[["par_url"]],
    jwks_uri = disc[["jwks_uri"]] %||% NA_character_,
    par_required = par_required,
    request_object_signing_alg_values_supported = request_object_signing_alg_values_supported,
    request_object_encryption_alg_values_supported = request_object_encryption_alg_values_supported,
    request_object_encryption_enc_values_supported = request_object_encryption_enc_values_supported,
    signed_request_object_required = signed_request_object_required,
    request_parameter_supported = request_parameter_supported,
    request_uri_parameter_supported = request_uri_parameter_supported,
    request_uri_registration_required = request_uri_registration_required,
    response_modes_supported = response_modes_supported,
    token_endpoint_auth_signing_alg_values_supported = token_endpoint_auth_signing_alg_values_supported,
    endpoint_auth_metadata = discover_endpoint_auth_metadata(
      disc,
      .oauth_only,
      .revocation_default
    ),
    dpop_signing_alg_values_supported = dpop_signing_alg_values_supported,
    authorization_response_iss_parameter_supported = authorization_response_iss_parameter_supported,
    mtls_endpoint_aliases = mtls_endpoint_aliases,
    mtls_client_certificate_bound_access_tokens = tls_client_certificate_bound_access_tokens,
    issuer = iss,
    infer_oidc_from_issuer = TRUE,
    issuer_match = issuer_match,
    use_nonce = use_nonce,
    id_token_validation = id_token_validation,
    use_pkce = use_pkce,
    token_auth_style = token_auth_style,
    allowed_algs = allowed_algs,
    allowed_token_types = allowed_token_types,
    jwks_host_issuer_match = jwks_host_issuer_match
  )
  provider_args <- c(provider_args, jarm[["values"]])
  duplicate_dot_names <- intersect(
    names(provider_args),
    names(dots) %||% character(0)
  )
  if (length(duplicate_dot_names) > 0) {
    provider_args[duplicate_dot_names] <- NULL
  }
  provider_args[["infer_oidc_from_issuer"]] <- !.oauth_only
  dots[["infer_oidc_from_issuer"]] <- NULL

  provider <- do.call(oauth_provider, c(provider_args, dots))
  if (length(discovery_problems)) {
    provider@discovery_problems <- discovery_problems
  }
  provider
}

# 2 Discovery helpers ----------------------------------------------------------

## 2.1 Input validation --------------------------------------------------------

#' Internal: normalize issuer or discovery URL input
#'
#' Used by [oauth_provider_oidc_discover()] before validation so callers can
#' pass either an issuer base URL or the standard OIDC discovery-document URL.
#'
#' @param issuer Issuer or discovery URL string.
#' @return Issuer base URL string. Returns the input unchanged unless it ends
#'   with `/.well-known/openid-configuration` (optionally with one trailing
#'   slash).
#'
#' @keywords internal
#' @noRd
.discover_normalize_issuer_input <- function(issuer) {
  if (!is.character(issuer) || length(issuer) != 1L || is.na(issuer)) {
    return(issuer)
  }

  suffix <- "/.well-known/openid-configuration"
  discovery_url <- if (endsWith(issuer, "/")) {
    substr(issuer, 1L, nchar(issuer) - 1L)
  } else {
    issuer
  }

  if (!endsWith(discovery_url, suffix)) {
    return(issuer)
  }

  substr(discovery_url, 1L, nchar(discovery_url) - nchar(suffix))
}

#' Internal: validate issuer input
#'
#' Used by [oauth_provider_oidc_discover()] before any network call is made.
#'
#' @param issuer Issuer URL string.
#' @return Invisibly returns `TRUE` on success. Otherwise this function raises a
#'   typed input or configuration error.
#'
#' @keywords internal
#' @noRd
.discover_assert_valid_issuer <- function(issuer) {
  if (!is_valid_string(issuer)) {
    err_input("issuer must be a non-empty URL")
  }

  parsed <- try(httr2::url_parse(issuer), silent = TRUE)
  if (
    inherits(parsed, "try-error") ||
      !nzchar((parsed[["scheme"]] %||% "")) ||
      !nzchar((parsed[["hostname"]] %||% ""))
  ) {
    err_input(
      c(
        "x" = "issuer must be an absolute URL (including scheme and hostname)",
        "i" = paste0("Got issuer: ", as.character(issuer))
      )
    )
  }

  .discover_require_https(
    issuer,
    label = "OIDC issuer",
    input_error = TRUE
  )

  if (!is_ok_host(issuer)) {
    err_input(
      c(
        "x" = "issuer is not an allowed host",
        "i" = paste0("Got issuer: ", as.character(issuer)),
        "i" = "See `?is_ok_host` for help"
      )
    )
  }

  if (
    grepl("?", issuer, fixed = TRUE) ||
      has_uri_fragment(issuer)
  ) {
    err_input(
      c(
        "x" = "issuer must not contain query or fragment components",
        "i" = paste0("Got issuer: ", as.character(issuer))
      )
    )
  }

  invisible(TRUE)
}

#' Internal: build httr2 request for discovery
#'
#' Used by [oauth_provider_oidc_discover()] after the issuer has been validated.
#'
#' @param issuer Issuer URL string.
#' @return httr2 request object for the discovery document.
#'
#' @keywords internal
#' @noRd
.discover_build_request <- function(issuer) {
  disco_url <- paste0(rtrim_slash(issuer), "/.well-known/openid-configuration")

  req <- httr2::request(disco_url) |>
    httr2::req_error(is_error = function(resp) FALSE) |>
    httr2::req_headers(Accept = "application/json") |>
    add_req_defaults() |>
    req_no_redirect()

  req
}


## 2.2 Transport and parsing ---------------------------------------------------

#' Internal: fetch discovery response with retry and structured errors
#'
#' Used by [oauth_provider_oidc_discover()] to execute the discovery HTTP request.
#'
#' @param req httr2 request object.
#' @param issuer Issuer string used for error context.
#' @return Successful httr2 response. Otherwise this function raises a typed
#'   HTTP error.
#'
#' @keywords internal
#' @noRd
.discover_fetch_response <- function(req, issuer) {
  resp <- try(req_with_retry(req), silent = TRUE)

  if (inherits(resp, "try-error")) {
    cnd <- attr(resp, "condition", exact = TRUE)
    while (!is.null(cnd) && !is.null(cnd[["parent"]])) {
      cnd <- cnd[["parent"]]
    }
    msg <- try(conditionMessage(cnd), silent = TRUE)
    discovery_url <- try(
      as.character(req[["url"]]),
      silent = TRUE
    )
    err_http(
      c("x" = "Failed to fetch OIDC discovery document"),
      resp = NULL,
      context = list(
        issuer = issuer,
        discovery_url = if (!inherits(discovery_url, "try-error")) {
          discovery_url
        } else {
          NULL
        },
        transport_error = if (!inherits(msg, "try-error")) {
          as.character(msg)
        } else {
          NULL
        }
      )
    )
  }

  # Security: reject redirect responses to prevent bypassing host validation
  reject_redirect_response(resp, context = "oidc_discovery")

  if (httr2::resp_status(resp) != 200L) {
    err_http(
      c("x" = "Failed to fetch OIDC discovery document"),
      resp,
      context = list(issuer = issuer)
    )
  }

  resp
}

#' Internal: parse discovery JSON and normalize to list
#'
#' Used by [oauth_provider_oidc_discover()] after a successful discovery fetch.
#'
#' @param resp Discovery HTTP response.
#' @return Parsed discovery document as a named list.
#'
#' @keywords internal
#' @noRd
.discover_parse_json <- function(resp) {
  check_resp_body_size(resp, context = "oidc_discovery")
  ct <- tolower(httr2::resp_header(resp, "content-type") %||% "")

  if (!grepl("^application/json(?:\\s*;|$)", ct, perl = TRUE)) {
    err_parse(
      "Discovery response was not JSON",
      context = list(content_type = ct)
    )
  }

  body <- httr2::resp_body_string(resp)
  reject_duplicate_json_object_members(body, "Discovery JSON")
  disc <- try(jsonlite::parse_json(body, simplifyVector = FALSE), silent = TRUE)

  if (inherits(disc, "try-error")) {
    err_parse(c("x" = "Failed to parse discovery JSON"))
  }

  if (is.data.frame(disc)) {
    disc <- as.list(disc)
  }
  if (!is.list(disc)) {
    err_parse(c("x" = "Discovery JSON did not parse to an object"))
  }

  disc
}

#' Internal: validate required discovery metadata for the selected protocol
#'
#' Enforces the mandatory metadata and capabilities needed by shinyOAuth's
#' Authorization Code Flow before any discovered values are used.
#'
#' @param disc Parsed discovery document.
#' @return Invisibly returns `TRUE` on success. Otherwise this function raises
#'   a parse error.
#'
#' @keywords internal
#' @noRd
.discover_validate_required_metadata <- function(
  disc,
  id_token_profile = "oidc",
  oauth_only = FALSE
) {
  response_types <- .discover_require_string_array(
    disc,
    "response_types_supported"
  )
  if (!("code" %in% response_types)) {
    err_parse(
      c(
        "x" = "Discovery response_types_supported must include code",
        "i" = "shinyOAuth implements the OpenID Connect Authorization Code Flow"
      ),
      context = list(response_types_supported = response_types)
    )
  }

  if (!oauth_only) {
    .discover_require_string_array(disc, "subject_types_supported")

    signing_algs <- .discover_require_string_array(
      disc,
      "id_token_signing_alg_values_supported"
    )
    required_algs <- if (identical(id_token_profile, "fapi2")) {
      c("PS256", "ES256", "Ed25519", "EdDSA")
    } else {
      "RS256"
    }
    if (!any(required_algs %in% signing_algs)) {
      err_parse(
        c(
          "x" = paste(
            "Discovery id_token_signing_alg_values_supported must include",
            paste(required_algs, collapse = " or ")
          )
        ),
        context = list(
          id_token_signing_alg_values_supported = signing_algs
        )
      )
    }

    jwks_uri <- disc[["jwks_uri"]] %||% ""
    if (!is_valid_string(jwks_uri) || !nzchar(trimws(jwks_uri))) {
      err_parse(
        "Discovery missing required jwks_uri metadata",
        context = list(jwks_uri = jwks_uri)
      )
    }
  }
  if (
    oauth_only &&
      "none" %in%
        unlist(disc[["token_endpoint_auth_signing_alg_values_supported"]])
  ) {
    err_parse(
      "OAuth discovery must not advertise none for JWT client authentication"
    )
  }
  if (
    oauth_only &&
      "jwks_uri" %in% names(disc) &&
      !is_valid_string(disc[["jwks_uri"]])
  ) {
    err_parse("OAuth discovery jwks_uri must be a non-empty URL string")
  }

  # OIDC Discovery 4.2 requires zero-element claims to be omitted. In
  # particular, an empty auth-method list must not become an unrestricted set.
  if ("token_endpoint_auth_methods_supported" %in% names(disc)) {
    .discover_require_string_array(
      disc,
      "token_endpoint_auth_methods_supported"
    )
  }

  optional_string_arrays <- c(
    "scopes_supported",
    "response_modes_supported",
    "grant_types_supported",
    "acr_values_supported",
    "display_values_supported",
    "claim_types_supported",
    "claims_supported",
    "claims_locales_supported",
    "ui_locales_supported",
    "code_challenge_methods_supported",
    "introspection_endpoint_auth_methods_supported",
    "revocation_endpoint_auth_methods_supported",
    DISCOVERY_OPTIONAL_JOSE_FIELDS
  )
  for (field in optional_string_arrays) {
    .discover_validate_optional_string_array(disc, field)
  }
  if (
    "grant_types_supported" %in%
      names(disc) &&
      !"authorization_code" %in% disc[["grant_types_supported"]]
  ) {
    err_parse("Discovery grant_types_supported must include authorization_code")
  }

  invisible(TRUE)
}

# Record conflicts for the client that selects the affected JARM feature.
.discover_jarm_metadata <- function(disc) {
  values <- list()
  problems <- character()
  for (kind in c("signing_alg", "encryption_alg", "encryption_enc")) {
    registered <- paste0("authorization_", kind, "_values_supported")
    legacy <- paste0("jarm_", kind, "_values_supported")
    supported <- as.character(unlist(disc[[registered]], use.names = FALSE))
    alias <- as.character(unlist(disc[[legacy]], use.names = FALSE))
    if (
      !is.null(disc[[registered]]) &&
        !is.null(disc[[legacy]]) &&
        !setequal(supported, alias)
    ) {
      problems[[legacy]] <- paste(
        "Conflicting discovery metadata:",
        registered,
        "and",
        legacy
      )
    }
    values[[legacy]] <- if (is.null(disc[[registered]])) alias else supported
  }
  list(values = values, problems = problems)
}

#' Internal: require HTTPS for OIDC metadata URLs
#'
#' OIDC normally requires HTTPS. A loopback-only exception is available for
#' local development, but must be enabled independently from the package's
#' general HTTP host policy.
#'
#' @param url URL to validate.
#' @param label Human-readable URL label.
#' @param input_error Whether to raise an input rather than configuration error.
#' @return Invisibly returns `TRUE`.
#' @keywords internal
#' @noRd
.discover_require_https <- function(url, label, input_error = FALSE) {
  if (length(url) == 1L && (is.na(url) || !nzchar(url))) {
    return(invisible(TRUE))
  }

  parsed <- try(httr2::url_parse(url), silent = TRUE)
  scheme <- if (!inherits(parsed, "try-error")) {
    tolower(parsed[["scheme"]] %||% "")
  } else {
    ""
  }
  if (identical(scheme, "https")) {
    return(invisible(TRUE))
  }

  host <- if (!inherits(parsed, "try-error")) {
    .discover_normalize_host(parsed[["hostname"]] %||% "")
  } else {
    ""
  }
  development_exception <- isTRUE(getOption(
    "shinyOAuth.allow_insecure_oidc_loopback",
    FALSE
  )) &&
    host %in% c("localhost", "127.0.0.1", "::1", "[::1]")
  if (development_exception && identical(scheme, "http")) {
    return(invisible(TRUE))
  }

  message <- c(
    protocol_diagnostic_message(paste(label, "must use HTTPS"), url),
    "i" = paste(
      "For loopback development only, set",
      "options(shinyOAuth.allow_insecure_oidc_loopback = TRUE)."
    )
  )
  if (isTRUE(input_error)) {
    err_input(message)
  }
  err_config(message)
}

#' Internal: validate an optional JSON string array in discovery metadata
#'
#' @param disc Parsed discovery document.
#' @param field Metadata member name.
#' @return Character vector containing the validated values, or an empty
#'   vector when the member is absent.
#' @keywords internal
#' @noRd
.discover_validate_optional_string_array <- function(disc, field) {
  if (!field %in% names(disc)) {
    return(character())
  }

  value <- disc[[field]]
  valid <- is.list(value) &&
    is.null(names(value)) &&
    all(vapply(
      value,
      function(item) {
        is_valid_string(item) && nzchar(trimws(item))
      },
      logical(1)
    ))

  if (!valid) {
    err_parse(
      paste0(
        "Discovery ",
        field,
        " must be a JSON array of non-empty strings"
      ),
      context = stats::setNames(list(value), field)
    )
  }

  as.character(unlist(value, use.names = FALSE))
}

#' Internal: require a non-empty JSON string array in discovery metadata
#'
#' @param disc Parsed discovery document.
#' @param field Metadata member name.
#' @return Character vector containing the validated array values.
#'
#' @keywords internal
#' @noRd
.discover_require_string_array <- function(disc, field) {
  value <- disc[[field]]
  valid <- is.list(value) &&
    length(value) > 0L &&
    is.null(names(value)) &&
    all(vapply(
      value,
      function(item) is_valid_string(item) && nzchar(trimws(item)),
      logical(1)
    ))

  if (!valid) {
    err_parse(
      paste0(
        "Discovery ",
        field,
        " must be a non-empty JSON array of non-empty strings"
      ),
      context = stats::setNames(list(value), field)
    )
  }

  unlist(value, use.names = FALSE)
}

#' Internal: extract endpoints from discovery doc
#'
#' Used by [oauth_provider_oidc_discover()] to pull the provider URLs it needs later.
#'
#' @param disc Parsed discovery document.
#' @return Named list of endpoint URLs and PAR metadata.
#'
#' @keywords internal
#' @noRd
.discover_extract_endpoints <- function(disc) {
  auth_url <- disc[["authorization_endpoint"]] %||%
    err_parse("Discovery missing authorization_endpoint")

  token_url <- disc[["token_endpoint"]] %||%
    err_parse(c("x" = "Discovery missing token_endpoint"))

  userinfo_url <- disc[["userinfo_endpoint"]] %||% NA_character_

  introspection_url <- disc[["introspection_endpoint"]] %||% NA_character_

  revocation_url <- disc[["revocation_endpoint"]] %||% NA_character_

  par_url <- disc[["pushed_authorization_request_endpoint"]] %||% NA_character_

  par_required <- .discover_parse_optional_boolean(
    disc,
    "require_pushed_authorization_requests"
  )

  if (par_required && !is_valid_string(par_url)) {
    err_parse(
      "Discovery requires PAR but is missing pushed_authorization_request_endpoint"
    )
  }

  list(
    auth_url = auth_url,
    token_url = token_url,
    userinfo_url = userinfo_url,
    introspection_url = introspection_url,
    revocation_url = revocation_url,
    par_url = par_url
  )
}


## 2.3 Endpoint and host policy ------------------------------------------------

#' Internal: normalize and sanitize hostname
#'
#' Used by the host-policy helpers in this file so host comparisons are consistent.
#'
#' @param host Host string to normalize.
#' @return Normalized lowercase host string.
#'
#' @keywords internal
#' @noRd
.discover_normalize_host <- function(host) {
  h <- tolower(trimws(as.character(host %||% "")))
  sub("\\.$", "", h)
}

#' Internal: compute the host allowlist used during OIDC discovery
#'
#' Used by [oauth_provider_oidc_discover()] before validating discovered endpoints.
#'
#' Returns the package-level `shinyOAuth.allowed_hosts` restriction when it is
#' configured. Otherwise returns `NULL`, leaving endpoints subject to the
#' general secure-host policy without imposing a same-host restriction.
#'
#' @return Host vector that discovery is allowed to trust.
#' @keywords internal
#' @noRd
.discover_allowed_hosts <- function() {
  opt_allowed <- getOption("shinyOAuth.allowed_hosts", default = NULL)

  if (!is.null(opt_allowed) && length(opt_allowed) > 0) {
    return(opt_allowed)
  }

  NULL
}

#' Internal: validate all endpoints against host policy
#'
#' Used by [oauth_provider_oidc_discover()] after endpoint extraction.
#'
#' @param endpoints Endpoint list.
#' @param allowed_hosts_vec Allowed host vector.
#' @return Invisibly returns `TRUE` on success. Otherwise this function raises a
#'   host-policy error.
#'
#' @keywords internal
#' @noRd
.discover_validate_endpoints <- function(endpoints, allowed_hosts_vec) {
  labels <- c(
    auth_url = "OIDC authorization endpoint",
    token_url = "OIDC token endpoint",
    userinfo_url = "OIDC UserInfo endpoint",
    introspection_url = "OIDC introspection endpoint",
    revocation_url = "OIDC revocation endpoint",
    par_url = "OIDC pushed authorization request endpoint"
  )
  for (name in names(labels)) {
    .discover_require_https(endpoints[[name]], labels[[name]])
  }

  validate_endpoint(endpoints[["auth_url"]], allowed_hosts_vec)
  validate_endpoint(endpoints[["token_url"]], allowed_hosts_vec)
  validate_endpoint(
    endpoints[["userinfo_url"]],
    allowed_hosts_vec
  )
  validate_endpoint(
    endpoints[["introspection_url"]],
    allowed_hosts_vec
  )
  validate_endpoint(
    endpoints[["revocation_url"]],
    allowed_hosts_vec
  )
  validate_endpoint(endpoints[["par_url"]], allowed_hosts_vec)

  invisible(TRUE)
}


## 2.4 Capability negotiation --------------------------------------------------

#' Internal: validate jwks_uri against the discovery URL policy
#'
#' Used by [oauth_provider_oidc_discover()] to fail fast when discovery returns
#' a malformed or disallowed JWKS URL.
#'
#' @param disc Discovery document.
#' @param allowed_hosts_vec Allowed host vector used for endpoint validation.
#' @param jwks_host_allow_only Optional exact JWKS host override.
#' @return Invisibly returns `TRUE` on success. Otherwise this function raises a
#'   configuration error.
#'
#' @keywords internal
#' @noRd
.discover_validate_jwks_uri <- function(
  disc,
  allowed_hosts_vec,
  jwks_host_allow_only = NULL
) {
  jwks_uri <- disc[["jwks_uri"]] %||% ""
  if (!nzchar(jwks_uri)) {
    return(invisible(TRUE))
  }

  .discover_require_https(jwks_uri, "OIDC JWKS URI")

  jwks_allowed_hosts <- allowed_hosts_vec
  if (is_valid_string(jwks_host_allow_only)) {
    pinned_host <- tolower(trimws(jwks_host_allow_only))
    if (grepl("://", pinned_host, fixed = TRUE)) {
      pinned_host <- parse_url_host(
        pinned_host,
        label = "jwks_host_allow_only"
      )
    }
    pinned_host <- sub("\\.$", "", pinned_host)
    jwks_allowed_hosts <- unique(c(jwks_allowed_hosts, pinned_host))
  }

  validate_endpoint(jwks_uri, jwks_allowed_hosts)
  invisible(TRUE)
}

#' Internal: enforce JWKS pinning per issuer/allowed hosts
#'
#' Used by [oauth_provider_oidc_discover()] to make sure signing keys come from an allowed host.
#'
#' @param disc Discovery document.
#' @param iss Issuer string.
#' @param iss_host Normalized issuer host.
#' @param allowed_hosts_vec Allowed host vector used for endpoint validation.
#' @param jwks_host_allow_only Optional exact JWKS host override.
#' @param jwks_host_issuer_match Whether JWKS host must match the issuer host.
#' @return Invisibly returns `TRUE` on success. Otherwise this function raises a
#'   configuration error.
#'
#' @keywords internal
#' @noRd
.discover_enforce_jwks_pinning <- function(
  disc,
  iss,
  iss_host,
  allowed_hosts_vec,
  jwks_host_allow_only = NULL,
  jwks_host_issuer_match = TRUE
) {
  jwks_uri <- disc[["jwks_uri"]] %||% ""
  if (!nzchar(jwks_uri)) {
    return(invisible(TRUE))
  }

  validate_jwks_host_matches_issuer(
    issuer = iss,
    jwks_uri = jwks_uri,
    check_host = jwks_host_issuer_match,
    pinned_host = jwks_host_allow_only
  )
}

#' Internal: infer token auth style from discovery
#'
#' Used by [oauth_provider_oidc_discover()] when the caller did not choose a token auth style explicitly.
#'
#' @param token_auth_style Requested token auth style, or `NULL`.
#' @param disc Discovery document.
#' @param use_pkce Whether PKCE is enabled for the client.
#' @param iss Discovery issuer.
#' @param token_url Token endpoint URL from discovery.
#' @return Normalized token auth style. Otherwise this function raises a
#'   configuration error.
#'
#' @keywords internal
#' @noRd
.discover_infer_token_auth_style <- function(
  token_auth_style,
  disc,
  use_pkce,
  iss,
  token_url
) {
  # OIDC Discovery 3 defines Basic as the default when this field is omitted.
  # Apply it before validating an explicit choice as well as before inference.
  methods <- disc[["token_endpoint_auth_methods_supported"]] %||%
    "client_secret_basic"
  methods <- as.character(methods)

  if (!is.null(token_auth_style)) {
    return(.discover_validate_requested_token_auth_style(
      token_auth_style = token_auth_style,
      methods = methods,
      use_pkce = use_pkce,
      iss = iss,
      token_url = token_url
    ))
  }

  # Conservative default: prefer confidential auth methods first so that

  # mixed metadata (e.g. 'none' + 'client_secret_basic') does not silently
  # drift a confidential client to public-client-like behaviour.
  if ("client_secret_basic" %in% methods) {
    return("header")
  }

  if ("client_secret_post" %in% methods) {
    return("body")
  }

  # Public clients: if discovery only advertises 'none' (no confidential
  # methods matched above) and PKCE is enabled, use secretless token requests.
  # Map this to the dedicated public-client auth style.
  if ("none" %in% methods && isTRUE(use_pkce)) {
    return("public")
  }

  # Public clients: if 'none' is advertised but PKCE is disabled, surface a
  # configuration error to encourage enabling PKCE instead of falling back.
  if ("none" %in% methods) {
    err_config(
      c(
        "x" = "OIDC discovery indicates `token_endpoint_auth_methods_supported = ['none']` for public clients",
        "i" = "Enable PKCE to use this provider (set `use_pkce = TRUE`)"
      ),
      context = list(issuer = iss, token_endpoint = token_url)
    )
  }

  # If only mTLS methods are advertised, do not auto-select them because the
  # client certificate is provisioned per app registration. Require explicit
  # opt-in just like JWT-based methods.
  if (any(MTLS_TOKEN_AUTH_STYLES %in% methods)) {
    err_config(
      c(
        "x" = "OIDC discovery advertises only mutual TLS client authentication methods",
        "i" = paste(
          "Set `token_auth_style = 'tls_client_auth'` or",
          "`token_auth_style = 'self_signed_tls_client_auth'` explicitly"
        ),
        "i" = "Configure mtls_client_cert_file and mtls_client_key_file on your OAuthClient"
      ),
      context = list(
        issuer = iss,
        token_endpoint = token_url,
        methods = methods
      )
    )
  }

  # If only JWT-based methods are advertised, do not auto-select them because
  # per-client credentials may not be provisioned. Require explicit opt-in.
  if (any(c("private_key_jwt", "client_secret_jwt") %in% methods)) {
    err_config(
      c(
        "x" = "OIDC discovery advertises only JWT client authentication methods",
        "i" = "Set `token_auth_style = 'private_key_jwt'` (with a private key) or `token_auth_style = 'client_secret_jwt'` (with a strong client_secret) explicitly",
        "i" = "Discovery metadata is provider-wide and may not reflect your app's registered auth method"
      ),
      context = list(
        issuer = iss,
        token_endpoint = token_url,
        methods = methods
      )
    )
  }

  err_config(
    c(
      "x" = "OIDC discovery advertises no supported token endpoint authentication method",
      "i" = paste(
        "Supported methods are client_secret_basic, client_secret_post, none",
        "(with PKCE), and explicitly configured JWT or mutual TLS methods"
      )
    ),
    context = list(issuer = iss, token_endpoint = token_url, methods = methods)
  )
}

#' Validate an explicitly requested token auth style
#'
#' Confirms that the caller-requested token auth style is compatible with the
#' client authentication methods advertised by OIDC discovery.
#' Used by `.discover_infer_token_auth_style()` when the caller sets
#' `token_auth_style` explicitly.
#'
#' @param token_auth_style Requested token auth style.
#' @param methods Advertised token endpoint auth methods.
#' @param use_pkce Whether PKCE is enabled for the client.
#' @param iss Discovery issuer.
#' @param token_url Token endpoint URL from discovery.
#' @return The normalized token auth style. Otherwise this function raises a
#'   configuration error.
#' @keywords internal
#' @noRd
.discover_validate_requested_token_auth_style <- function(
  token_auth_style,
  methods,
  use_pkce,
  iss,
  token_url
) {
  token_auth_style <- normalize_token_auth_style(token_auth_style)

  is_supported <- switch(
    token_auth_style,
    header = "client_secret_basic" %in% methods,
    body = "client_secret_post" %in% methods,
    public = ("none" %in% methods && isTRUE(use_pkce)),
    client_secret_jwt = "client_secret_jwt" %in% methods,
    private_key_jwt = "private_key_jwt" %in% methods,
    tls_client_auth = "tls_client_auth" %in% methods,
    self_signed_tls_client_auth = "self_signed_tls_client_auth" %in% methods,
    FALSE
  )

  if (isTRUE(is_supported)) {
    return(token_auth_style)
  }

  err_config(
    c(
      "x" = "Requested token_auth_style is not advertised by OIDC discovery",
      "i" = paste0("Requested: ", token_auth_style),
      "i" = paste0("Advertised methods: ", paste(methods, collapse = ", "))
    ),
    context = list(
      issuer = iss,
      token_endpoint = token_url,
      requested_token_auth_style = token_auth_style,
      methods = methods
    )
  )
}


## 2.5 mTLS discovery metadata -------------------------------------------------

#' Extract discovered mTLS endpoint aliases
#'
#' Reads the optional `mtls_endpoint_aliases` object from the discovery
#' document and maps supported alias names onto shinyOAuth's internal endpoint
#' names.
#' Used by [oauth_provider_oidc_discover()] before mTLS alias host validation.
#'
#' @param disc Parsed discovery document.
#' @return A named list of mTLS alias URLs.
#' @keywords internal
#' @noRd
.discover_extract_mtls_endpoint_aliases <- function(disc) {
  aliases <- disc[["mtls_endpoint_aliases"]] %||% list()
  if (is.null(aliases)) {
    return(list())
  }
  if (is.data.frame(aliases)) {
    aliases <- as.list(aliases)
  }
  if (!is.list(aliases)) {
    err_parse("Discovery mtls_endpoint_aliases must be a JSON object")
  }

  alias_name_map <- c(
    token_endpoint = "token_endpoint",
    userinfo_endpoint = "userinfo_endpoint",
    introspection_endpoint = "introspection_endpoint",
    revocation_endpoint = "revocation_endpoint",
    pushed_authorization_request_endpoint = "par_endpoint",
    device_authorization_endpoint = "device_authorization_endpoint"
  )
  alias_names <- intersect(
    names(aliases) %||% character(0),
    names(alias_name_map)
  )
  if (length(alias_names) == 0L) {
    return(list())
  }

  out <- list()
  for (name in alias_names) {
    value <- aliases[[name]]
    target_name <- alias_name_map[[name]]
    if (is.null(value)) {
      out[[target_name]] <- NULL
      next
    }

    if (!is.character(value) || length(value) != 1L || is.na(value)) {
      err_parse(
        paste0("Discovery mtls_endpoint_aliases$", name, " must be a string")
      )
    }
    out[[target_name]] <- as.character(value)
  }

  out[!vapply(out, is.null, logical(1))]
}

#' Parse an optional discovery boolean field
#'
#' Used by [oauth_provider_oidc_discover()] and its helper functions when
#' discovery metadata contains optional boolean feature flags.
#'
#' @param disc Parsed discovery document.
#' @param field Field name to read.
#' @return `TRUE` or `FALSE`.
#' @keywords internal
#' @noRd
.discover_parse_optional_boolean <- function(disc, field) {
  value <- disc[[field]]
  if (is.null(value)) {
    return(FALSE)
  }
  if (!is.logical(value) || length(value) != 1L || is.na(value)) {
    err_parse(sprintf("Discovery %s must be a JSON boolean", field))
  }

  value
}

#' Parse discovery boolean metadata with an explicit default
#'
#' Used by [oauth_provider_oidc_discover()] for optional booleans whose
#' omission has a defined OpenID Connect default.
#'
#' @param disc Parsed discovery document.
#' @param field Field name to read.
#' @param default Logical scalar returned when the metadata is omitted.
#' @return `TRUE` or `FALSE`.
#' @keywords internal
#' @noRd
.discover_parse_nullable_boolean <- function(disc, field, default) {
  if (!is.logical(default) || length(default) != 1L || is.na(default)) {
    err_input("default must be a single non-NA logical")
  }

  value <- disc[[field]]
  if (is.null(value)) {
    return(default)
  }
  if (!is.logical(value) || length(value) != 1L || is.na(value)) {
    err_parse(sprintf("Discovery %s must be a JSON boolean", field))
  }

  value
}

# An untrusted alias must block mTLS selection without exposing it as a URL.
.discover_untrusted_mtls_aliases <- function(aliases, allowed_hosts) {
  trusted <- vapply(
    aliases,
    function(url) {
      .discover_require_https(url, "OIDC mTLS endpoint alias")
      validate_endpoint(url, "*")
      is_ok_host(url, allowed_hosts = allowed_hosts)
    },
    logical(1)
  )
  names(aliases)[!trusted]
}


## 2.6 PKCE and algorithm negotiation ------------------------------------------

#' Internal: resolve PKCE method against discovery metadata
#'
#' Used by [oauth_provider_oidc_discover()] to keep PKCE choices aligned with provider metadata.
#'
#' @param disc Discovery document.
#' @param use_pkce Whether PKCE is enabled.
#' @param iss Discovery issuer.
#' @param iss_host Normalized issuer host.
#' @param pkce_method Optional requested PKCE method.
#' @return Chosen PKCE method. Otherwise this function raises a configuration
#'   error.
#'
#' @keywords internal
#' @noRd
.discover_resolve_pkce_method <- function(
  disc,
  use_pkce,
  iss,
  iss_host,
  pkce_method = NULL
) {
  if (!isTRUE(use_pkce)) {
    return(pkce_method)
  }

  cc_methods <- disc[["code_challenge_methods_supported"]] %||% character(0)
  cc_methods <- as.character(cc_methods)
  pkce_method <- normalize_pkce_method(pkce_method %||% NULL, default = NULL)
  if (
    !is.null(pkce_method) &&
      !identical(pkce_method, "S256") &&
      !identical(pkce_method, "plain")
  ) {
    err_config(
      c(
        "x" = "pkce_method must be 'S256' or 'plain'",
        "i" = paste0("Received: ", as.character(pkce_method))
      ),
      context = list(
        issuer = iss,
        issuer_host = iss_host,
        pkce_method = pkce_method
      )
    )
  }

  # When the provider does not advertise methods, preserve the historical
  # default and let oauth_provider() choose S256 unless the caller explicitly
  # requests plain.
  if (length(cc_methods) == 0L) {
    return(pkce_method)
  }

  requested_method <- pkce_method %||% "S256"

  if (!(requested_method %in% cc_methods)) {
    remediation <- if ("plain" %in% cc_methods) {
      "Discovery will not silently downgrade; pass `pkce_method = 'plain'` explicitly only if you intend to allow plain PKCE"
    } else {
      "Adjust the provider or discovery configuration so it supports PKCE S256"
    }

    err_config(
      c(
        "x" = paste0(
          "OIDC discovery does not advertise PKCE ",
          requested_method,
          " support"
        ),
        "!" = paste0(
          "Advertised methods: ",
          paste(cc_methods, collapse = ", ")
        ),
        "i" = remediation
      ),
      context = list(
        issuer = iss,
        issuer_host = iss_host,
        code_challenge_methods_supported = cc_methods,
        requested_pkce_method = requested_method
      )
    )
  }

  pkce_method
}

#' Internal: intersect allowed ID token algs with discovery
#'
#' Used by [oauth_provider_oidc_discover()] to keep ID token verification settings compatible with the provider.
#'
#' @param allowed_algs Caller allowlist of supported algorithms.
#' @param disc Discovery document.
#' @return Negotiated algorithm vector.
#'
#' @keywords internal
#' @noRd
.discover_negotiate_algs <- function(allowed_algs, disc) {
  .discover_validate_jose_metadata(disc)
  disc_algs <- disc[["id_token_signing_alg_values_supported"]]

  aa <- toupper(as.character(allowed_algs %||% character(0)))
  da <- toupper(as.character(disc_algs))

  intersect(aa, da)
}

DISCOVERY_OPTIONAL_JOSE_FIELDS <- c(
  "id_token_encryption_alg_values_supported",
  "id_token_encryption_enc_values_supported",
  "userinfo_signing_alg_values_supported",
  "userinfo_encryption_alg_values_supported",
  "userinfo_encryption_enc_values_supported",
  "request_object_signing_alg_values_supported",
  "request_object_encryption_alg_values_supported",
  "request_object_encryption_enc_values_supported",
  "token_endpoint_auth_signing_alg_values_supported",
  "dpop_signing_alg_values_supported",
  "jarm_signing_alg_values_supported",
  "jarm_encryption_alg_values_supported",
  "jarm_encryption_enc_values_supported",
  "authorization_signing_alg_values_supported",
  "authorization_encryption_alg_values_supported",
  "authorization_encryption_enc_values_supported",
  "introspection_endpoint_auth_signing_alg_values_supported",
  "revocation_endpoint_auth_signing_alg_values_supported"
)

#' Validate case-sensitive discovery JOSE identifiers
#'
#' Rejects misspellings of supported JOSE identifiers before internal policy
#' normalization can turn them into a different advertised algorithm.
#' @param disc Parsed discovery metadata.
#' @return Invisibly `NULL`, or a parse error for noncanonical casing.
#' @keywords internal
#' @noRd
.discover_validate_jose_metadata <- function(disc) {
  canonical <- c(
    "none",
    "dir",
    "Ed25519",
    "EdDSA",
    "RSA1_5",
    "RSA-OAEP",
    "RSA-OAEP-256",
    "HS256",
    "HS384",
    "HS512",
    "RS256",
    "RS384",
    "RS512",
    "PS256",
    "PS384",
    "PS512",
    "ES256",
    "ES384",
    "ES512",
    "ES256K",
    "A128KW",
    "A192KW",
    "A256KW",
    "ECDH-ES",
    "ECDH-ES+A128KW",
    "ECDH-ES+A192KW",
    "ECDH-ES+A256KW",
    "A128GCMKW",
    "A192GCMKW",
    "A256GCMKW",
    "PBES2-HS256+A128KW",
    "PBES2-HS384+A192KW",
    "PBES2-HS512+A256KW",
    "A128CBC-HS256",
    "A192CBC-HS384",
    "A256CBC-HS512",
    "A128GCM",
    "A192GCM",
    "A256GCM"
  )
  fields <- intersect(
    names(disc),
    c("id_token_signing_alg_values_supported", DISCOVERY_OPTIONAL_JOSE_FIELDS)
  )
  for (field in fields) {
    values <- unlist(disc[[field]], use.names = FALSE)
    if (any(toupper(values) %in% toupper(canonical) & !values %in% canonical)) {
      err_parse(paste0(
        "Discovery ",
        field,
        " contains a JOSE identifier with invalid case"
      ))
    }
  }
  invisible(NULL)
}


## 2.7 Naming ------------------------------------------------------------------

#' Internal: derive default name from issuer
#'
#' Used by [oauth_provider_oidc_discover()] when the caller did not supply a friendly provider name.
#'
#' @param name Optional provider name.
#' @param iss Issuer URL.
#' @return Chosen provider name string.
#'
#' @keywords internal
#' @noRd
.discover_default_name <- function(name, iss) {
  if (!is.null(name)) {
    return(name)
  }

  parsed <- try(httr2::url_parse(iss), silent = TRUE)
  host <- if (!inherits(parsed, "try-error")) {
    parsed[["hostname"]]
  } else {
    NA_character_
  }

  if (is_valid_string(host)) {
    return(host)
  }

  "oidc"
}
