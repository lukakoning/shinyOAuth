# This file defines the OAuthProvider object that describes the remote OAuth or
# OpenID Connect server
# Used for keeping endpoint URLs, protocol rules, and security checks in one
# validated object

# 1 OAuth provider class -------------------------------------------------------

## 1.1 Class definition --------------------------------------------------------

#' OAuthProvider S7 class
#'
#' @description
#' An `OAuthProvider` describes a service such as Google or GitHub: where users
#' sign in, where your app requests tokens, and which checks to perform.
#' Start with a provider helper such as [oauth_provider_google()] or
#' [oauth_provider_oidc_discover()]. Use [oauth_provider()] for manual setup;
#' these functions return an instance of this class with the corresponding
#' endpoint and validation settings.
#'
#' @details
#' Endpoint URLs identify the provider's authorization, token, and profile services.
#' Provider helpers fill in these URLs and suitable defaults. A separate
#' [oauth_client()] holds your app's credentials and requested permissions.
#' See the [usage vignette](https://lukakoning.github.io/shinyOAuth/articles/usage.html) for the complete setup.
#'
#' @param name Provider name (e.g., "github", "google"). Cosmetic
#' only; used in logging and audit events
#'
#' @param token_target_mode How this provider obtains API-specific tokens:
#'   `"none"` (default), `"rfc8707"`, or `"microsoft"`. This applies to client
#'   `token_targets` and depends on provider support. The Microsoft helper
#'   selects `"microsoft"` automatically; discovery does not enable
#'   targets. See `vignette("token-targets", package = "shinyOAuth")`
#'   ([online guide](https://lukakoning.github.io/shinyOAuth/articles/token-targets.html))
#'   for setup and permission rules.
#'
#' @param auth_url URL of the provider's login and permission page.
#'
#' @param token_url URL where R exchanges the returned code for tokens.
#'
#' @param issuer Optional authorization-server issuer URL. You need this for
#'   issuer validation and features such as ID-token validation. shinyOAuth uses
#'   it to verify issuer claims and locate signing keys (JWKS), typically
#'   through an OIDC discovery document.
#' @param infer_oidc_from_issuer Whether setting `issuer` enables OpenID Connect behavior.
#'   Default `TRUE`: helpers enable OIDC nonce/ID token defaults and the client
#'   adds the `openid` scope. Set `FALSE` for an OAuth-only server that has an
#'   issuer identifier but does not implement OIDC.
#'
#' @param issuer_match Character scalar controlling how strictly the discovery
#' document's `issuer` is validated against `issuer` when it later
#' performs runtime discovery to locate the JWKS URI.
#'
#' - `"url"` (default): require the issuer used for discovery to match
#'   the discovery metadata exactly, including any trailing slash.
#' - `"host"`: compare only scheme + host.
#' - `"none"`: do not validate discovery issuer consistency.
#'
#' The Microsoft helper configures tenant-independent issuer handling for
#' supported alias tenants.
#'
#' @param token_auth_style How the client authenticates at the token endpoint.
#'   One of:
#'   - "header": HTTP Basic (client_secret_basic)
#'   - "body": Form body (client_secret_post)
#'   - "public": Public-client form body (`none` in discovery metadata);
#'     sends `client_id` but never `client_secret`, even if one is configured.
#'     The alias `"none"` is also accepted.
#'   - "tls_client_auth": RFC 8705 mutual TLS client authentication using a
#'     client certificate chained to a trusted CA
#'   - "self_signed_tls_client_auth": RFC 8705 mutual TLS client
#'     authentication using a self-signed client certificate registered out of
#'     band with the provider
#'   - "client_secret_jwt": JWT client assertion signed with HMAC using client_secret
#'     (RFC 7523)
#'   - "private_key_jwt": JWT client assertion signed with an asymmetric key
#'     (RFC 7523)
#'
#' @param use_pkce Whether to protect the code exchange using Proof Key for Code
#'   Exchange (PKCE), which public clients require.
#'   It sends a `code_challenge` with the login
#'   request and a matching secret `code_verifier` during token exchange.
#'
#' @param pkce_method Keep the default `"S256"` to send a hash of the PKCE
#'   verifier. The legacy `"plain"` method exposes the verifier in the login
#'   request. Discovery never switches to `"plain"` automatically.
#'
#' @param use_nonce Whether to tie the ID token to this login using a random nonce.
#'   The package sends it in the request and checks it in the returned ID token.
#'
#' @param userinfo_url User info endpoint URL (optional)
#' @param userinfo_required Whether to fetch a user profile after token exchange.
#'   The result is stored in `token@userinfo`; a failed required fetch stops
#'   login. In [oauth_provider()], this defaults to `TRUE` when `userinfo_url`
#'   is supplied and `FALSE` otherwise.
#'
#' @param userinfo_id_selector A function that extracts the user ID from the userinfo response.
#' Should take a single argument (the userinfo list) and return the user ID
#' as a string.
#'
#' This is used for helpers that need a provider-specific application user
#' identifier, such as audit fields. It does not replace OIDC subject binding:
#' when a validated ID token and UserInfo are both available, their actual
#' `sub` claims are always compared. Helper constructors like [oauth_provider()]
#' and [oauth_provider_oidc()] provide a default selector that extracts `sub`.
#'
#' @param userinfo_id_selector_policy_id Optional version name for a custom
#'   `userinfo_id_selector`, or `NA_character_`. Identifies settings or helper
#'   behavior outside the function body that affect identity selection. These
#'   form part of the client's policy: a new version ID lets pending logins and
#'   saved connections detect a change.
#'
#' @param userinfo_id_token_match Require the fetched profile to belong to the
#'   validated login identity. Defaults to `TRUE` when a UserInfo URL and ID-token
#'   or nonce validation are enabled, including for manual [get_userinfo()] calls.
#'   Pass the complete [OAuthToken] for this check. An explicit `FALSE` permits
#'   profile retrieval without a validated identity; when both are available,
#'   their actual `sub` values must still match.
#'
#' @param userinfo_signed_jwt_required Require a profile signed by the provider.
#'   Default `FALSE` accepts ordinary JSON profiles. When `TRUE`, configure a
#'   UserInfo URL and issuer, and arrange signed responses with the provider.
#'   Signatures use `userinfo_allowed_algs`; unsigned, HMAC-signed and encrypted
#'   profiles are not accepted by normal configuration. This requirement also
#'   applies to manual retrieval when `userinfo_required = FALSE`.
#'
#' @param id_token_required Whether to require an ID token to be returned
#' during token exchange. If no ID token is returned, the token exchange
#' will fail. This only makes sense for OpenID Connect providers and may
#' require the client's scope to include `openid`.
#'
#' Both the S7 constructor and [oauth_provider()] enable this when an issuer
#' is supplied and `infer_oidc_from_issuer = TRUE`. Pure OAuth 2.0 providers keep
#' this disabled by default.
#'
#' @param id_token_validation Whether to perform ID token validation after token exchange.
#' This requires the provider to be a valid OpenID Connect provider with a configured
#' `issuer` and the token response to include an ID token (may require setting
#' the client's scope to include `openid`).
#'
#' Both the S7 constructor and [oauth_provider()] enable this when an issuer
#' is provided and `infer_oidc_from_issuer = TRUE`. An explicit `FALSE`
#' disables automatic ID token validation.
#'
#' @param id_token_at_hash_required Whether to require the `at_hash` (Access Token hash)
#' claim in the ID token. When `TRUE`, login fails if the ID token does not
#' contain an `at_hash` claim or if the claim does not match the access token.
#' When `FALSE` (default), `at_hash` is validated only when present.
#' Requires `id_token_validation = TRUE`.
#'
#' @param introspection_url Optional URL where the provider can confirm whether a token
#'   is still active (RFC 7662).
#'
#' @param revocation_url Optional URL where the app can ask the provider to invalidate
#'   a token, for example during logout (RFC 7009).
#'
#' @param extra_auth_params Extra parameters for authorization URL
#' @param extra_token_params Extra parameters for token exchange.
#'   `scope` is reserved and cannot be unblocked. For explicit refresh scope
#'   narrowing use a managed connection's `[["refresh"]](scopes = ...)`. Configure
#'   login scopes on [oauth_client()] instead.
#' @param extra_token_headers Extra headers for back-channel token-style
#'   requests (named character vector), applied only to token exchange and
#'   refresh. Configure `oauth_client(endpoint_auth = ...)` for headers needed
#'   by PAR, introspection, or revocation.
#' @param endpoint_auth_metadata Named list of endpoint authentication metadata.
#'   The `introspection` and `revocation` entries can contain `methods` and
#'   `signing_algs` character vectors (or `NULL` for omitted metadata).
#'   Discovery retains these fields and applies the RFC 8414 Basic-auth default
#'   for omitted revocation methods. Omitted introspection methods have no default.
#'   Discovery can set `require_signing_algs = TRUE` for `token`, `introspection`,
#'   or `revocation` when an advertised JWT authentication method requires a
#'   missing algorithm list. The check runs when a client uses that method.
#'   For `token`, the list comes from `token_endpoint_auth_signing_alg_values_supported`.
#' @param discovery_problems Named character vector of configuration problems
#'   recorded by discovery for features that need additional validation.
#'
#' @param jwks_uri Optional URL of the provider's public signing keys (JWKS).
#'   Normally these are located through OIDC discovery. Set this for manual
#'   key configuration, including OAuth-only JARM providers.
#'
#' @param jwks_cache Storage for the provider's public signing keys. Defaults to
#'   `cachem::cache_mem(max_age = 3600)`, an in-memory cache lasting one hour.
#'   A [custom_cache()] can share keys across processes. Shorter lifetimes
#'   pick up changed keys sooner; longer lifetimes reduce network requests.
#'   HTTP cache directives can shorten this lifetime. Responses marked
#'   `no-store` are not retained, and `no-cache` responses are fetched again
#'   before reuse. Advertised freshness also accounts for `Age` and `Expires`.
#'   The package also attempts a rate-limited refresh when a key is missing
#'   or no longer verifies a signature.
#'   For async login and token operations, custom caches use synchronous fallback
#'   unless they explicitly declare worker safety; see [custom_cache()] and its
#'   `worker_safe` argument.
#'
#' @param jwks_pins Optional character vector of RFC 7638 JWK thumbprints
#'   (base64url) to pin against. If non-empty, fetched JWKS must contain keys
#'   whose thumbprints match these values depending on `jwks_pin_mode`.
#'   This is an advanced hardening option that lets you pre-authorize expected
#'   keys. Only keys matching a configured pin are eligible for signature
#'   verification or Request Object encryption; `jwks_pin_mode` controls
#'   whether the surrounding JWK Set may also contain unpinned keys.
#' @param jwks_pin_mode Pinning policy when `jwks_pins` is provided. Either
#'   "any" (default; at least one key in JWKS must match) or "all" (every
#'   RSA/EC/OKP public key in JWKS must match one of the configured pins)
#' @param jwks_host_issuer_match When TRUE, enforce that the discovery `jwks_uri` host
#'   matches the issuer host exactly. Defaults to FALSE at the class
#'   level, but helper constructors for OIDC (e.g., [oauth_provider_oidc()] and
#'   [oauth_provider_oidc_discover()]) enable this by default.
#'   The generic helper [oauth_provider()] will also automatically set this to
#'   TRUE when an `issuer` is provided and either `id_token_validation` or
#'   `id_token_required` is TRUE (OIDC-like configuration). An explicit FALSE
#'   disables issuer-host matching. `jwks_host_allow_only` takes precedence and
#'   can specify a different exact hostname, as used by the Google helper.
#' @param jwks_host_allow_only Optional explicit hostname that the jwks_uri must match.
#'   When provided, jwks_uri host must equal this value (exact match). You can
#'   pass either just the host (e.g., "www.googleapis.com") or a full URL; only
#'   the host component will be used. If you need to include a port or an IPv6
#'   literal, pass a full URL (e.g., \verb{https://[::1]:8443}) - the port is ignored
#'   and only the hostname part is used for matching. Takes precedence over
#'   `jwks_host_issuer_match`.
#'
#' @param userinfo_allowed_algs Optional signing algorithm allowlist for UserInfo
#'   JWTs. `NULL` inherits `id_token_allowed_algs` for manually configured providers.
#'   Discovery negotiates this independently against UserInfo metadata. Use a
#'   single algorithm to enforce the client's registered UserInfo signing choice.
#'   An empty vector rejects all signed UserInfo algorithms.
#'   Unlabelled RSA keys follow the same binding policy as `id_token_allowed_algs`.
#' @param id_token_allowed_algs Signing algorithms accepted for ID tokens.
#'   Defaults to `c("RS256", "RS384", "RS512", "ES256", "ES384", "ES512",
#'   "Ed25519", "EdDSA")`; Ed448 and unsupported algorithms are rejected.
#'   Use a narrower set to match your provider registration.
#'   HMAC (`HS256`, `HS384`, `HS512`) requires a server-only client secret,
#'   `options(shinyOAuth.allow_hs = TRUE)`, and exactly one HS algorithm.
#'   Reused keys or secrets must not have conflicting algorithm settings.
#'   For RSA key metadata, defaults and rotation, see
#'   [signing-key validation](https://lukakoning.github.io/shinyOAuth/articles/advanced-security.html#provider-key-set-validation).
#'
#' @param allowed_token_types Character vector of acceptable OAuth token types
#'   returned by the token endpoint (case-insensitive). Successful token
#'   responses must include `token_type` by default; when `allowed_token_types` is
#'   non-empty, its value must also be one of the allowed values or the flow
#'   fails fast with a `shinyOAuth_token_error`. The [oauth_provider()] helper
#'   defaults to `c("Bearer")`. When the [OAuthClient] is configured with
#'   `dpop_private_key`, shinyOAuth also accepts `token_type = "DPoP"` and uses
#'   DPoP proofs on supported token and downstream requests. Other non-Bearer
#'   token types (for example `MAC`) are rejected.
#'   Set `allowed_token_types = character()` explicitly only to disable the
#'   value allowlist while still requiring `token_type` itself.
#' @param token_response_scope_format Separator used for permissions in token
#'   responses: `"space"` (default) or `"comma"`. The GitHub helper sets `"comma"`
#'   automatically. Set it explicitly for a custom provider using that format.
#'
#' @param allow_missing_token_type Logical, default `FALSE`. Compatibility for
#'   providers that issue Bearer tokens without the OAuth-required `token_type`.
#'   When `TRUE`, login and refresh assume
#'   `"Bearer"` only when the field is absent. Explicit null, empty, invalid, or
#'   unsupported values still fail validation. The fallback never applies to
#'   clients configured with DPoP.
#'
#' @param leeway Clock skew leeway (seconds) applied to ID token `exp`/`iat`/`nbf` checks
#'   and state payload `issued_at` future check. Default 30. Can be globally
#'   overridden via option `shinyOAuth.leeway`.
#'
#' @param par_url Optional Pushed Authorization Request (PAR) URL (RFC 9126).
#'   When set, shinyOAuth first sends the authorization request from server to
#'   provider and then redirects the browser with the returned `request_uri`
#'   handle instead of the full request payload. Use PAR to keep most request
#'   details out of the browser URL, submit large requests, or meet a provider's
#'   PAR requirement. The provider must support this endpoint.
#' @param par_required Logical. Whether the provider
#'   requires authorization requests to be sent via PAR. When `TRUE`,
#'   `par_url` must also be configured.
#' @param signed_request_object_required Logical. Whether the provider requires
#'   signed Request Objects for authorization requests. When `TRUE`, client
#'   construction requires `request_object_mode = "request"` or `"request_uri"`.
#'   This represents the provider's registration policy and enforces local
#'   construction. Provider-side rejection of unsigned requests depends on that
#'   registration, not on this local flag.
#' @param request_parameter_supported Logical or `NA`. Whether discovery
#'   metadata explicitly advertises support for the authorization-request
#'   `request` parameter. `NA` means the provider did not say. Discovery-derived
#'   providers apply the OpenID Connect default (`FALSE`) when this metadata is
#'   omitted.
#' @param request_uri_parameter_supported Logical or `NA`. Whether discovery
#'   metadata explicitly advertises support for the authorization-request
#'   `request_uri` parameter for caller-managed request URIs. `NA` means the
#'   provider did not say. Discovery-derived providers apply the OpenID Connect
#'   default (`TRUE`) when this metadata is omitted. PAR-issued `request_uri`
#'   handles remain valid even when this metadata is `FALSE`.
#' @param request_uri_registration_required Logical or `NA`. Whether discovery
#'   metadata says caller-managed `request_uri` values must be pre-registered.
#'   `NA` means the provider did not say. Discovery-derived providers apply the
#'   OpenID Connect default (`FALSE`) when this metadata is omitted.
#'   shinyOAuth can publish caller-managed `request_uri` values through
#'   `oauth_module_server()`. `TRUE` means the public URI or a matching prefix
#'   belongs in the provider's client registration. The package stores this
#'   requirement as metadata; provider-side registration is outside local validation.
#' @param request_object_signing_alg_values_supported Optional vector of JWS
#'   algorithms that the provider advertises for signed Request Objects (RFC
#'   9101). This is mainly used for early validation when an [OAuthClient]
#'   sends `request_object_mode = "request"` or
#'   `request_object_mode = "request_uri"`.
#' @param request_object_encryption_alg_values_supported Optional vector of JWE
#'   key-management algorithms that the provider advertises for encrypted
#'   Request Objects. This metadata is used for early validation when an
#'   [OAuthClient] enables Request Object encryption.
#' @param request_object_encryption_enc_values_supported Optional vector of JWE
#'   content-encryption algorithms that the provider advertises for encrypted
#'   Request Objects. This metadata is used for early validation when an
#'   [OAuthClient] enables Request Object encryption.
#' @param request_object_encryption_jwk Optional explicit recipient public key
#'   used to encrypt Request Objects when discovery-backed JWKS selection is not
#'   available or when you need to pin one specific encryption key. Accepts an
#'   OpenSSL public key, a PEM public-key string, a parsed JWK object, or a JWK
#'   JSON string.
#' @param authorization_request_front_channel_mode Character scalar controlling
#'   which browser-visible outer parameters shinyOAuth keeps when the actual
#'   authorization request is carried by JAR or PAR. Use `"compat"`
#'   (default) to keep OIDC-compatible parameters with outer
#'   `client_id`, `response_type`, and `scope` when an issuer is configured.
#'   Use `"minimal"` for plain OAuth browser redirects and for PAR
#'   deployments whose authorization endpoint accepts only `client_id`
#'   plus the provider-issued `request_uri` handle. OpenID Connect
#'   by-value `request` and caller-managed `request_uri` transports reject
#'   `"minimal"` because OIDC still requires outer `response_type` and an
#'   outer `scope` containing `openid`.
#' @param authorization_response_iss_parameter_supported Logical. Whether the
#'   provider advertises RFC 9207 support for returning an `iss` parameter on
#'   the authorization response. When `TRUE`, the [oauth_client()] helper can
#'   auto-enable callback issuer enforcement when the caller leaves
#'   `enforce_callback_issuer` unset and the provider also has a configured
#'   `issuer`.
#' @param response_modes_supported Optional character vector of OAuth/OIDC
#'   `response_mode` values advertised by the provider. Discovery-backed
#'   providers use the discovery metadata value, defaulting to `c("query",
#'   "fragment")` when omitted per OIDC Discovery/RFC 8414. Generic providers
#'   may leave this empty when capabilities are not known. Provider metadata may
#'   include response modes that shinyOAuth does not implement. Requesting an
#'   unsupported mode raises an error. Advertised values retain their exact
#'   case and whitespace; caller `response_mode` options are normalized separately.
#' @param jarm_signing_alg_values_supported Optional vector of JWS
#'   algorithms that the provider advertises for signed JWT Secured
#'   Authorization Responses (JARM).
#' @param jarm_encryption_alg_values_supported Optional vector of JWE
#'   key-management algorithms that the provider advertises for encrypted JARM
#'   responses.
#' @param jarm_encryption_enc_values_supported Optional vector of JWE
#'   content-encryption algorithms that the provider advertises for encrypted
#'   JARM responses.
#' @param jarm_tolerate_duplicate_top_level_iss Logical. Whether shinyOAuth
#'   should tolerate repeated identical top-level `iss` members in signed JARM
#'   payloads for this provider. This is a compatibility setting for
#'   providers that emit duplicate identical top-level `iss` claims. When
#'   `TRUE`, shinyOAuth collapses repeated identical top-level `iss` members
#'   before duplicate-member rejection. Conflicting duplicates and nested
#'   duplicate `iss` members are rejected. Defaults to `FALSE`.
#' @param token_endpoint_auth_signing_alg_values_supported Optional vector of
#'   JWS algorithms that the provider advertises for JWT-based client
#'   authentication (`client_secret_jwt` / `private_key_jwt`) at the token
#'   endpoint. This metadata is used for early validation of
#'   `OAuthClient@client_assertion_alg` and inferred JWT client-assertion
#'   defaults.
#' @param dpop_signing_alg_values_supported Optional vector of JWS algorithms
#'   that the provider advertises for DPoP proof JWTs (RFC 9449). This
#'   metadata is used for early validation of `OAuthClient@dpop_signing_alg`
#'   and inferred outbound DPoP signing defaults.
#' @param mtls_endpoint_aliases Optional named list of RFC 8705 mTLS endpoint
#'   aliases. Names should follow the metadata keys such as `token_endpoint`,
#'   `userinfo_endpoint`, `introspection_endpoint`, `revocation_endpoint`,
#'   `par_endpoint`, or `pushed_authorization_request_endpoint`, and values
#'   must be absolute URLs. This is an advanced setting used when a provider
#'   publishes separate mTLS-specific endpoints.
#' @param mtls_client_certificate_bound_access_tokens Logical. Whether the
#'   authorization server advertises RFC 8705 capability to issue
#'   certificate-bound access tokens. This describes server capability; the
#'   client still has to opt into mTLS separately. When `TRUE`, token responses
#'   may include a `cnf` claim with an `x5t#S256` thumbprint that downstream
#'   requests must match with the same certificate.
#'
#' @return Calling the constructor creates an `OAuthProvider` object.
#' @example inst/examples/oauth_provider.R
#'
#' @param allowed_algs Compatibility alias for `id_token_allowed_algs`.
#' @param require_pushed_authorization_requests Compatibility alias for `par_required`.
#' @param require_signed_request_object Compatibility alias for `signed_request_object_required`.
#' @param require_request_uri_registration Compatibility alias for `request_uri_registration_required`.
#' @param tls_client_certificate_bound_access_tokens Compatibility alias for `mtls_client_certificate_bound_access_tokens`.
#' @export
OAuthProvider <- S7::new_class(
  "OAuthProvider",
  package = "shinyOAuth",
  properties = list(
    name = S7::class_character,
    token_target_mode = S7::new_property(S7::class_character, default = "none"),
    auth_url = S7::class_character,
    token_url = S7::class_character,
    issuer = S7::new_property(S7::class_character, default = NA_character_),
    infer_oidc_from_issuer = S7::new_property(
      S7::class_logical,
      default = TRUE
    ),
    issuer_match = S7::new_property(
      S7::class_character,
      default = "url"
    ),
    token_auth_style = S7::new_property(
      S7::class_character,
      default = "header"
    ),
    use_pkce = S7::new_property(S7::class_logical, default = TRUE),
    pkce_method = S7::new_property(S7::class_character, default = "S256"),
    use_nonce = S7::new_property(
      S7::class_logical,
      default = quote(is_valid_string(issuer) && isTRUE(infer_oidc_from_issuer))
    ),
    userinfo_url = S7::new_property(
      S7::class_character,
      default = NA_character_
    ),
    userinfo_required = S7::new_property(S7::class_logical, default = FALSE),
    userinfo_id_selector = S7::new_property(
      S7::class_any,
      default = quote(function(userinfo) userinfo[["sub"]])
    ),
    userinfo_id_selector_policy_id = S7::new_property(
      S7::class_character,
      default = NA_character_
    ),
    userinfo_id_token_match = S7::new_property(
      S7::class_logical,
      default = quote(
        is_valid_string(userinfo_url) &&
          is_ok_host(userinfo_url) &&
          (isTRUE(id_token_validation) || isTRUE(use_nonce))
      )
    ),
    userinfo_signed_jwt_required = S7::new_property(
      S7::class_logical,
      default = FALSE
    ),
    id_token_required = S7::new_property(
      S7::class_logical,
      default = quote(is_valid_string(issuer) && isTRUE(infer_oidc_from_issuer))
    ),
    id_token_validation = S7::new_property(
      S7::class_logical,
      default = quote(is_valid_string(issuer) && isTRUE(infer_oidc_from_issuer))
    ),
    id_token_at_hash_required = S7::new_property(
      S7::class_logical,
      default = FALSE
    ),
    introspection_url = S7::new_property(
      S7::class_character,
      default = NA_character_
    ),
    revocation_url = S7::new_property(
      S7::class_character,
      default = NA_character_
    ),
    extra_auth_params = S7::class_list,
    extra_token_params = S7::class_list,
    extra_token_headers = S7::new_property(
      S7::class_character,
      default = character()
    ),
    jwks_uri = S7::new_property(
      S7::class_character,
      default = NA_character_
    ),
    jwks_cache = S7::new_property(
      S7::class_any,
      default = quote(cachem::cache_mem(max_age = 3600))
    ),
    jwks_pins = S7::new_property(S7::class_character, default = character()),
    jwks_pin_mode = S7::new_property(S7::class_character, default = "any"),
    jwks_host_issuer_match = S7::new_property(
      S7::class_logical,
      default = quote(
        is_valid_string(issuer) &&
          (isTRUE(id_token_validation) || isTRUE(id_token_required))
      )
    ),
    # Use NA_character_ instead of NULL so the property always respects
    # the declared character type; constructors normalize to a hostname or NA
    jwks_host_allow_only = S7::new_property(
      S7::class_character,
      default = NA_character_
    ),
    userinfo_allowed_algs = S7::new_property(
      S7::class_any,
      default = NULL
    ),
    allowed_algs = S7::new_property(
      S7::class_character,
      default = quote(c(
        "RS256",
        "RS384",
        "RS512",
        "ES256",
        "ES384",
        "ES512",
        "Ed25519",
        "EdDSA"
      ))
    ),
    allowed_token_types = S7::new_property(
      S7::class_character,
      default = c("Bearer")
    ),
    token_response_scope_format = S7::new_property(
      S7::class_character,
      default = "space"
    ),
    allow_missing_token_type = S7::new_property(
      S7::class_logical,
      default = FALSE
    ),
    leeway = S7::new_property(
      S7::class_numeric,
      default = quote(getOption(
        "shinyOAuth.leeway",
        30
      ))
    ),
    par_url = S7::new_property(
      S7::class_character,
      default = NA_character_
    ),
    par_required = S7::new_property(
      S7::class_logical,
      default = FALSE
    ),
    signed_request_object_required = S7::new_property(
      S7::class_logical,
      default = FALSE
    ),
    request_parameter_supported = S7::new_property(
      S7::class_logical,
      default = NA
    ),
    request_uri_parameter_supported = S7::new_property(
      S7::class_logical,
      default = NA
    ),
    request_uri_registration_required = S7::new_property(
      S7::class_logical,
      default = NA
    ),
    request_object_signing_alg_values_supported = S7::new_property(
      S7::class_character,
      default = character()
    ),
    request_object_encryption_alg_values_supported = S7::new_property(
      S7::class_character,
      default = character()
    ),
    request_object_encryption_enc_values_supported = S7::new_property(
      S7::class_character,
      default = character()
    ),
    request_object_encryption_jwk = S7::new_property(
      S7::class_any,
      default = NULL
    ),
    authorization_request_front_channel_mode = S7::new_property(
      S7::class_character,
      default = "compat"
    ),
    authorization_response_iss_parameter_supported = S7::new_property(
      S7::class_logical,
      default = FALSE
    ),
    response_modes_supported = S7::new_property(
      S7::class_character,
      default = character()
    ),
    jarm_signing_alg_values_supported = S7::new_property(
      S7::class_character,
      default = character()
    ),
    jarm_encryption_alg_values_supported = S7::new_property(
      S7::class_character,
      default = character()
    ),
    jarm_encryption_enc_values_supported = S7::new_property(
      S7::class_character,
      default = character()
    ),
    jarm_tolerate_duplicate_top_level_iss = S7::new_property(
      S7::class_logical,
      default = FALSE
    ),
    token_endpoint_auth_signing_alg_values_supported = S7::new_property(
      S7::class_character,
      default = character()
    ),
    endpoint_auth_metadata = S7::new_property(S7::class_list, default = list()),
    dpop_signing_alg_values_supported = S7::new_property(
      S7::class_character,
      default = character()
    ),
    mtls_endpoint_aliases = S7::new_property(
      S7::class_list,
      default = list()
    ),
    mtls_client_certificate_bound_access_tokens = S7::new_property(
      S7::class_logical,
      default = FALSE
    ),
    discovery_problems = S7::new_property(
      S7::class_character | NULL,
      default = character()
    )
  ),
  validator = function(self) oauth_provider_validate(self)
)
OAuthProvider <- api_class_argument_alias(
  OAuthProvider,
  "allowed_algs",
  "id_token_allowed_algs"
)
OAuthProvider <- api_preserve_constructor(
  OAuthProvider,
  released = c(
    "name",
    "auth_url",
    "token_url",
    "userinfo_url",
    "introspection_url",
    "revocation_url",
    "par_url",
    "require_pushed_authorization_requests",
    "authorization_request_front_channel_mode",
    "request_object_signing_alg_values_supported",
    "request_object_encryption_alg_values_supported",
    "request_object_encryption_enc_values_supported",
    "request_object_encryption_jwk",
    "require_signed_request_object",
    "request_parameter_supported",
    "request_uri_parameter_supported",
    "require_request_uri_registration",
    "token_endpoint_auth_signing_alg_values_supported",
    "dpop_signing_alg_values_supported",
    "authorization_response_iss_parameter_supported",
    "response_modes_supported",
    "issuer",
    "issuer_match",
    "use_nonce",
    "use_pkce",
    "pkce_method",
    "userinfo_required",
    "userinfo_id_selector",
    "userinfo_id_token_match",
    "userinfo_signed_jwt_required",
    "id_token_required",
    "id_token_validation",
    "id_token_at_hash_required",
    "extra_auth_params",
    "extra_token_params",
    "extra_token_headers",
    "mtls_endpoint_aliases",
    "tls_client_certificate_bound_access_tokens",
    "token_auth_style",
    "jwks_cache",
    "jwks_pins",
    "jwks_pin_mode",
    "jwks_host_issuer_match",
    "jwks_host_allow_only",
    "allowed_algs",
    "allowed_token_types",
    "leeway"
  ),
  aliases = c(
    require_pushed_authorization_requests = "par_required",
    require_signed_request_object = "signed_request_object_required",
    require_request_uri_registration = "request_uri_registration_required",
    tls_client_certificate_bound_access_tokens = "mtls_client_certificate_bound_access_tokens",
    allowed_algs = "id_token_allowed_algs"
  ),
  append = c(
    "token_target_mode",
    "token_response_scope_format",
    "userinfo_id_selector_policy_id",
    "discovery_problems"
  )
)


# 2 Generic provider constructor -----------------------------------------------

#' Normalize optional provider boolean metadata
#'
#' Used by [oauth_provider()] when callers or discovery wire through provider
#' capability flags where omitted metadata must remain distinguishable from
#' explicit `FALSE`.
#'
#' @param value Candidate logical value.
#' @param field Field name used in validation errors.
#' @return Scalar logical or `NA` when the metadata is unspecified.
#' @keywords internal
#' @noRd
normalize_optional_provider_boolean <- function(value, field) {
  if (is.null(value)) {
    return(NA)
  }
  if (!is.logical(value) || length(value) != 1L) {
    err_input(paste0(
      "OAuthProvider: ",
      field,
      " must be a scalar logical or NA"
    ))
  }
  if (is.na(value)) {
    return(NA)
  }

  value
}

#' Configure OAuth/OIDC provider endpoints and validation settings
#'
#' @description
#' Configure a service from its documented endpoint URLs and protocol settings
#' when no named provider helper fits or OIDC discovery is unavailable.
#' Pass the resulting provider to [oauth_client()].
#' For a supported service, its named helper is an easier starting point;
#' for OIDC, [oauth_provider_oidc_discover()] can look up the settings.
#'
#' @details
#' Supply `name`, `auth_url`, and `token_url` to start. Add `userinfo_url` to
#' fetch profiles. Supplying `issuer` enables OIDC defaults, including ID token
#' validation, unless `infer_oidc_from_issuer = FALSE`. Advanced arguments must match
#' your provider's capabilities; see the [advanced security vignette](https://lukakoning.github.io/shinyOAuth/articles/advanced-security.html).
#'
#' @inheritParams OAuthProvider
#' @param ... Deprecated renamed arguments accepted temporarily for backward
#'   compatibility.
#'
#' @return [OAuthProvider] object
#'
#' @example inst/examples/oauth_provider.R
#'
#' @param allowed_algs Compatibility alias for `id_token_allowed_algs`. Supply only one spelling.
#' @export
oauth_provider <- function(
  name,
  auth_url,
  token_url,
  userinfo_url = NA_character_,
  introspection_url = NA_character_,
  revocation_url = NA_character_,
  par_url = NA_character_,
  par_required = FALSE,
  authorization_request_front_channel_mode = "compat",
  request_object_signing_alg_values_supported = character(),
  request_object_encryption_alg_values_supported = character(),
  request_object_encryption_enc_values_supported = character(),
  request_object_encryption_jwk = NULL,
  signed_request_object_required = FALSE,
  request_parameter_supported = NA,
  request_uri_parameter_supported = NA,
  request_uri_registration_required = NA,
  token_endpoint_auth_signing_alg_values_supported = character(),
  dpop_signing_alg_values_supported = character(),
  authorization_response_iss_parameter_supported = FALSE,
  response_modes_supported = character(),
  mtls_endpoint_aliases = list(),
  mtls_client_certificate_bound_access_tokens = FALSE,
  issuer = NA_character_,
  issuer_match = "url",
  use_nonce = NULL,
  use_pkce = TRUE,
  pkce_method = "S256",
  userinfo_required = NULL,
  userinfo_id_token_match = NULL,
  userinfo_signed_jwt_required = FALSE,
  userinfo_id_selector = function(userinfo) {
    userinfo[["sub"]]
  },
  id_token_required = NULL,
  id_token_validation = NULL,
  extra_auth_params = list(),
  extra_token_params = list(),
  extra_token_headers = character(),
  token_auth_style = "header",
  jwks_cache = NULL,
  jwks_pins = character(),
  jwks_pin_mode = "any",
  jwks_host_issuer_match = NULL,
  jwks_host_allow_only = NULL,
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
  allowed_token_types = c("Bearer"),
  leeway = getOption("shinyOAuth.leeway", 30),
  id_token_at_hash_required = FALSE,
  infer_oidc_from_issuer = TRUE,
  jwks_uri = NA_character_,
  userinfo_allowed_algs = NULL,
  jarm_signing_alg_values_supported = character(),
  jarm_encryption_alg_values_supported = character(),
  jarm_encryption_enc_values_supported = character(),
  jarm_tolerate_duplicate_top_level_iss = FALSE,
  endpoint_auth_metadata = list(),
  ...,
  allowed_algs = NULL,
  allow_missing_token_type = FALSE,
  token_target_mode = "none",
  token_response_scope_format = "space",
  userinfo_id_selector_policy_id = NA_character_
) {
  allowed_algs <- resolve_argument_alias(
    id_token_allowed_algs,
    allowed_algs,
    missing(id_token_allowed_algs),
    missing(allowed_algs),
    "id_token_allowed_algs",
    "allowed_algs"
  )
  compat_args <- resolve_deprecated_constructor_args(
    dots = list(...),
    arg_map = c(
      require_pushed_authorization_requests = "par_required",
      require_signed_request_object = "signed_request_object_required",
      require_request_uri_registration = "request_uri_registration_required",
      authorization_signing_alg_values_supported = "jarm_signing_alg_values_supported",
      authorization_encryption_alg_values_supported = "jarm_encryption_alg_values_supported",
      authorization_encryption_enc_values_supported = "jarm_encryption_enc_values_supported",
      tolerate_duplicate_top_level_jarm_iss = "jarm_tolerate_duplicate_top_level_iss",
      tls_client_certificate_bound_access_tokens = "mtls_client_certificate_bound_access_tokens"
    ),
    fn_name = "oauth_provider",
    provided_new = c(
      par_required = !missing(par_required),
      signed_request_object_required = !missing(signed_request_object_required),
      request_uri_registration_required = !missing(
        request_uri_registration_required
      ),
      jarm_signing_alg_values_supported = !missing(
        jarm_signing_alg_values_supported
      ),
      jarm_encryption_alg_values_supported = !missing(
        jarm_encryption_alg_values_supported
      ),
      jarm_encryption_enc_values_supported = !missing(
        jarm_encryption_enc_values_supported
      ),
      jarm_tolerate_duplicate_top_level_iss = !missing(
        jarm_tolerate_duplicate_top_level_iss
      ),
      mtls_client_certificate_bound_access_tokens = !missing(
        mtls_client_certificate_bound_access_tokens
      )
    )
  )
  if (length(compat_args) > 0) {
    list2env(compat_args, envir = environment())
  }

  nullable_flags <- c(
    "use_nonce",
    "userinfo_required",
    "userinfo_id_token_match",
    "id_token_required",
    "id_token_validation",
    "jwks_host_issuer_match"
  )
  for (field in oauth_provider_boolean_fields()) {
    value <- get(field, inherits = FALSE)
    if (is.null(value) && field %in% nullable_flags) {
      next
    }
    if (!is_scalar_logical(value)) {
      err_input(paste0(field, " must be a single non-NA logical"))
    }
  }

  # Validate scalar URL inputs before constructing the S7 object so callers
  # receive a clear error for vector inputs.
  for (url_arg in list(
    list("auth_url", auth_url),
    list("token_url", token_url),
    list("userinfo_url", userinfo_url),
    list("introspection_url", introspection_url),
    list("revocation_url", revocation_url),
    list("par_url", par_url),
    list("jwks_uri", jwks_uri)
  )) {
    u_val <- url_arg[[2]]
    if (!is.null(u_val) && (!is.character(u_val) || length(u_val) != 1L)) {
      err_input(paste0(
        "OAuthProvider: ",
        url_arg[[1]],
        " must be a scalar character string (length 1), not length ",
        length(u_val)
      ))
    }
  }

  if (is.null(request_object_signing_alg_values_supported)) {
    request_object_signing_alg_values_supported <- character()
  }
  request_object_signing_alg_values_supported <- toupper(as.character(
    unlist(request_object_signing_alg_values_supported, use.names = FALSE)
  ))
  if (is.null(request_object_encryption_alg_values_supported)) {
    request_object_encryption_alg_values_supported <- character()
  }
  request_object_encryption_alg_values_supported <- toupper(as.character(
    unlist(
      request_object_encryption_alg_values_supported,
      use.names = FALSE
    )
  ))
  if (is.null(request_object_encryption_enc_values_supported)) {
    request_object_encryption_enc_values_supported <- character()
  }
  request_object_encryption_enc_values_supported <- toupper(as.character(
    unlist(
      request_object_encryption_enc_values_supported,
      use.names = FALSE
    )
  ))
  if (is.null(response_modes_supported)) {
    response_modes_supported <- character()
  }
  response_modes_supported <- as.character(
    unlist(response_modes_supported, use.names = FALSE)
  )
  if (is.null(jarm_signing_alg_values_supported)) {
    jarm_signing_alg_values_supported <- character()
  }
  jarm_signing_alg_values_supported <- as.character(
    unlist(
      jarm_signing_alg_values_supported,
      use.names = FALSE
    )
  )
  if (is.null(jarm_encryption_alg_values_supported)) {
    jarm_encryption_alg_values_supported <- character()
  }
  jarm_encryption_alg_values_supported <- as.character(
    unlist(
      jarm_encryption_alg_values_supported,
      use.names = FALSE
    )
  )
  if (is.null(jarm_encryption_enc_values_supported)) {
    jarm_encryption_enc_values_supported <- character()
  }
  jarm_encryption_enc_values_supported <- as.character(
    unlist(
      jarm_encryption_enc_values_supported,
      use.names = FALSE
    )
  )
  request_parameter_supported <- normalize_optional_provider_boolean(
    request_parameter_supported,
    "request_parameter_supported"
  )
  request_uri_parameter_supported <- normalize_optional_provider_boolean(
    request_uri_parameter_supported,
    "request_uri_parameter_supported"
  )
  request_uri_registration_required <- normalize_optional_provider_boolean(
    request_uri_registration_required,
    "request_uri_registration_required"
  )
  if (is.null(token_endpoint_auth_signing_alg_values_supported)) {
    token_endpoint_auth_signing_alg_values_supported <- character()
  }
  token_endpoint_auth_signing_alg_values_supported <- toupper(as.character(
    unlist(
      token_endpoint_auth_signing_alg_values_supported,
      use.names = FALSE
    )
  ))
  if (is.null(dpop_signing_alg_values_supported)) {
    dpop_signing_alg_values_supported <- character()
  }
  dpop_signing_alg_values_supported <- toupper(as.character(
    unlist(
      dpop_signing_alg_values_supported,
      use.names = FALSE
    )
  ))
  if (is.null(mtls_endpoint_aliases)) {
    mtls_endpoint_aliases <- list()
  }
  if (!is.list(mtls_endpoint_aliases)) {
    mtls_endpoint_aliases <- as.list(mtls_endpoint_aliases)
  }
  if (is.null(jwks_cache)) {
    jwks_cache <- cachem::cache_mem(max_age = 3600)
  }

  # Normalize pkce_method (be tolerant of NULL/NA and case)
  if (
    !is.null(pkce_method) &&
      (!is.character(pkce_method) || length(pkce_method) != 1L)
  ) {
    err_input(paste0(
      "OAuthProvider: pkce_method must be a scalar character string (length 1), not length ",
      length(pkce_method)
    ))
  }
  if (is.null(pkce_method) || is.na(pkce_method)) {
    pkce_method <- "S256"
  }
  pkce_method <- normalize_pkce_method(pkce_method, default = "S256")
  issuer_match <- match.arg(
    issuer_match,
    choices = c("url", "host", "none")
  )
  authorization_request_front_channel_mode <- match.arg(
    authorization_request_front_channel_mode,
    choices = c("compat", "minimal")
  )
  token_auth_style <- normalize_token_auth_style(token_auth_style)

  # Normalize and validate allowed_algs
  if (is.null(allowed_algs)) {
    allowed_algs <- c(
      "RS256",
      "RS384",
      "RS512",
      "ES256",
      "ES384",
      "ES512",
      "Ed25519",
      "EdDSA"
    )
  }
  allowed_algs <- toupper(allowed_algs)

  jwks_host_allow_only <- normalize_jwks_host_pin(
    jwks_host_allow_only,
    err_input
  )

  if (
    !(is.logical(infer_oidc_from_issuer) &&
      length(infer_oidc_from_issuer) == 1L &&
      !is.na(infer_oidc_from_issuer))
  ) {
    err_input("`infer_oidc_from_issuer` must be a single non-NA logical.")
  }

  has_issuer <- is_valid_string(issuer)
  uses_oidc <- has_issuer && isTRUE(infer_oidc_from_issuer)
  if (is.null(use_nonce)) {
    use_nonce <- uses_oidc
  }
  if (is.null(id_token_required)) {
    id_token_required <- uses_oidc
  }
  if (is.null(id_token_validation)) {
    id_token_validation <- uses_oidc
  }

  # Auto-enable JWKS issuer-host match for OIDC-like configurations unless explicitly set
  if (is.null(jwks_host_issuer_match)) {
    jwks_host_issuer_match <- has_issuer &&
      (isTRUE(id_token_validation) || isTRUE(id_token_required))
  }

  # Default to Bearer for all providers. If an OAuthClient later enables DPoP
  # via dpop_private_key, shinyOAuth also accepts token_type = DPoP
  # automatically; other non-Bearer token types still fail fast rather than
  # being misused. Set allowed_token_types = character() to disable the value
  # allowlist while still requiring token_type.
  if (is.null(allowed_token_types)) {
    allowed_token_types <- c("Bearer")
  }

  # Gentle host configuration reminder:
  # In non-interactive (server) sessions, if no global host allowlist is set
  # and the provider is configured with OIDC features (issuer present or
  # ID token validation/requirement enabled), emit a once-per-session warning
  # pointing operators to host hardening guidance. Suppressed during tests.
  if (
    !.is_interactive() &&
      !.is_test() &&
      (has_issuer || isTRUE(id_token_required) || isTRUE(id_token_validation))
  ) {
    allowed_hosts_opt <- getOption("shinyOAuth.allowed_hosts", NULL)
    if (is.null(allowed_hosts_opt) || length(allowed_hosts_opt) == 0) {
      warn_pkg(
        "Configure allowed hosts for production",
        c(
          "!" = paste0(
            "No host allowlist configured via ",
            "`options(shinyOAuth.allowed_hosts = c(\".example.com\", \"api.example.com\"))`."
          ),
          "i" = "Restricting hosts hardens redirect and API endpoint validation.",
          "i" = "See `?is_ok_host` for policy details and review the 'authentication-flow' vignette"
        ),
        .frequency = "once",
        .frequency_id = "allowed_hosts_config_reminder"
      )
    }
  }

  # Infer sensible defaults for userinfo-related flags when not provided
  has_ui <- is_valid_string(userinfo_url) && is_ok_host(userinfo_url)
  if (is.null(userinfo_required)) {
    userinfo_required <- isTRUE(has_ui)
  }
  if (is.null(userinfo_id_token_match)) {
    userinfo_id_token_match <- isTRUE(has_ui) &&
      (isTRUE(id_token_validation) || isTRUE(use_nonce))
  }

  OAuthProvider(
    name = name,
    token_target_mode = token_target_mode,
    auth_url = auth_url,
    token_url = token_url,
    issuer = issuer,
    infer_oidc_from_issuer = infer_oidc_from_issuer,
    issuer_match = issuer_match,
    token_auth_style = token_auth_style,
    use_pkce = use_pkce,
    pkce_method = pkce_method,
    use_nonce = use_nonce,
    userinfo_url = userinfo_url,
    userinfo_required = userinfo_required,
    userinfo_id_selector = userinfo_id_selector,
    userinfo_id_selector_policy_id = userinfo_id_selector_policy_id,
    userinfo_id_token_match = userinfo_id_token_match,
    userinfo_signed_jwt_required = isTRUE(userinfo_signed_jwt_required),
    id_token_required = id_token_required,
    id_token_validation = id_token_validation,
    id_token_at_hash_required = id_token_at_hash_required,
    introspection_url = introspection_url,
    revocation_url = revocation_url,
    extra_auth_params = extra_auth_params,
    extra_token_params = extra_token_params,
    extra_token_headers = extra_token_headers,
    jwks_uri = jwks_uri,
    jwks_cache = jwks_cache,
    jwks_pins = jwks_pins,
    jwks_pin_mode = jwks_pin_mode,
    jwks_host_issuer_match = isTRUE(jwks_host_issuer_match),
    jwks_host_allow_only = jwks_host_allow_only,
    id_token_allowed_algs = allowed_algs,
    userinfo_allowed_algs = userinfo_allowed_algs,
    allowed_token_types = allowed_token_types,
    token_response_scope_format = token_response_scope_format,
    allow_missing_token_type = allow_missing_token_type,
    leeway = leeway,
    par_url = par_url,
    par_required = isTRUE(
      par_required
    ),
    signed_request_object_required = isTRUE(signed_request_object_required),
    request_parameter_supported = request_parameter_supported,
    request_uri_parameter_supported = request_uri_parameter_supported,
    request_uri_registration_required = request_uri_registration_required,
    request_object_signing_alg_values_supported = request_object_signing_alg_values_supported,
    request_object_encryption_alg_values_supported = request_object_encryption_alg_values_supported,
    request_object_encryption_enc_values_supported = request_object_encryption_enc_values_supported,
    request_object_encryption_jwk = request_object_encryption_jwk,
    authorization_request_front_channel_mode = authorization_request_front_channel_mode,
    authorization_response_iss_parameter_supported = isTRUE(
      authorization_response_iss_parameter_supported
    ),
    response_modes_supported = response_modes_supported,
    jarm_signing_alg_values_supported = jarm_signing_alg_values_supported,
    jarm_encryption_alg_values_supported = jarm_encryption_alg_values_supported,
    jarm_encryption_enc_values_supported = jarm_encryption_enc_values_supported,
    jarm_tolerate_duplicate_top_level_iss = isTRUE(
      jarm_tolerate_duplicate_top_level_iss
    ),
    token_endpoint_auth_signing_alg_values_supported = token_endpoint_auth_signing_alg_values_supported,
    endpoint_auth_metadata = endpoint_auth_metadata,
    dpop_signing_alg_values_supported = dpop_signing_alg_values_supported,
    mtls_endpoint_aliases = mtls_endpoint_aliases,
    mtls_client_certificate_bound_access_tokens = isTRUE(
      mtls_client_certificate_bound_access_tokens
    )
  )
}
# 3 Provider helpers -----------------------------------------------------------

## 3.1 Provider validation -----------------------------------------------------

#' Internal: validate one OAuthProvider configuration
#'
#' Used by the [OAuthProvider] S7 class before the rest of the package builds
#' authorization URLs, performs discovery, fetches JWKS, or exchanges tokens.
#'
#' @param self [OAuthProvider] instance under validation.
#' @return `NULL` for a valid provider, otherwise a length-1 validation error
#'   string.
#' @keywords internal
#' @noRd
oauth_provider_validate <- function(self) {
  provider_metadata_problem(self) %||%
    provider_endpoints_problem(self) %||%
    provider_transport_problem(self) %||%
    provider_authorization_params_problem(self) %||%
    provider_token_params_problem(self) %||%
    provider_token_auth_problem(self) %||%
    provider_jwks_cache_problem(self) %||%
    provider_signature_problem(self) %||%
    provider_request_object_problem(self) %||%
    provider_response_problem(self) %||%
    provider_userinfo_problem(self)
}


## 3.2 Endpoint validation -----------------------------------------------------

#' Internal: validate one provider endpoint-like field
#'
#' Used by the [OAuthProvider] validator for required and optional endpoint
#' fields before the provider object is accepted.
#'
#' @param value Endpoint string to validate.
#' @param name Field label used in validation errors.
#' @param required Whether the field must be present.
#' @return `NULL` on success, otherwise the first validation error string.
#' @keywords internal
#' @noRd
oauth_provider_check_host_field <- function(value, name, required = FALSE) {
  if (required && !is_valid_string(value)) {
    return(sprintf(
      "OAuthProvider: %s is required and must be a non-empty string",
      name
    ))
  }
  if (!is_valid_string(value)) {
    return(NULL)
  }

  parsed <- try(httr2::url_parse(value), silent = TRUE)
  if (
    inherits(parsed, "try-error") ||
      !nzchar((parsed[["scheme"]] %||% "")) ||
      !nzchar((parsed[["hostname"]] %||% ""))
  ) {
    return(sprintf(
      "OAuthProvider: %s must be an absolute URL (including scheme and hostname)",
      name
    ))
  }

  if (!identical(name, "issuer") && isTRUE(has_uri_fragment(value))) {
    return(sprintf(
      "OAuthProvider: %s must not include a fragment component",
      name
    ))
  }

  if (!is_ok_host(value)) {
    return(sprintf(
      "OAuthProvider: %s provided but not accepted as a host (see `?is_ok_host` for details)",
      name
    ))
  }
  NULL
}

## 3.3 Provider fingerprint ----------------------------------------------------

#' Build a provider fingerprint
#'
#' Computes a stable digest over the provider endpoints and callback-relevant
#' security policy so the callback can confirm it is finishing under the same
#' provider configuration that initiated the flow. Used when a login request is
#' created and again when callback handling resumes.
#'
#' @param provider [OAuthProvider] instance to fingerprint.
#' @return A length-1 character string in `sha256:v2:<digest>` format.
#' @keywords internal
#' @noRd
provider_fingerprint <- function(provider) {
  provider_prop <- function(name, default = NULL) {
    tryCatch(S7::prop(provider, name), error = function(...) default)
  }
  infer_oidc_from_issuer <- tryCatch(
    isTRUE(provider@infer_oidc_from_issuer),
    error = function(...) TRUE
  )
  components <- list(
    issuer = provider@issuer,
    infer_oidc_from_issuer = infer_oidc_from_issuer,
    oidc_max_age = provider_auth_max_age(provider) %||% NA_real_,
    auth_url = provider@auth_url,
    token_url = provider@token_url,
    userinfo_url = provider@userinfo_url,
    introspection_url = provider@introspection_url,
    revocation_url = provider_prop("revocation_url", NA_character_),
    issuer_match = provider@issuer_match,
    use_nonce = isTRUE(provider@use_nonce),
    use_pkce = isTRUE(provider@use_pkce),
    pkce_method = provider@pkce_method,
    userinfo_required = isTRUE(provider@userinfo_required),
    userinfo_id_selector = provider@userinfo_id_selector,
    userinfo_id_selector_policy_id = provider_prop(
      "userinfo_id_selector_policy_id",
      NA_character_
    ),
    userinfo_id_token_match = isTRUE(provider@userinfo_id_token_match),
    userinfo_signed_jwt_required = isTRUE(
      provider@userinfo_signed_jwt_required
    ),
    id_token_required = isTRUE(provider@id_token_required),
    id_token_validation = isTRUE(provider@id_token_validation),
    id_token_at_hash_required = isTRUE(provider@id_token_at_hash_required),
    jarm_tolerate_duplicate_top_level_iss = isTRUE(
      provider@jarm_tolerate_duplicate_top_level_iss
    ),
    token_auth_style = provider@token_auth_style,
    token_response_scope_format = provider_prop(
      "token_response_scope_format",
      "space"
    ),
    endpoint_auth_metadata = provider_prop("endpoint_auth_metadata", list()),
    extra_auth_params_digest = state_policy_value_digest(
      provider_prop("extra_auth_params", list())
    ),
    extra_token_params_digest = state_policy_value_digest(
      provider_prop("extra_token_params", list())
    ),
    extra_token_headers_digest = state_policy_value_digest(
      provider_prop("extra_token_headers", character())
    ),
    jwks_uri = provider@jwks_uri,
    mtls_client_certificate_bound_access_tokens = isTRUE(
      provider@mtls_client_certificate_bound_access_tokens
    ),
    jwks_pins = state_policy_string_set(provider@jwks_pins),
    jwks_pin_mode = provider@jwks_pin_mode,
    jwks_host_issuer_match = isTRUE(provider@jwks_host_issuer_match),
    jwks_host_allow_only = provider@jwks_host_allow_only,
    userinfo_allowed_algs = state_policy_string_set(
      provider_prop("userinfo_allowed_algs", NULL) %||% provider@allowed_algs,
      transform = toupper
    ),
    allowed_algs = state_policy_string_set(
      provider@allowed_algs,
      transform = toupper
    ),
    allowed_token_types = state_policy_string_set(provider@allowed_token_types),
    allow_missing_token_type = isTRUE(provider_prop(
      "allow_missing_token_type",
      FALSE
    )),
    leeway = provider@leeway,
    mtls_endpoint_aliases = provider@mtls_endpoint_aliases,
    par_url = provider_prop("par_url", NA_character_),
    par_required = isTRUE(provider_prop("par_required", FALSE)),
    signed_request_object_required = isTRUE(provider_prop(
      "signed_request_object_required",
      FALSE
    )),
    request_parameter_supported = provider_prop(
      "request_parameter_supported",
      NA
    ),
    request_uri_parameter_supported = provider_prop(
      "request_uri_parameter_supported",
      NA
    ),
    request_uri_registration_required = provider_prop(
      "request_uri_registration_required",
      NA
    ),
    request_object_signing_alg_values_supported = state_policy_string_set(
      provider_prop("request_object_signing_alg_values_supported", character()),
      transform = toupper
    ),
    request_object_encryption_alg_values_supported = state_policy_string_set(
      provider_prop(
        "request_object_encryption_alg_values_supported",
        character()
      ),
      transform = toupper
    ),
    request_object_encryption_enc_values_supported = state_policy_string_set(
      provider_prop(
        "request_object_encryption_enc_values_supported",
        character()
      ),
      transform = toupper
    ),
    request_object_encryption_key = state_policy_request_encryption_key_identity(
      provider_prop("request_object_encryption_jwk", NULL)
    ),
    authorization_request_front_channel_mode = provider_prop(
      "authorization_request_front_channel_mode",
      "compat"
    ),
    authorization_response_iss_parameter_supported = isTRUE(provider_prop(
      "authorization_response_iss_parameter_supported",
      FALSE
    )),
    response_modes_supported = state_policy_string_set(
      provider_prop("response_modes_supported", character())
    ),
    jarm_signing_alg_values_supported = state_policy_string_set(
      provider_prop("jarm_signing_alg_values_supported", character()),
      transform = toupper
    ),
    jarm_encryption_alg_values_supported = state_policy_string_set(
      provider_prop("jarm_encryption_alg_values_supported", character()),
      transform = toupper
    ),
    jarm_encryption_enc_values_supported = state_policy_string_set(
      provider_prop("jarm_encryption_enc_values_supported", character()),
      transform = toupper
    ),
    token_endpoint_auth_signing_alg_values_supported = state_policy_string_set(
      provider_prop(
        "token_endpoint_auth_signing_alg_values_supported",
        character()
      ),
      transform = toupper
    ),
    dpop_signing_alg_values_supported = state_policy_string_set(
      provider_prop("dpop_signing_alg_values_supported", character()),
      transform = toupper
    )
  )

  target_mode <- provider_prop("token_target_mode", "none")
  if (!identical(target_mode, "none")) {
    components[["token_target_mode"]] <- target_mode
  }
  problems <- provider_discovery_problems(provider)
  if (length(problems)) {
    components[["discovery_problems"]] <- as.list(problems)
  }
  state_policy_digest(components)
}

provider_discovery_problems <- function(provider) {
  if ("discovery_problems" %in% S7::prop_names(provider)) {
    provider@discovery_problems
  } else {
    character()
  }
}

provider_discovery_problem <- function(provider, field) {
  problems <- provider_discovery_problems(provider)
  if (field %in% names(problems)) problems[[field]] else NULL
}
