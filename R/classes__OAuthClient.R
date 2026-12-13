# This file defines the OAuthClient object used across the login flow
# Used for keeping provider settings, client credentials, request options, and
# state-handling rules in one validated object

# 1 OAuth client class ---------------------------------------------------------

## 1.1 Class definition --------------------------------------------------------

#' OAuthClient S7 class
#'
#' @description
#' An `OAuthClient` holds your app's registration with a provider: its client ID,
#' credentials, return address, and requested permissions. It also holds the
#' pending login state and client-specific token validation settings used by
#' the Shiny module and token helpers. Create it with [oauth_client()], which
#' resolves defaults from the provider and the supplied client settings.
#'
#' @details
#' Configure the app registration with `provider`, `client_id`, `client_secret`
#' (if issued), `redirect_uri`, and `scopes`. Create the client outside your Shiny
#' `server()` function, then pass it to [oauth_module_server()].
#'
#' Use the state-store settings for deployments where callbacks can reach
#' different R processes, and the validation settings to enforce required
#' scopes, claims, or authentication context. Certificate (mTLS), key-binding
#' (DPoP), and signed-request/response (JAR/JARM) settings enable those protocol
#' features when supported by your provider and required by your deployment. See
#' the [advanced security vignette](https://lukakoning.github.io/shinyOAuth/articles/advanced-security.html) for examples. The defaults described below
#' refer to [oauth_client()] unless stated otherwise.
#'
#' @param provider The service configuration, created with a provider helper such as
#'   [oauth_provider_google()] or [oauth_provider_oidc_discover()].
#'
#' @param client_id The identifier assigned when you register your app with the provider.
#'
#' @param client_secret The secret issued for your app, preferably read with
#'   `Sys.getenv()`. Omit it for registrations that do not use a secret.
#'
#'   It is required for `token_auth_style = "header"`. With `"body"` and PKCE,
#'   an empty secret sends only the client ID. Discovery must then advertise
#'   `"none"`. With `"public"` (alias `"none"`), the secret is never
#'   sent for client authentication. HMAC-signed ID token validation still
#'   requires a non-empty secret, regardless of the client authentication method.
#'
#' @param redirect_uri The URL where users return after login. It must match the
#'   callback URL registered with your provider, including scheme, host, port,
#'   and path. Use HTTPS in production.
#'
#' @param scopes Character vector of permissions to request. The provider defines
#'   the available names. For OIDC (`issuer` set and `infer_oidc_from_issuer = TRUE`),
#'   shinyOAuth adds `"openid"` automatically if absent. The resulting set is
#'   used in the request and subsequent scope checks.
#'   When omitted with `token_targets`, API scopes are inferred from those
#'   declarations. Explicit `scopes` must include every target's API scopes;
#'   they are never expanded from declarations. With no targets, the default
#'   requests no API scopes. OIDC adds `"openid"`; request further identity and
#'   refresh-consent scopes explicitly. When requesting `"offline_access"`
#'   with OIDC, set `extra_auth_params = list(prompt = "consent")` on the
#'   provider unless it allows offline access under other conditions. SMART
#'   OIDC adds the prompt automatically unless configured as preauthorized.
#'
#' @param token_targets Optional named list for obtaining tokens for several APIs
#'   through one login. Build entries with [oauth_token_target()] or plain named
#'   lists. Each entry needs a `resource` identifier and `scopes`
#'   (also included in explicit client `scopes`). Optional `required_scopes` set that API's
#'   minimum permissions; `resource_ids` associate it with named `resource_bases`.
#'   Optional Microsoft `scope_aliases` identify unusual short permission names
#'   in responses. Requires provider support and `userinfo_required = FALSE`;
#'   cannot be combined with `resource` or SMART configuration.
#'   See `vignette("token-targets", package = "shinyOAuth")`
#'   ([online guide](https://lukakoning.github.io/shinyOAuth/articles/token-targets.html))
#'   for examples, provider-specific permission rules and declaration limits.
#' @param token_target_default Name of the API to use when a connection method
#'   omits `target`. Required with several targets; the sole target is selected
#'   automatically.
#'
#' @param authorization_method Browser method for sending the authorization
#'   request: `"GET"` (default) or provider-supported `"POST"`. POST submits form
#'   fields instead of a URL query.
#'   Use the module's `request_login()` or [prepare_authorization_request()]; URL-only
#'   helpers reject POST.
#' @param response_mode How the provider returns the login result. `NULL`
#'   (default) omits the parameter, using the provider's normal query callback.
#'   `"query"` explicitly requests URL parameters; `"form_post"` requests an HTTP POST.
#'   POST callbacks require [oauth_form_post_ui()].
#'
#'   Signed responses (JWT Secured Authorization Response Mode, JARM)
#'   use `"jwt"`, `"query.jwt"`, or `"form_post.jwt"`
#'   and require [oauth_module_server()]. `"jwt"` uses the query transport for
#'   this authorization-code flow. `"form_post.jwt"` also needs
#'   [oauth_form_post_ui()]. [handle_callback()] does not handle JARM.
#'   Requested modes must be in `response_modes_supported` when advertised;
#'   fragment modes are not supported.
#'
#' @param resource Optional RFC 8707 resource indicator(s). Supply a character
#'   vector of absolute URIs to request audience-restricted tokens for one or
#'   more protected resources. Each value is sent as a repeated `resource`
#'   parameter on the authorization request, initial token exchange, and token
#'   refresh requests. Default is `character(0)`. When configured, remove
#'   `resource` from provider `extra_auth_params` and `extra_token_params`.
#'   Defining it in both places raises a configuration error.
#'
#' @param claims Optional request for specific OIDC user information, beyond scopes.
#'   Default `NULL` sends no request. Supply a list with `userinfo` and/or
#'   `id_token` members, for example
#'   `list(userinfo = list(email = list(essential = TRUE)))`.
#'   Use `claims_validation = "strict"` if an unmet request must stop login.
#'
#'   Use `NULL` to request a claim without a constraint, `value` for one acceptable
#'   value, or `values` for several. Lists are converted to JSON for the provider;
#'   a pre-encoded JSON object is also accepted. The provider must support claims
#'   requests. See Claims requests below for validation and numeric limits.
#'
#' @param enforce_callback_issuer Logical or `NULL`. When `TRUE`, enforce that
#'   authorization responses handled through this client include an RFC 9207
#'   `iss` parameter and reject callbacks unless it exactly matches
#'   `provider@issuer`. This is recommended when one callback URL can receive
#'   responses from more than one authorization server. Requires the provider
#'   to have a configured `issuer`.
#'
#'   When `NULL` (the [oauth_client()] helper default), shinyOAuth
#'   auto-enables this check for providers that advertise
#'   `authorization_response_iss_parameter_supported = TRUE` and have a
#'   configured `issuer`, such as OIDC discovery providers that expose RFC 9207
#'   support. Set `FALSE` to opt out explicitly.
#'
#' @param compare_callback_issuer Logical or `NULL`. Compare any supplied callback
#'   `iss` exactly with `provider@issuer`, while allowing absence when
#'   `enforce_callback_issuer = FALSE`. `NULL` enables comparison when an issuer
#'   is configured, except when `enforce_callback_issuer = FALSE` was explicitly
#'   supplied. This preserves the existing complete opt-out. Set
#'   `compare_callback_issuer = TRUE` with `enforce_callback_issuer = FALSE` to
#'   check present values without requiring older providers to send `iss`.
#'   Required issuer presence always enables comparison, even when this separate
#'   flag is `FALSE`. Validated JARM supplies
#'   its own issuer protection without requiring a redundant outer `iss`.
#'
#' @param authorization_server_mode Declares whether this client is part of an
#'   application that can interact with more than one authorization server,
#'   and which RFC 9700 mix-up defense it uses. One of:
#'
#'   - `"single"` (default): the application uses only one authorization
#'     server, so RFC 9700 does not require a mix-up defense.
#'   - `"multi_issuer"`: authorization responses identify their issuer. JARM
#'     response modes satisfy this requirement through their validated `iss`
#'     claim. Direct response modes require the provider to advertise
#'     `authorization_response_iss_parameter_supported = TRUE`; shinyOAuth then
#'     requires and validates the RFC 9207 `iss` response parameter. Missing
#'     support metadata is treated as absence of this defense.
#'   - `"multi_redirect_uri"`: each authorization server uses a distinct
#'     redirect URI. Supply the complete set through
#'     `authorization_server_redirect_uris`. This mode is supported by
#'     [oauth_module_server()], which compares the browser-visible canonical
#'     scheme, authority, and path before parsing callback values.
#'
#' @param authorization_server_redirect_uris Complete character vector of
#'   redirect URIs used by the application for its authorization servers when
#'   `authorization_server_mode = "multi_redirect_uri"`. It must contain at
#'   least two canonically distinct scheme/authority/path routes and include
#'   this client's `redirect_uri`. Query and fragment components do not make
#'   routes distinct.
#'
#' @param scope_validation Controls how scope discrepancies are handled when
#'   the authorization server grants fewer scopes than requested. RFC 6749
#'   Section 3.3 permits servers to issue tokens with reduced scope, and
#'   Section 5.1 allows token responses to omit `scope` when it is unchanged
#'   from the requested scope.
#'
#'   - `"warn"` (default): Emits a warning but continues authentication if
#'     scopes are missing.
#'   - `"strict"`: Throws an error if any requested scope is missing from the
#'     granted scopes. Omitted `scope` is treated as unchanged, not as an
#'     error.
#'   - `"none"`: Skips scope validation entirely.
#'
#' @param scope_policy Internal versioned scope policy, installed by SMART
#'   adapters. Ordinary OAuth clients use the default policy. SMART permission
#'   requirements apply independently of `scope_validation`.
#'   This parameter is not an argument to [oauth_client()].
#'
#' @param smart Internal SMART configuration installed by [smart_client()],
#'   empty for ordinary clients. This is not an argument to [oauth_client()].
#'
#' @param resource_bases Optional named character vector of approved API base
#'   URLs for [oauth_connection()] and [oauth_connections()], default `character()`.
#'   Each resource ID starts with a letter and contains letters, digits, `_` or
#'   `-` (at most 64 bytes). Up to 64 bases are supported. HTTPS is required except for
#'   loopback development URLs. Requests through a connection stay within the
#'   exact scheme, host, effective port and base path; redirects are disabled.
#'   Bases exclude user information, query strings, fragments, dot segments,
#'   repeated slashes, semicolon parameters and ambiguous encoded characters.
#'   This is local request policy, not evidence of token audience, and does not
#'   add the OAuth `resource` authorization parameter.
#' @param required_scopes Optional requested scopes that every usable connection
#'   needs, default `character()`. Other requested scopes may be absent from a
#'   limited grant. Ordinary OAuth clients compare literal scopes; [smart_client()]
#'   selects SMART semantic comparison and also enforces these permissions when
#'   validating token responses. Explicit refresh narrowing retains these scopes.
#' @param label Optional display label used in connection summaries; defaults to
#'   the provider name, with control characters replaced by spaces and shortened
#'   to 128 UTF-8 bytes if needed. If the provider name is empty, missing or not a
#'   single string, the default is `"OAuth provider"`. Explicit labels must be non-empty strings of at
#'   most 128 bytes without control characters. Labels contain no credentials or
#'   patient context.
#'
#' @param claims_validation What to do if requested claims are missing or have
#'   unexpected values. `"warn"` continues with a warning, `"strict"` stops
#'   login, refresh or [get_userinfo()], and `"none"` skips the check.
#'   When omitted, [oauth_client()] uses
#'   `"warn"` if `claims` includes `essential = TRUE`, `value`, or `values`
#'   requirements, and `"none"` otherwise. Checks on `claims[["id_token"]]` require
#'   ID token validation (`id_token_validation = TRUE` or `use_nonce = TRUE`).
#'   Checks on `claims[["userinfo"]]` require `userinfo_required = TRUE` and
#'   a configured UserInfo endpoint on the provider.
#'
#' @param trusted_id_token_audiences Character vector of additional ID-token
#'   audiences explicitly trusted by this client. Defaults to `character(0)`,
#'   which permits only `client_id`. The token must always include `client_id`
#'   in `aud`; when `azp` is present it must equal `client_id`.
#'   Values are matched exactly and case-sensitively and apply to identity-token
#'   recipients, independently of API resource addresses.
#' @param required_acr_values Optional character vector of acceptable login
#'   requirements, such as a provider's multi-factor authentication (MFA) policy.
#'   Use the provider's Authentication Context Class Reference (ACR) identifiers.
#'   The validated ID token must contain a matching `acr` or login fails.
#'   The request also sends `acr_values` as a hint unless the ID token
#'   claims request already specifies one or more `acr` values.
#'   Requires `id_token_validation = TRUE` and an `issuer`.
#'   Default `character(0)` imposes no requirement.
#'
#' @param userinfo_jwt_required_time_claims Optional character vector of
#'   temporal JWT claims that must be present when the UserInfo response is a
#'   signed JWT (`application/jwt`). Allowed values are `"exp"`, `"iat"`, and
#'   `"nbf"`.
#'
#'   The default, `character(0)`, checks these claims only when present.
#'   Set, for example, `userinfo_jwt_required_time_claims = "exp"`
#'   to require an expiry on signed UserInfo JWTs; multiple values require
#'   the corresponding time claims.
#'
#' @param introspect If `TRUE`, ask the provider to confirm the access token is active
#'   before completing login and module refreshes. Requires `introspection_url`;
#'   an unsuccessful check or a response other than `active = TRUE` stops the
#'   operation. Default `FALSE`.
#'
#' @param introspection_checks Optional character vector of additional
#'   requirements to enforce on the introspection response when
#'   `introspect = TRUE`. Supported values:
#'   - `"sub"`: require the introspected `sub` to match the session subject
#'     (from a validated ID token `sub` when available, else from userinfo
#'     `sub`).
#'   - `"client_id"`: require the introspected `client_id` to match your OAuth
#'     client id.
#'   - `"scope"`: validate introspected `scope` against requested scopes
#'     (respects the client's `scope_validation` mode).
#'   - `"token_type"`: require introspection to return `token_type`. This is
#'     useful for sender-constrained deployments such as DPoP, where
#'     introspection can authoritatively report `token_type = "DPoP"`.
#'   Default is `character(0)`.
#'   Providers may omit these fields from introspection responses.
#'
#' @param state_store Storage for pending logins. The default
#'   `cachem::cache_mem(max_age = 300)` is suitable for one R process.
#'   For multiple app processes, supply a shared [custom_cache()] with atomic
#'   `[["take"]]()` and use the same `state_key` on every process.
#'   Plain `cachem::cache_disk()` is unsafe for shared login state because its
#'   separate read and delete operations do not prevent simultaneous reuse.
#'   See [custom_cache()] for method and stored-value requirements.
#'
#' @param state_payload_max_age Maximum age of a pending login's encrypted state, in
#'   seconds. Default 300. This is checked separately from the state store's
#'   entry lifetime; both must allow the returning login.
#'
#' @param state_entropy Length in characters of the random state identifier, from
#'   22 to 128. Default 64.
#' @param state_transport How pending-login state travels through the provider.
#'   `"encrypted"` (default) sends the encrypted payload. `"reference"` sends only
#'   the opaque identifier (22-128 characters) and retains the encrypted payload
#'   in `state_store`. Both modes enforce the same bindings and single-use
#'   consumption. Reference mode requires atomic `take()` for shared stores.
#'
#' @param state_key Secret used to encrypt and protect pending login details.
#'   A random key is generated when omitted. This is separate from
#'   `client_secret` and is also used for public clients.
#'
#'   Deployments with multiple R processes use the same key and `state_store` across
#'   processes. The key is a character string or raw vector containing at least
#'   32 cryptographically random bytes. State uses authenticated AES-256-GCM
#'   and requires openssl >= 2.6.0.
#'
#' @param client_assertion_private_key Optional private key for `private_key_jwt` client authentication
#'   at the token endpoint. Can be an `openssl::key` or a PEM string containing a
#'   private key. Required when the provider's `token_auth_style = 'private_key_jwt'`.
#'   Also used to sign JAR Request Objects, regardless of the token auth style.
#'   Current outbound private-key JWT signing
#'   supports RSA, EC, and Ed25519 private keys. RSA keys support `RS256` and
#'   explicitly selected `RS384`; `RS512` and RSA-PSS (`PS256`, `PS384`, `PS512`)
#'   are not supported. Ed25519 keys support `Ed25519` (RFC 9864) and legacy
#'   `EdDSA` (the default for compatibility); Ed448 is not supported.
#'
#' @param client_assertion_private_key_kid Optional key identifier (kid) to include in the JWT header
#'   for `private_key_jwt` assertions and JAR Request Objects. Useful when the authorization server uses kid to
#'   select the correct verification key.
#'
#' @param client_assertion_alg Optional JWT signing algorithm to use for client assertions.
#'   When omitted, defaults to `HS256` for `client_secret_jwt`. For `private_key_jwt`, a
#'   compatible default is selected based on the private key type/curve (e.g., `RS256` for RSA
#'   or `ES256`/`ES384`/`ES512` for EC P-256/384/521, or `EdDSA` for Ed25519). If an explicit
#'   value is provided but incompatible with the key, validation fails early with a configuration
#'   error. When the provider advertises
#'   `token_endpoint_auth_signing_alg_values_supported`, both explicit values and
#'   inferred defaults must be included in that set.
#'   Supported values are `HS256`, `HS384`, `HS512` for client_secret_jwt and asymmetric algorithms
#'   supported for outbound signing (`RS256`, `RS384`, `ES256`, `ES384`, `ES512`, and
#'   `Ed25519` or legacy `EdDSA` with Ed25519 keys) for private keys. `RS512`, `PS256`, `PS384`, and `PS512`
#'   are not currently supported for outbound client assertions.
#'   Reusing an RSA key or HMAC secret requires the same signing algorithm across
#'   enabled profiles and endpoint overrides. Use separate keys or secrets when
#'   algorithms differ; see the advanced security vignette.
#'
#' @param client_assertion_audience Optional override for the `aud` claim used when building
#'   JWT client assertions (`client_secret_jwt` / `private_key_jwt`). By default, shinyOAuth
#'   uses the active token, introspection, or revocation request URL. PAR uses
#'   the issuer when configured, otherwise the canonical PAR URL, including
#'   when the request uses an mTLS alias. Set an explicit value when required
#'   by the provider's registration agreement.
#' @param endpoint_auth Named list of authentication overrides for `par`,
#'   `introspection`, and `revocation`. Token exchange and refresh use the
#'   top-level client/provider authentication settings. Each entry may supply
#'   `token_auth_style`, `client_secret`, `client_assertion_private_key`,
#'   `client_assertion_private_key_kid`, `client_assertion_alg`,
#'   `client_assertion_audience`, `client_assertion_typ`, `extra_headers` (named character vector),
#'   and the `mtls_client_*` certificate/key/CA fields. Introspection and
#'   revocation may also use a separate `client_id`. Unspecified credentials
#'   inherit the client's settings. Discovered endpoint methods and signing
#'   algorithms are checked independently. PAR inherits token authentication.
#'   Extra token headers apply only to token exchange and refresh; set
#'   `extra_headers` explicitly for every other endpoint that needs them.
#' @param client_assertion_typ JWT header `typ` for client authentication.
#'   Defaults to `"JWT"` for existing providers. Use
#'   `"client-authentication+jwt"` with `client_assertion_audience` set to the
#'   provider's trusted issuer identifier for RFC 10070 client authentication.
#'
#' @param mtls_client_cert_file Optional path to the PEM-encoded client
#'   certificate (or certificate chain) used for RFC 8705 mutual TLS (mTLS) client
#'   authentication and certificate-bound protected-resource requests. Required
#'   when `provider@token_auth_style` is `"tls_client_auth"` or
#'   `"self_signed_tls_client_auth"`. The certificate matching the private key
#'   must appear first, followed by its issuers in chain order. CA-first bundles
#'   are rejected.
#' @param mtls_client_key_file Optional path to the PEM-encoded private key used
#'   with `mtls_client_cert_file`. Must be supplied together with
#'   `mtls_client_cert_file`, and is required for RFC 8705 mTLS client
#'   authentication.
#' @param mtls_client_key_password Optional password used to decrypt an encrypted
#'   PEM private key referenced by `mtls_client_key_file`.
#' @param mtls_client_ca_file Optional path to a PEM CA bundle used to validate
#'   the remote HTTPS server certificate when making mTLS requests. This is
#'   mainly useful for local or test environments that use self-signed server
#'   certificates.
#' @param mtls_certificate_bound_access_tokens Logical. Whether this
#'   client intends to request RFC 8705 certificate-bound access tokens when
#'   the provider advertises that capability. Default is `FALSE`.
#'
#'   When `TRUE`, authorization-server requests prefer discovered
#'   `mtls_endpoint_aliases`, even when `token_auth_style` is not an mTLS auth
#'   style. Token and protected-resource requests present the certificate.
#'
#'   Requires `mtls_client_cert_file` and `mtls_client_key_file`, and the
#'   provider must be configured with
#'   `mtls_client_certificate_bound_access_tokens = TRUE`.
#'   By default, `mtls_require_observed_cnf = TRUE` also requires locally
#'   observable confirmation of the certificate binding. For opaque tokens
#'   whose binding is enforced only by the servers, keep
#'   `mtls_certificate_bound_access_tokens = TRUE` and set
#'   `mtls_require_observed_cnf = FALSE`.
#' @param mtls_require_observed_cnf Logical, default `TRUE`. When
#'   `mtls_certificate_bound_access_tokens = TRUE`, require `cnf[["x5t#S256"]]`
#'   in the token response or introspection by default and verify that
#'   it matches the configured certificate. `FALSE` allows missing confirmation
#'   for server-enforced opaque bindings. Observed confirmation is validated;
#'   mismatches and conflicting claims are rejected.
#'
#' @param dpop_private_key Private key for tying tokens to this app's requests
#'   using Demonstrating Proof of Possession (DPoP). Only needed when your
#'   provider/API supports DPoP. Accepts an
#'   `openssl::key` or PEM private-key string, using RSA, EC, or Ed25519.
#'   [oauth_client()] then defaults `dpop_require_access_token` to `TRUE`.
#'   Supported signing algorithms are `RS256`, `RS384`, `ES256`, `ES384`, `ES512`, and
#'   `Ed25519` or legacy `EdDSA` with Ed25519 keys; RSA-PSS and other RSA signing algorithms are not supported for
#'   outgoing proofs. See `dpop_signing_alg` and the [advanced security vignette](https://lukakoning.github.io/shinyOAuth/articles/advanced-security.html).
#'
#' @param dpop_private_key_kid Optional key identifier (`kid`) to include in
#'   the JOSE header of DPoP proofs. Useful when the authorization or resource
#'   server expects a stable key identifier alongside the embedded public JWK.
#'
#' @param dpop_signing_alg Optional JWT signing algorithm to use for DPoP
#'   proofs. When omitted, a compatible asymmetric default is selected based on
#'   the private key type/curve (for example `RS256`, `ES256`, `ES384`, or
#'   `ES512`, or `EdDSA` for Ed25519). `RS512`, `PS256`, `PS384`, and `PS512` are
#'   not currently supported for outbound DPoP proofs. If an explicit value is
#'   provided but incompatible with the key, validation fails early with a
#'   configuration error. When the provider advertises
#'   `dpop_signing_alg_values_supported`, both explicit values and inferred
#'   defaults must be included in that set.
#'
#' @param dpop_require_access_token Logical or `NULL`. When `TRUE` and
#'   `dpop_private_key` is configured, shinyOAuth requires the authorization
#'   server to return `token_type = "DPoP"` for access tokens and rejects other
#'   token types, independently of the access token's representation. Observed
#'   binding data must match the configured key; requiring its presence is a
#'   separate policy (`dpop_require_observed_cnf`). In [oauth_client()], the default
#'   `NULL` resolves to `TRUE` when `dpop_private_key` is configured and to
#'   `FALSE` otherwise. Explicit `FALSE` also permits Bearer access tokens,
#'   including deployments where DPoP binds only the refresh token.
#'
#' @param dpop_require_observed_cnf Logical. When `TRUE`, shinyOAuth rejects
#'   `token_type = "DPoP"` access tokens unless it can observe `cnf[["jkt"]]`
#'   in the token response or introspection by default. Access tokens stay
#'   opaque for both DPoP and mTLS (RFC 9068 section 6). For other provider
#'   contracts, `options(shinyOAuth.access_token_cnf = "jwt")` also counts
#'   locally decoded `cnf` as observed. This does not verify the signature.
#'   Keep the default when you need independent confirmation from the provider.
#'   Default is `FALSE`.
#'
#' @param request_object_mode Controls how the authorization request is
#'   transported to the provider.
#'
#'   - `"parameters"` (default): send OAuth parameters directly on the browser
#'     redirect URL.
#'   - `"request"`: send a signed JWT-secured authorization request (JAR;
#'     RFC 9101) via the `request` parameter.
#'   - `"request_uri"`: publish a signed Request Object by reference and send
#'     its URL via the `request_uri` parameter.
#'
#'   If the provider has a `par_url`, `"parameters"` and `"request"` are
#'   sent to that endpoint first using Pushed Authorization Requests (PAR).
#'   The browser then receives the provider-issued `request_uri` handle.
#'   Caller-published `"request_uri"` mode is separate from PAR and cannot
#'   be used when the provider requires PAR.
#'
#'   Use a signed Request Object when the provider requires JAR or when it must
#'   verify the integrity of the authorization parameters. `"request_uri"`
#'   lets the provider fetch the object from a published URL instead of carrying
#'   the JWT in the browser redirect. Both modes require signing material on
#'   the client. shinyOAuth prefers
#'   `client_assertion_private_key` when present; otherwise it falls back to HMAC signing
#'   with `client_secret`. When Request Object encryption is configured,
#'   shinyOAuth signs first and then wraps the signed Request Object in a JWE.
#'   Caller-managed `request_uri` publication requires HTTPS; HTTP URLs are
#'   rejected even when another configured host policy would otherwise allow
#'   them, as required by RFC 9101 Section 5.2.
#'   If the provider advertises `request_uri_registration_required = TRUE`,
#'   caller-managed `request_uri` publication still depends on the provider
#'   having that URI or a matching wildcard prefix registered for the client;
#'   shinyOAuth cannot verify that server-side registration automatically.
#' @param request_object_signing_alg Optional JWS algorithm override for
#'   signed authorization requests when `request_object_mode` uses a
#'   Request Object (`"request"` or `"request_uri"`).
#'   When omitted, shinyOAuth chooses `HS256` for HMAC-based signing or a
#'   compatible asymmetric default based on `client_assertion_private_key` (for example
#'   `RS256`, `RS384`, `ES256`, `ES384`, `ES512`, or `EdDSA` for Ed25519). `RS512`, `PS256`,
#'   `PS384`, and `PS512` are not currently supported for outbound
#'   signed authorization requests.
#'
#' @param request_object_audience Optional override for the `aud` claim
#'   used in signed authorization requests. By default, shinyOAuth uses the
#'   provider issuer when available. When
#'   `request_object_mode = "request"` or `"request_uri"`, the provider
#'   needs either a configured issuer or this override to identify the
#'   authorization server in the signed Request Object.
#' @param request_object_encryption_alg Optional JWE key-management
#'   algorithm override for encrypted Request Objects. Current outbound support
#'   is limited to `RSA-OAEP`. Encryption requires both this value and
#'   `request_object_encryption_enc`.
#' @param request_object_encryption_enc Optional JWE content-encryption
#'   algorithm override for encrypted Request Objects. Current outbound support
#'   is limited to the AES-CBC-HMAC family (`A128CBC-HS256`,
#'   `A192CBC-HS384`, `A256CBC-HS512`). Encryption also requires
#'   `request_object_encryption_alg`.
#' @param request_object_encryption_kid Optional key identifier (`kid`)
#'   used to select one provider encryption key and emit the outer JWE `kid`
#'   header. This is mainly useful when the provider publishes more than one
#'   Request Object encryption key.
#' @param request_object_ttl Positive number of seconds to keep signed
#'   authorization request objects (`request` JWTs) valid. When
#'   `request_object_mode = "request_uri"`, shinyOAuth also uses this
#'   value as the default publication window for the referenced Request Object
#'   URI. Default is `45`.
#' @param request_object_nbf_skew Optional non-negative number of
#'   seconds. When provided, shinyOAuth adds an `nbf` claim set to
#'   `iat - request_object_nbf_skew` so deployments can tolerate small
#'   clock skew while still emitting bounded request-object validity windows.
#'   `NULL` (the default) omits `nbf`. Request-object `nbf` is reserved
#'   by shinyOAuth and cannot be supplied through extra authorization
#'   parameters.
#'
#' @param jarm_signed_response_alg Optional expected JWS algorithm for
#'   signed JWT Secured Authorization Responses (JARM). When omitted and the
#'   effective response mode is JARM, shinyOAuth defaults to `RS256`. This
#'   value is not sent dynamically on the authorization request; it must match
#'   the client metadata and provider behavior configured out-of-band for that
#'   client. Current inbound support accepts `HS256`, `HS384`, `HS512`,
#'   `RS256`, `RS384`, `RS512`, `ES256`, `ES384`, `ES512`, `Ed25519`, and `EdDSA`.
#'   RSA-PSS (`PS256`, `PS384`, `PS512`) and unsecured `none` are not accepted
#'   for inbound JARM.
#' @param jarm_encrypted_response_alg Optional expected JWE
#'   key-management algorithm for encrypted JARM responses. Current inbound
#'   support is limited to `RSA-OAEP`. Like
#'   `jarm_signed_response_alg`, this reflects out-of-band client
#'   metadata and expected provider behavior rather than an authorization
#'   request parameter emitted by shinyOAuth.
#' @param jarm_encrypted_response_enc Optional expected JWE
#'   content-encryption algorithm for encrypted JARM responses. Current inbound
#'   support is limited to the AES-CBC-HMAC family (`A128CBC-HS256`,
#'   `A192CBC-HS384`, `A256CBC-HS512`). When omitted while
#'   `jarm_encrypted_response_alg` is set, shinyOAuth defaults to
#'   `A128CBC-HS256`. This must also match the provider-side JARM client
#'   metadata when encrypted responses are enabled.
#' @param jarm_decryption_private_key Optional private key
#'   used to decrypt encrypted JARM responses. Can be an `openssl::key` or a
#'   PEM string containing a private key. Required when encrypted JARM is
#'   enabled.
#' @param jarm_decryption_private_key_kid Optional key
#'   identifier (`kid`) associated with
#'   `jarm_decryption_private_key`.
#' @param jarm_max_lifetime Positive number of seconds. Maximum accepted
#'   lifetime for a JARM response JWT. Default is 600 seconds, matching JARM's
#'   recommended 10-minute upper bound for authorization response JWTs. When a
#'   JARM payload includes `iat`, shinyOAuth enforces
#'   `exp - iat <= jarm_max_lifetime`; otherwise it falls back to the
#'   remaining `exp` window at validation time. Applies only when
#'   `response_mode` uses JARM.
#'
#' @section Claims requests:
#' Use an R list for most applications. `values` vectors become JSON arrays,
#' including single-element vectors. Each claim entry is `NULL` or a named list;
#' `essential` must be logical, and `value` and `values` cannot be combined.
#' Pre-encoded JSON must use unique member names, object-valued target sections
#' and nonempty arrays for `values`. Invalid requests are rejected even when
#' `claims_validation = "none"` disables checking returned values.
#'
#' Numbers use R's numeric precision and must be finite and within
#' `+/- (2^53 - 1)`. Use strings for larger exact identifiers or decimal values
#' that R cannot represent accurately. UserInfo claim checks require automatic
#' profile retrieval and a configured UserInfo endpoint.
#'
#' @return Calling the constructor creates an `OAuthClient` object.
#' @example inst/examples/oauth_client.R
#'
#' @param introspect_elements Compatibility alias for `introspection_checks`.
#' @param client_private_key Compatibility alias for `client_assertion_private_key`.
#' @param client_private_key_kid Compatibility alias for `client_assertion_private_key_kid`.
#' @param userinfo_jwt_required_temporal_claims Compatibility alias for `userinfo_jwt_required_time_claims`.
#' @param mtls_request_certificate_bound_access_tokens Compatibility alias for `mtls_certificate_bound_access_tokens`.
#' @param tls_client_cert_file Compatibility alias for `mtls_client_cert_file`.
#' @param tls_client_key_file Compatibility alias for `mtls_client_key_file`.
#' @param tls_client_key_password Compatibility alias for `mtls_client_key_password`.
#' @param tls_client_ca_file Compatibility alias for `mtls_client_ca_file`.
#' @param authorization_request_mode Compatibility alias for `request_object_mode`.
#' @param authorization_request_signing_alg Compatibility alias for `request_object_signing_alg`.
#' @param authorization_request_audience Compatibility alias for `request_object_audience`.
#' @param authorization_request_encryption_alg Compatibility alias for `request_object_encryption_alg`.
#' @param authorization_request_encryption_enc Compatibility alias for `request_object_encryption_enc`.
#' @param authorization_request_encryption_kid Compatibility alias for `request_object_encryption_kid`.
#' @param authorization_request_ttl Compatibility alias for `request_object_ttl`.
#' @param authorization_request_nbf_skew Compatibility alias for `request_object_nbf_skew`.
#' @export
OAuthClient <- S7::new_class(
  "OAuthClient",
  package = "shinyOAuth",
  properties = list(
    # Use class_any here to avoid load-order dependency on OAuthProvider symbol;
    # we validate it's actually an OAuthProvider in the validator below.
    provider = S7::class_any,
    client_id = S7::class_character,
    client_secret = S7::class_character,
    endpoint_auth = S7::new_property(S7::class_list, default = list()),
    redirect_uri = S7::class_character,
    scopes = S7::new_property(
      S7::class_character,
      default = quote(token_target_default_scopes(token_targets, provider))
    ),
    token_targets = S7::new_property(S7::class_list, default = list()),
    token_target_default = S7::new_property(
      S7::class_character,
      default = quote(
        if (length(token_targets) == 1L) names(token_targets) else character()
      )
    ),
    # Authorization response mode for authorization-code callbacks.
    response_mode = S7::new_property(
      S7::class_character,
      default = NA_character_
    ),
    resource = S7::new_property(
      S7::class_character,
      default = character(0)
    ),
    # Optional OIDC claims request parameter (OIDC Core §5.5):
    # can be NULL (no claims), a list (auto JSON-encoded), or a character
    # string (pre-encoded JSON). When a list, it is JSON-encoded using
    # jsonlite::toJSON(auto_unbox = TRUE, null = "null") during auth URL
    # construction.
    claims = S7::new_property(
      S7::class_any,
      default = NULL
    ),
    enforce_callback_issuer = S7::new_property(
      S7::class_logical,
      default = FALSE
    ),
    authorization_server_mode = S7::new_property(
      S7::class_character,
      default = "single"
    ),
    authorization_server_redirect_uris = S7::new_property(
      S7::class_character,
      default = character(0)
    ),
    scope_validation = S7::new_property(
      S7::class_character,
      default = "warn"
    ),
    claims_validation = S7::new_property(
      S7::class_character,
      default = "none"
    ),
    # OIDC acr enforcement (OIDC Core §2, §3.1.2.1): when non-empty, the ID
    # token's acr claim must match one of these values.
    required_acr_values = S7::new_property(
      S7::class_character,
      default = character(0)
    ),
    userinfo_jwt_required_time_claims = S7::new_property(
      S7::class_character,
      default = character(0)
    ),
    # Token introspection settings (RFC 7662): control whether login validates
    # the access token via the provider's introspection endpoint.
    introspect = S7::new_property(S7::class_logical, default = FALSE),
    introspect_elements = S7::new_property(
      S7::class_character,
      default = character(0)
    ),
    state_store = S7::new_property(
      S7::class_any,
      default = quote(cachem::cache_mem(max_age = 300))
    ),
    state_payload_max_age = S7::new_property(S7::class_numeric, default = 300),
    state_entropy = S7::new_property(S7::class_numeric, default = 64),
    state_transport = S7::new_property(
      S7::class_character,
      default = "encrypted"
    ),
    state_key = S7::new_property(
      S7::class_any,
      default = quote(random_urlsafe(n = 128))
    ),
    # Optional client assertion private key (PEM string or openssl::key) for private_key_jwt.
    client_assertion_private_key = S7::new_property(
      S7::class_any,
      default = NULL
    ),
    # Optional kid header to include when using private_key_jwt.
    client_assertion_private_key_kid = S7::new_property(
      S7::class_character,
      default = NA_character_
    ),
    # Optional override for client assertion signing algorithm. If NULL, defaults
    # to HS256 for client_secret_jwt and RS256 for private_key_jwt.
    client_assertion_alg = S7::new_property(
      S7::class_character,
      default = NA_character_
    ),
    # Optional override for the client assertion audience claim.
    client_assertion_audience = S7::new_property(
      S7::class_character,
      default = NA_character_
    ),
    mtls_client_cert_file = S7::new_property(
      S7::class_character,
      default = NA_character_
    ),
    mtls_client_key_file = S7::new_property(
      S7::class_character,
      default = NA_character_
    ),
    mtls_client_key_password = S7::new_property(
      S7::class_character,
      default = NA_character_
    ),
    mtls_client_ca_file = S7::new_property(
      S7::class_character,
      default = NA_character_
    ),
    mtls_certificate_bound_access_tokens = S7::new_property(
      S7::class_logical,
      default = FALSE
    ),
    # Optional DPoP proof key (PEM string or openssl::key) used to
    # sender-constrain token and resource requests.
    dpop_private_key = S7::new_property(S7::class_any, default = NULL),
    # Optional kid header to include in DPoP proofs.
    dpop_private_key_kid = S7::new_property(
      S7::class_character,
      default = NA_character_
    ),
    # Optional override for the DPoP proof signing algorithm.
    dpop_signing_alg = S7::new_property(
      S7::class_character,
      default = NA_character_
    ),
    # Optional strict mode: require DPoP access tokens when DPoP is enabled.
    dpop_require_access_token = S7::new_property(
      S7::class_logical,
      default = quote(!is.null(dpop_private_key))
    ),
    # Optional high-assurance mode: require observable DPoP cnf.jkt binding.
    dpop_require_observed_cnf = S7::new_property(
      S7::class_logical,
      default = FALSE
    ),
    # Authorization request transport: direct parameters or signed JAR request.
    request_object_mode = S7::new_property(
      S7::class_character,
      default = "parameters"
    ),
    # Optional override for the signed authorization request alg.
    request_object_signing_alg = S7::new_property(
      S7::class_character,
      default = NA_character_
    ),
    # Optional override for the signed authorization request aud claim.
    request_object_audience = S7::new_property(
      S7::class_character,
      default = NA_character_
    ),
    # Optional override for the Request Object JWE alg.
    request_object_encryption_alg = S7::new_property(
      S7::class_character,
      default = NA_character_
    ),
    # Optional override for the Request Object JWE enc.
    request_object_encryption_enc = S7::new_property(
      S7::class_character,
      default = NA_character_
    ),
    # Optional recipient-key selection hint for Request Object JWE.
    request_object_encryption_kid = S7::new_property(
      S7::class_character,
      default = NA_character_
    ),
    # Signed authorization request lifetime in seconds.
    request_object_ttl = S7::new_property(
      S7::class_numeric,
      default = 45
    ),
    # Optional request-object nbf skew in seconds; NA means omit nbf.
    request_object_nbf_skew = S7::new_property(
      S7::class_numeric,
      default = NA_real_
    ),
    # Optional override for the signed JARM alg.
    jarm_signed_response_alg = S7::new_property(
      S7::class_character,
      default = NA_character_
    ),
    # Optional override for the encrypted JARM alg.
    jarm_encrypted_response_alg = S7::new_property(
      S7::class_character,
      default = NA_character_
    ),
    # Optional override for the encrypted JARM enc.
    jarm_encrypted_response_enc = S7::new_property(
      S7::class_character,
      default = NA_character_
    ),
    # Optional private key used to decrypt encrypted JARM.
    jarm_decryption_private_key = S7::new_property(
      S7::class_any,
      default = NULL
    ),
    # Optional kid associated with the encrypted JARM decryption key.
    jarm_decryption_private_key_kid = S7::new_property(
      S7::class_character,
      default = NA_character_
    ),
    # Maximum accepted JARM JWT lifetime in seconds.
    jarm_max_lifetime = S7::new_property(S7::class_numeric, default = 600),
    # Require local confirmation independently of certificate presentation.
    mtls_require_observed_cnf = S7::new_property(
      S7::class_logical,
      default = TRUE
    ),
    trusted_id_token_audiences = S7::new_property(
      S7::class_character,
      default = character(0)
    ),
    compare_callback_issuer = S7::new_property(
      S7::class_logical,
      default = quote(
        is_valid_string(provider@issuer) &&
          (missing(enforce_callback_issuer) || isTRUE(enforce_callback_issuer))
      )
    ),
    client_assertion_typ = S7::new_property(
      S7::class_character,
      default = "JWT"
    ),
    # Append new properties to preserve the public positional constructor.
    resource_bases = S7::new_property(
      S7::class_character,
      default = character()
    ),
    required_scopes = S7::new_property(
      S7::class_character,
      default = character()
    ),
    label = S7::new_property(
      S7::class_character,
      default = quote(default_client_label(provider))
    ),
    authorization_method = S7::new_property(
      S7::class_character,
      default = "GET"
    ),
    # Internal, versioned policy selected by SMART clients. A generic client
    # retains literal scopes and RFC 6749 omission behavior.
    scope_policy = S7::new_property(S7::class_list, default = list()),
    smart = S7::new_property(S7::class_list, default = list())
  ),
  validator = function(self) oauth_client_validate(self)
)
OAuthClient <- api_class_argument_alias(
  OAuthClient,
  "introspect_elements",
  "introspection_checks"
)
OAuthClient <- api_preserve_constructor(
  OAuthClient,
  released = c(
    "provider",
    "client_id",
    "client_secret",
    "client_private_key",
    "client_private_key_kid",
    "client_assertion_alg",
    "client_assertion_audience",
    "tls_client_cert_file",
    "tls_client_key_file",
    "tls_client_key_password",
    "tls_client_ca_file",
    "mtls_request_certificate_bound_access_tokens",
    "authorization_request_mode",
    "response_mode",
    "authorization_request_signing_alg",
    "authorization_request_audience",
    "authorization_request_encryption_alg",
    "authorization_request_encryption_enc",
    "authorization_request_encryption_kid",
    "authorization_request_ttl",
    "authorization_request_nbf_skew",
    "dpop_private_key",
    "dpop_private_key_kid",
    "dpop_signing_alg",
    "dpop_require_access_token",
    "redirect_uri",
    "enforce_callback_issuer",
    "scopes",
    "resource",
    "claims",
    "state_store",
    "state_payload_max_age",
    "state_entropy",
    "state_key",
    "scope_validation",
    "claims_validation",
    "userinfo_jwt_required_temporal_claims",
    "required_acr_values",
    "introspect",
    "introspect_elements"
  ),
  aliases = c(
    client_private_key = "client_assertion_private_key",
    client_private_key_kid = "client_assertion_private_key_kid",
    userinfo_jwt_required_temporal_claims = "userinfo_jwt_required_time_claims",
    mtls_request_certificate_bound_access_tokens = "mtls_certificate_bound_access_tokens",
    tls_client_cert_file = "mtls_client_cert_file",
    tls_client_key_file = "mtls_client_key_file",
    tls_client_key_password = "mtls_client_key_password",
    tls_client_ca_file = "mtls_client_ca_file",
    authorization_request_mode = "request_object_mode",
    authorization_request_signing_alg = "request_object_signing_alg",
    authorization_request_audience = "request_object_audience",
    authorization_request_encryption_alg = "request_object_encryption_alg",
    authorization_request_encryption_enc = "request_object_encryption_enc",
    authorization_request_encryption_kid = "request_object_encryption_kid",
    authorization_request_ttl = "request_object_ttl",
    authorization_request_nbf_skew = "request_object_nbf_skew",
    introspect_elements = "introspection_checks"
  ),
  append = c("token_targets", "token_target_default", "state_transport")
)


# 2 Helper constructor ---------------------------------------------------------

#' Configure OAuth/OIDC client credentials and login settings
#'
#' @description
#' Create a client with the credentials assigned by your provider, the URL where
#' users return after login, and the permissions your app needs. Pass the result
#' to [oauth_module_server()].
#'
#' @details
#' Create the client outside `server()` so its settings and pending login state
#' remain available when the callback returns. Configure `provider`, `client_id`,
#' `client_secret` (if issued), `redirect_uri`, and `scopes` from the app
#' registration. Use `state_store` and `state_key` for shared login state across
#' workers, and validation arguments to require particular scopes, claims, or
#' authentication context. See the [usage vignette](https://lukakoning.github.io/shinyOAuth/articles/usage.html) for a complete app, or
#' the [advanced security vignette](https://lukakoning.github.io/shinyOAuth/articles/advanced-security.html) for certificate and signed-request settings.
#'
#' @inheritParams OAuthClient
#' @inheritSection OAuthClient Claims requests
#' @param client_assertion_profile Constructor preset for JWT client authentication.
#'   For new registrations that support RFC 10070, use `"rfc10070"`. It sets
#'   the sole audience to the trusted, concrete HTTPS issuer and the type
#'   to `"client-authentication+jwt"` across all endpoints. Conflicting explicit
#'   settings are rejected. The default `"provider"` preserves endpoint-specific
#'   defaults and overrides. Neither preset selects an authentication method
#'   or applies to JWT authorization grants.
#' @param ... Deprecated renamed arguments accepted temporarily for backward
#'   compatibility.
#'
#' @return [OAuthClient] object
#'
#' @example inst/examples/oauth_client.R
#'
#' @param introspect_elements Compatibility alias for `introspection_checks`. Supply only one spelling.
#' @export
oauth_client <- function(
  provider,
  client_id,
  client_secret = character(0),
  redirect_uri,
  enforce_callback_issuer = NULL,
  scopes = token_target_default_scopes(token_targets, provider),
  resource = character(0),
  claims = NULL,
  state_store = cachem::cache_mem(max_age = 300),
  state_payload_max_age = 300,
  state_entropy = 64,
  state_key = random_urlsafe(128),
  client_assertion_private_key = NULL,
  client_assertion_private_key_kid = NULL,
  client_assertion_alg = NULL,
  client_assertion_audience = NULL,
  mtls_client_cert_file = NULL,
  mtls_client_key_file = NULL,
  mtls_client_key_password = NULL,
  mtls_client_ca_file = NULL,
  mtls_certificate_bound_access_tokens = FALSE,
  request_object_mode = c("parameters", "request", "request_uri"),
  response_mode = NULL,
  request_object_signing_alg = NULL,
  request_object_audience = NULL,
  request_object_encryption_alg = NULL,
  request_object_encryption_enc = NULL,
  request_object_encryption_kid = NULL,
  request_object_ttl = 45,
  request_object_nbf_skew = NULL,
  dpop_private_key = NULL,
  dpop_private_key_kid = NULL,
  dpop_signing_alg = NULL,
  dpop_require_access_token = NULL,
  scope_validation = c("warn", "strict", "none"),
  claims_validation = c("none", "warn", "strict"),
  userinfo_jwt_required_time_claims = character(0),
  required_acr_values = character(0),
  introspect = FALSE,
  introspection_checks = character(0),
  authorization_server_mode = c(
    "single",
    "multi_issuer",
    "multi_redirect_uri"
  ),
  authorization_server_redirect_uris = character(0),
  dpop_require_observed_cnf = FALSE,
  jarm_signed_response_alg = NULL,
  jarm_encrypted_response_alg = NULL,
  jarm_encrypted_response_enc = NULL,
  jarm_decryption_private_key = NULL,
  jarm_decryption_private_key_kid = NULL,
  jarm_max_lifetime = 600,
  endpoint_auth = list(),
  mtls_require_observed_cnf = TRUE,
  trusted_id_token_audiences = character(0),
  compare_callback_issuer = NULL,
  client_assertion_typ = "JWT",
  authorization_method = "GET",
  resource_bases = character(),
  required_scopes = character(),
  label = default_client_label(provider),
  ...,
  introspect_elements = NULL,
  token_targets = list(),
  token_target_default = if (length(token_targets) == 1L) {
    names(token_targets)
  } else {
    character()
  },
  state_transport = c("encrypted", "reference"),
  client_assertion_profile = c("provider", "rfc10070")
) {
  introspect_elements <- resolve_argument_alias(
    introspection_checks,
    introspect_elements,
    missing(introspection_checks),
    missing(introspect_elements),
    "introspection_checks",
    "introspect_elements"
  )
  compat_args <- resolve_deprecated_constructor_args(
    dots = list(...),
    arg_map = c(
      client_private_key = "client_assertion_private_key",
      client_private_key_kid = "client_assertion_private_key_kid",
      userinfo_jwt_required_temporal_claims = "userinfo_jwt_required_time_claims",
      mtls_request_certificate_bound_access_tokens = "mtls_certificate_bound_access_tokens",
      tls_client_cert_file = "mtls_client_cert_file",
      tls_client_key_file = "mtls_client_key_file",
      tls_client_key_password = "mtls_client_key_password",
      tls_client_ca_file = "mtls_client_ca_file",
      authorization_request_mode = "request_object_mode",
      authorization_request_signing_alg = "request_object_signing_alg",
      authorization_request_audience = "request_object_audience",
      authorization_request_encryption_alg = "request_object_encryption_alg",
      authorization_request_encryption_enc = "request_object_encryption_enc",
      authorization_request_encryption_kid = "request_object_encryption_kid",
      authorization_request_ttl = "request_object_ttl",
      authorization_request_nbf_skew = "request_object_nbf_skew",
      authorization_signed_response_alg = "jarm_signed_response_alg",
      authorization_encrypted_response_alg = "jarm_encrypted_response_alg",
      authorization_encrypted_response_enc = "jarm_encrypted_response_enc",
      authorization_response_decryption_private_key = "jarm_decryption_private_key",
      authorization_response_decryption_private_key_kid = "jarm_decryption_private_key_kid"
    ),
    fn_name = "oauth_client",
    provided_new = c(
      client_assertion_private_key = !missing(client_assertion_private_key),
      client_assertion_private_key_kid = !missing(
        client_assertion_private_key_kid
      ),
      userinfo_jwt_required_time_claims = !missing(
        userinfo_jwt_required_time_claims
      ),
      mtls_certificate_bound_access_tokens = !missing(
        mtls_certificate_bound_access_tokens
      ),
      mtls_client_cert_file = !missing(mtls_client_cert_file),
      mtls_client_key_file = !missing(mtls_client_key_file),
      mtls_client_key_password = !missing(mtls_client_key_password),
      mtls_client_ca_file = !missing(mtls_client_ca_file),
      request_object_mode = !missing(request_object_mode),
      request_object_signing_alg = !missing(request_object_signing_alg),
      request_object_audience = !missing(request_object_audience),
      request_object_encryption_alg = !missing(request_object_encryption_alg),
      request_object_encryption_enc = !missing(request_object_encryption_enc),
      request_object_encryption_kid = !missing(request_object_encryption_kid),
      request_object_ttl = !missing(request_object_ttl),
      request_object_nbf_skew = !missing(request_object_nbf_skew),
      jarm_signed_response_alg = !missing(jarm_signed_response_alg),
      jarm_encrypted_response_alg = !missing(jarm_encrypted_response_alg),
      jarm_encrypted_response_enc = !missing(jarm_encrypted_response_enc),
      jarm_decryption_private_key = !missing(jarm_decryption_private_key),
      jarm_decryption_private_key_kid = !missing(
        jarm_decryption_private_key_kid
      )
    )
  )
  if (length(compat_args) > 0) {
    list2env(compat_args, envir = environment())
  }

  dpop_require_access_token_missing <-
    missing(dpop_require_access_token) || is.null(dpop_require_access_token)
  claims_validation_missing <- missing(claims_validation)

  warn_about_oauth_client_created_in_shiny(
    state_key_missing = missing(state_key)
  )

  authorization_server_mode <- match.arg(authorization_server_mode)
  state_transport <- match.arg(state_transport)
  client_assertion_profile <- match.arg(client_assertion_profile)
  if (client_assertion_profile == "rfc10070") {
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
      client_assertion_typ = if (!missing(client_assertion_typ)) {
        client_assertion_typ
      }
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
    client_assertion_audience <- issuer
    client_assertion_typ <- typ
  }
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
    missing(enforce_callback_issuer) || is.null(enforce_callback_issuer)
  if (
    !auto_enforce_callback_issuer &&
      !(is.logical(enforce_callback_issuer) &&
        length(enforce_callback_issuer) == 1 &&
        !is.na(enforce_callback_issuer))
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

  scope_validation <- match.arg(scope_validation)
  if (
    isTRUE(claims_validation_missing) &&
      claims_request_has_enforceable_requirements(claims)
  ) {
    claims_validation <- "warn"
  }
  claims_validation <- match.arg(claims_validation)
  if (!is.null(claims)) {
    problem <- provider_discovery_problem(
      provider,
      "claims_parameter_supported"
    )
    if (!is.null(problem)) {
      warn_pkg(problem, "The provider may ignore the requested claims.")
    }
  }
  request_object_mode <- match.arg(request_object_mode)
  jarm_encrypted_response_alg <- jarm_encrypted_response_alg %||%
    NA_character_
  jarm_encrypted_response_enc <-
    jarm_encrypted_response_enc %||% NA_character_
  if (
    is_valid_string(jarm_encrypted_response_alg %||% NA_character_) &&
      !is_valid_string(jarm_encrypted_response_enc %||% NA_character_)
  ) {
    jarm_encrypted_response_enc <- "A128CBC-HS256"
  }

  if (
    !isTRUE(dpop_require_access_token_missing) &&
      !(is.logical(dpop_require_access_token) &&
        length(dpop_require_access_token) == 1L &&
        !is.na(dpop_require_access_token))
  ) {
    err_input(
      "`dpop_require_access_token` must be NULL or a single non-NA logical."
    )
  }
  if (
    !(is.logical(dpop_require_observed_cnf) &&
      length(dpop_require_observed_cnf) == 1L &&
      !is.na(dpop_require_observed_cnf))
  ) {
    err_input(
      "`dpop_require_observed_cnf` must be a single non-NA logical."
    )
  }
  if (
    !(is.logical(mtls_certificate_bound_access_tokens) &&
      length(mtls_certificate_bound_access_tokens) == 1L &&
      !is.na(mtls_certificate_bound_access_tokens))
  ) {
    err_input(
      paste(
        "`mtls_certificate_bound_access_tokens`",
        "must be a single non-NA logical."
      )
    )
  }
  if (
    !(is.logical(mtls_require_observed_cnf) &&
      length(mtls_require_observed_cnf) == 1L &&
      !is.na(mtls_require_observed_cnf))
  ) {
    err_input(
      "`mtls_require_observed_cnf` must be a single non-NA logical."
    )
  }

  # Normalize scopes early so callers can provide a single space-delimited
  # string (common in OAuth examples) while internal code consistently sees
  # a character vector of individual tokens.
  if (!is.null(scopes)) {
    scopes_for_validation <- if (is.list(scopes)) {
      unlist(scopes, recursive = TRUE, use.names = FALSE)
    } else {
      scopes
    }
    validate_scopes(as.character(scopes_for_validation))
  }
  scopes <- as_scope_tokens(scopes %||% NULL)
  resource <- resource %||% character(0)
  userinfo_jwt_required_time_claims <- unique(tolower(
    userinfo_jwt_required_time_claims %||% character(0)
  ))

  if (isTRUE(dpop_require_access_token_missing)) {
    dpop_require_access_token <- !is.null(dpop_private_key)
  }

  validate_scopes(required_scopes)
  client <- OAuthClient(
    provider = provider,
    client_id = client_id,
    client_secret = client_secret,
    endpoint_auth = endpoint_auth,
    redirect_uri = redirect_uri,
    scopes = scopes,
    token_targets = token_targets,
    token_target_default = token_target_default,
    resource_bases = if (length(resource_bases)) {
      normalize_resource_bases(resource_bases)
    } else {
      resource_bases
    },
    required_scopes = normalize_scope_tokens(required_scopes),
    label = label,
    response_mode = response_mode,
    authorization_method = authorization_method,
    resource = resource,
    claims = claims,
    enforce_callback_issuer = isTRUE(resolved_enforce_callback_issuer),
    compare_callback_issuer = resolved_compare_callback_issuer,
    authorization_server_mode = authorization_server_mode,
    authorization_server_redirect_uris = authorization_server_redirect_uris,
    scope_validation = scope_validation,
    claims_validation = claims_validation,
    required_acr_values = required_acr_values,
    trusted_id_token_audiences = trusted_id_token_audiences,
    userinfo_jwt_required_time_claims = userinfo_jwt_required_time_claims,
    introspect = introspect,
    introspection_checks = introspect_elements,
    state_store = state_store,
    state_payload_max_age = state_payload_max_age,
    state_entropy = state_entropy,
    state_transport = state_transport,
    state_key = state_key,
    client_assertion_private_key = client_assertion_private_key,
    client_assertion_private_key_kid = client_assertion_private_key_kid %||%
      NA_character_,
    client_assertion_alg = client_assertion_alg %||% NA_character_,
    client_assertion_audience = client_assertion_audience %||% NA_character_,
    client_assertion_typ = client_assertion_typ,
    mtls_client_cert_file = mtls_client_cert_file %||% NA_character_,
    mtls_client_key_file = mtls_client_key_file %||% NA_character_,
    mtls_client_key_password = mtls_client_key_password %||% NA_character_,
    mtls_client_ca_file = mtls_client_ca_file %||% NA_character_,
    mtls_certificate_bound_access_tokens = isTRUE(
      mtls_certificate_bound_access_tokens
    ),
    mtls_require_observed_cnf = mtls_require_observed_cnf,
    dpop_private_key = dpop_private_key,
    dpop_private_key_kid = dpop_private_key_kid %||% NA_character_,
    dpop_signing_alg = dpop_signing_alg %||% NA_character_,
    dpop_require_access_token = isTRUE(dpop_require_access_token),
    dpop_require_observed_cnf = isTRUE(dpop_require_observed_cnf),
    request_object_mode = request_object_mode,
    request_object_signing_alg = request_object_signing_alg %||%
      NA_character_,
    request_object_audience = request_object_audience %||%
      NA_character_,
    request_object_encryption_alg = request_object_encryption_alg %||%
      NA_character_,
    request_object_encryption_enc = request_object_encryption_enc %||%
      NA_character_,
    request_object_encryption_kid = request_object_encryption_kid %||%
      NA_character_,
    request_object_ttl = request_object_ttl,
    request_object_nbf_skew = request_object_nbf_skew %||%
      NA_real_,
    jarm_signed_response_alg = jarm_signed_response_alg %||%
      NA_character_,
    jarm_encrypted_response_alg = jarm_encrypted_response_alg,
    jarm_encrypted_response_enc = jarm_encrypted_response_enc,
    jarm_decryption_private_key = jarm_decryption_private_key,
    jarm_decryption_private_key_kid = jarm_decryption_private_key_kid %||%
      NA_character_,
    jarm_max_lifetime = jarm_max_lifetime
  )

  if (client_has_mtls_certificate(client)) {
    tls_client_cert_thumbprint_s256(
      client@mtls_client_cert_file,
      client@mtls_client_key_file,
      client@mtls_client_key_password
    )
  }
  client
}

# 3 Validation and constructor support helpers ---------------------------------

## 3.1 Client validation -------------------------------------------------------

#' Validate distinct authorization-server redirect routes
#'
#' @param redirect_uri Redirect URI for the current client.
#' @param authorization_server_redirect_uris Complete redirect URI set for the
#'   application's authorization servers.
#' @return Invisibly returns `TRUE`; otherwise raises a configuration error.
#' @keywords internal
#' @noRd
validate_distinct_authorization_server_redirect_uris <- function(
  redirect_uri,
  authorization_server_redirect_uris
) {
  uris <- authorization_server_redirect_uris
  if (
    !is.character(uris) ||
      length(uris) < 2L ||
      anyNA(uris) ||
      !all(nzchar(trimws(uris)))
  ) {
    err_config(c(
      "`authorization_server_redirect_uris` must contain at least two non-empty absolute redirect URIs.",
      "i" = "Provide the complete redirect URI set for every authorization server used by the application."
    ))
  }

  routes <- lapply(uris, oauth_callback_route)
  if (any(vapply(routes, is.null, logical(1)))) {
    err_config(
      "Every `authorization_server_redirect_uris` value must be an absolute URI with a scheme and authority."
    )
  }
  route_keys <- vapply(
    routes,
    function(route) {
      paste(
        route[["scheme"]],
        route[["hostname"]],
        route[["port"]],
        route[["path"]],
        sep = "\n"
      )
    },
    ""
  )
  if (anyDuplicated(route_keys)) {
    err_config(c(
      "`authorization_server_redirect_uris` must use a distinct canonical scheme, authority, and path for every authorization server.",
      "x" = "Changing only the query string does not create a distinct callback route."
    ))
  }

  current_route <- oauth_callback_route(redirect_uri)
  current_key <- if (is.null(current_route)) {
    NA_character_
  } else {
    paste(
      current_route[["scheme"]],
      current_route[["hostname"]],
      current_route[["port"]],
      current_route[["path"]],
      sep = "\n"
    )
  }
  if (is.na(current_key) || !(current_key %in% route_keys)) {
    err_config(c(
      "The client's `redirect_uri` must be included in `authorization_server_redirect_uris`.",
      "i" = "Routes are compared by canonical scheme, authority, and path."
    ))
  }

  invisible(TRUE)
}

oauth_client_redirect_host_problem <- function(redirect_uri) {
  if (!is_ok_host(redirect_uri)) {
    return(paste0(
      "OAuthClient: redirect URI not accepted as a host ",
      "(see `?is_ok_host` for details)"
    ))
  }
  NULL
}

oauth_client_tls_files_problem <- function(client) {
  for (field in c(
    "mtls_client_cert_file",
    "mtls_client_key_file",
    "mtls_client_ca_file"
  )) {
    path <- S7::prop(client, field)
    if (is_valid_string(path) && !file.exists(path)) {
      return(paste0("OAuthClient: ", field, " must point to an existing file"))
    }
  }
  NULL
}

#' Internal: validate one OAuthClient configuration
#'
#' Used by the [OAuthClient] S7 class before the rest of the package builds
#' authorization URLs, exchanges tokens, or processes callbacks.
#'
#' @param self [OAuthClient] instance under validation.
#' @return `NULL` for a valid client, otherwise a length-1 validation error
#'   string.
#' @keywords internal
#' @noRd
oauth_client_validate <- function(self) {
  problem <- client_registration_problem(self) %||%
    client_redirect_problem(self)
  if (!is.null(problem)) {
    return(problem)
  }

  response_mode_info <- resolve_oauth_client_response_mode(self)
  if (!is.null(response_mode_info[["error"]])) {
    return(response_mode_info[["error"]])
  }
  jarm_response_mode <- response_mode_info[["mode"]] %in%
    c("query.jwt", "form_post.jwt")
  problem <- client_routing_problem(self, jarm_response_mode) %||%
    client_state_transport_problem(self)
  if (!is.null(problem)) {
    return(problem)
  }

  tok_style <- normalize_token_auth_style(
    self@provider@token_auth_style %||% "header"
  )
  problem <- client_credentials_problem(self, tok_style) %||%
    client_id_token_secret_problem(self) %||%
    client_assertion_problem(self, tok_style)
  if (!is.null(problem)) {
    return(problem)
  }

  request_mode <- self@request_object_mode %||% "parameters"
  if (
    !is.character(request_mode) ||
      length(request_mode) != 1L ||
      is.na(request_mode)
  ) {
    return(
      "OAuthClient: request_object_mode must be a scalar character string"
    )
  }

  client_jarm_problem(self, jarm_response_mode) %||%
    client_request_object_problem(self, request_mode) %||%
    client_dpop_problem(self) %||%
    client_mtls_problem(self, tok_style) %||%
    client_state_store_problem(self) %||%
    client_scopes_problem(self) %||%
    client_claims_problem(self) %||%
    client_identity_problem(self) %||%
    client_introspection_problem(self) %||%
    client_hmac_algorithm_problem(self) %||%
    tryCatch(client_rsa_algorithm_problem(self), error = conditionMessage)
}


## 3.2 Constructor warnings ----------------------------------------------------

#' Warn when a client is created inside Shiny server code
#'
#' Emits a once-per-session warning when an [OAuthClient] is constructed while a
#' live Shiny session is active, because redirect-based OAuth flows typically
#' require stable client configuration across sessions. Used by
#' [oauth_client()] before the constructed client is returned.
#'
#' @param state_key_missing Whether `oauth_client()` auto-generated the state
#'   key for this client.
#' @return Invisibly returns `TRUE` when a warning is emitted; otherwise
#'   invisibly returns `NULL`.
#' @keywords internal
#' @noRd
warn_about_oauth_client_created_in_shiny <- function(state_key_missing = NA) {
  if (.is_test()) {
    return(invisible(NULL))
  }

  sess <- get_current_shiny_session()
  if (is.null(sess)) {
    return(invisible(NULL))
  }

  bullets <- c(
    "!" = paste0(
      "Detected OAuth client construction while a Shiny session is active. ",
      "This is usually a bug: the OAuth login flow involves a redirect which creates a new session."
    )
  )

  if (isTRUE(state_key_missing)) {
    bullets <- c(
      bullets,
      "x" = paste0(
        "Because you did not supply `state_key`, it will be auto-generated for this session ",
        "and callbacks in the post-redirect session will be unable to decrypt/validate state."
      )
    )
  } else {
    bullets <- c(
      bullets,
      "i" = paste0(
        "Construct your `OAuthClient` once outside server logic (e.g., in global scope) and reuse it.",
        " If you must create clients dynamically, ensure `state_key` is stable across sessions and (for multi-worker deployments) shared across workers."
      )
    )
  }

  warn_pkg(
    "OAuthClient created inside Shiny",
    bullets,
    .frequency = "once",
    .frequency_id = "oauth-client-created-in-shiny"
  )

  invisible(TRUE)
}
