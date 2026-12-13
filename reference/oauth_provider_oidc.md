# Create a generic OpenID Connect (OIDC) [OAuthProvider](https://lukakoning.github.io/shinyOAuth/reference/OAuthProvider.md)

Build OIDC provider URLs from a base address and known endpoint paths.
Use this when configuring an OIDC service without discovery, with its
endpoint paths available from the service configuration or
documentation. Use
[`oauth_provider_oidc_discover()`](https://lukakoning.github.io/shinyOAuth/reference/oauth_provider_oidc_discover.md)
if your provider offers discovery, which looks up its actual URLs. This
helper is for manual configuration; its default paths must match the
service you are using.

## Usage

``` r
oauth_provider_oidc(
  name,
  base_url,
  auth_path = "/authorize",
  token_path = "/token",
  userinfo_path = "/userinfo",
  introspection_path = "/introspect",
  use_nonce = TRUE,
  id_token_validation = TRUE,
  jwks_host_issuer_match = TRUE,
  allowed_token_types = c("Bearer"),
  ...,
  token_auth_style = "header",
  issuer = base_url
)
```

## Arguments

- name:

  Friendly name for the provider

- base_url:

  Base URL for OIDC endpoints, without a query or fragment. Paths are
  appended with one slash, even if the base includes a tenant path. Each
  endpoint path may start with a slash. Set `userinfo_path` or
  `introspection_path` to `NULL` to omit that endpoint.

- auth_path:

  Authorization endpoint path (default: "/authorize")

- token_path:

  Token endpoint path (default: "/token")

- userinfo_path:

  User info endpoint path (default: "/userinfo")

- introspection_path:

  Token introspection endpoint path (default: "/introspect")

- use_nonce:

  Logical, whether to use OIDC nonce. Defaults to TRUE

- id_token_validation:

  Logical, whether to validate ID tokens automatically for this
  provider. Defaults to TRUE

- jwks_host_issuer_match:

  When TRUE (default), require the discovered JWKS host to match the
  issuer host exactly. `jwks_host_allow_only` takes precedence and can
  specify a different exact hostname. `FALSE` disables issuer-host
  matching.

- allowed_token_types:

  Character vector of allowed token types for access tokens issued by
  this provider. Defaults to 'Bearer'

- ...:

  Additional arguments passed to
  [`oauth_provider()`](https://lukakoning.github.io/shinyOAuth/reference/oauth_provider.md)

- token_auth_style:

  Token endpoint client authentication style passed to
  [`oauth_provider()`](https://lukakoning.github.io/shinyOAuth/reference/oauth_provider.md).
  Defaults to `"header"`.

- issuer:

  Exact OIDC issuer identifier. Defaults to `base_url`, retaining any
  trailing slash. Supply this explicitly when your provider identifies
  itself with a different URL from the one used to build endpoint
  addresses.

## Value

[OAuthProvider](https://lukakoning.github.io/shinyOAuth/reference/OAuthProvider.md)
object

## Examples

``` r
# Configure generic OAuth 2.0 provider (no OIDC)
generic_provider <- oauth_provider(
  name = "example",
  auth_url = "https://example.com/oauth/authorize",
  token_url = "https://example.com/oauth/token",
  # Optional URL for fetching user info:
  userinfo_url = "https://example.com/oauth/userinfo"
)

# Configure generic OIDC provider manually
# (This defaults to using nonce & ID token validation)
generic_oidc_provider <- oauth_provider_oidc(
  name = "My OIDC",
  base_url = "https://my-issuer.example.com"
)

# Look up an OIDC provider's settings with discovery
# (requires network access)
if (interactive()) {
  # Using Auth0 sample issuer as an example
  oidc_discovery_provider <- oauth_provider_oidc_discover(
    issuer = "https://samples.auth0.com/"
  )
}

# GitHub preconfigured provider
github_provider <- oauth_provider_github()

# Google preconfigured provider
google_provider <- oauth_provider_google()

# Microsoft preconfigured provider
# For a complete app using a custom tenant ID, see:
# https://lukakoning.github.io/shinyOAuth/reference/oauth_provider_microsoft.html

# Spotify preconfigured provider
spotify_provider <- oauth_provider_spotify()

# Slack via OIDC discovery
# (requires network access)
if (interactive()) {
  slack_provider <- oauth_provider_slack()
}

# Keycloak
# (requires configured Keycloak realm; example below is therefore not run)
if (interactive()) {
  options(shinyOAuth.allow_insecure_oidc_loopback = TRUE)
  oauth_provider_keycloak(base_url = "http://localhost:8080", realm = "myrealm")
}

# Auth0
# (requires configured Auth0 domain; example below is therefore not run)
if (interactive()) {
  oauth_provider_auth0(domain = "your-tenant.auth0.com")
}

# Okta
# (requires configured Okta domain; example below is therefore not run)
if (interactive()) {
  oauth_provider_okta(domain = "dev-123456.okta.com")
}
```
