# AI Coding Guide

## Project Snapshot

- shinyOAuth is an S7-based OAuth/OIDC toolkit for Shiny; top-level flow
  lives in R/oauth_module_server.R with supporting UI glue in
  R/use_shinyOAuth.R.
- Core domain objects are S7 classes in R/classes\_\_OAuthProvider.R,
  R/classes\_\_OAuthClient.R, R/classes\_\_OAuthToken.R; prefer helper
  constructors (`oauth_provider_*()`,
  [`oauth_client()`](https://lukakoning.github.io/shinyOAuth/reference/oauth_client.md))
  over manual `new_class` calls.
- S7 is a modern OOP system in R; follow existing patterns for generics,
  methods, and validation when extending or adding classes. Access
  properties with `@` (e.g., `client@state_key`), define with
  [`S7::new_property()`](https://rconsortium.github.io/S7/reference/new_property.html),
  and add class-level checks with `validator` arguments. See
  <https://rconsortium.github.io/S7/> for documentation.

## File Organization & Naming

- **Classes**: `R/classes__*.R` - S7 class definitions with
  [`S7::new_class()`](https://rconsortium.github.io/S7/reference/new_class.html),
  validators, and properties
- **Methods**: `R/methods__*.R` - S7 generic implementations (login,
  token, userinfo, client_bearer_req)
- **Utilities**: `R/utils__*.R` - Topic-organized helpers (http, jwt,
  jwks, crypt, state, url, scopes, shiny, random, base64url)
- **Providers**: `R/providers.R` and `R/providers__oidc_discovery.R` -
  Built-in provider configs and OIDC discovery
- **Development**: `playground/*.R` - Full working examples for manual
  provider testing (not shipped with package)
- **Examples**: `inst/examples/*.R` - Minimal code snippets illustrating
  specific features (shipped with package)
- Common R idioms: use `%||%` for null coalescing, `compact_list()` to
  drop NULL/NA from lists, `is_valid_string()` for non-empty string
  checks

## R File Style

- **File layout**: Start files with the main entry points for that
  topic, then place increasingly specific helper functions lower in the
  file.
- **File layout**: Add a short section introduction when it makes the
  purpose of the section easier to understand.
- **Section comments**: Use numbered section and subsection comments to
  organize R files, for example
  `# 1 Title goes here ------------------------------------------`,
  `## 1.2 Subtitle goes here ------------------------------------`, and
  `### 1.2.1 Subsubtitle goes here ------------------------------`.
- **Section comments**: The line of dashes following the section title
  must end at exactly column 80 (total line width = 80 characters
  including the leading `#` and title). Keep section text in regular
  sentence case, not title case.
- **Section comments**: Leave at least one empty line after every
  section title before the first code or explanatory comment, and at
  least two empty lines before the next section title.
- **Helper functions**: Prefer fewer helpers. Before adding or keeping a
  short helper, check how often it is used. Inline one-use helpers by
  default.
- **Helper functions**: Keep a one-use helper only if it is referenced
  in tests by name, wraps more than 10 lines of logic, is exported or
  documented, or is an `err_*`/`warn_*` helper whose named condition
  improves testing or reuse.
- **Documentation**: Every named function, including internal helpers,
  should have roxygen2-style documentation with a title, plain-language
  description, `@param` entries, and `@return`. Use `@keywords internal`
  and `@noRd` for non-exported helpers.
- **Refactors**: Reassess file boundaries during refactors: keep
  strongly related functions together, move functions that fit a
  different topic better, and rename functions whose names do not
  clearly describe their behavior.
- **Exact member access**: Use `object[["field"]]` for reads and
  `object[["field"]] <- value` for writes throughout
  repository-maintained R code. This includes nested lists, parsed
  JSON/JWT claims, request/response metadata, conditions, caches, test
  fixtures, integration runners, examples, vignette chunks, and roxygen
  examples. Use the same notation for environments, R6 methods, and
  Shiny reactive values; retain `@` for S7 properties. For a dynamic
  field name, use `object[[field_name]]` after validating the name as
  needed.
- **Partial matching is forbidden**: Never use `$` or indirect calls to
  it for member access. A missing field must remain missing even if a
  longer field name shares its prefix; validate required fields and
  types explicitly. `[[` is exact by default, so do not add
  `exact = TRUE`, and never set `exact = FALSE` or `exact = NA`. Do not
  use [`pmatch()`](https://rdrr.io/r/base/pmatch.html) or
  [`charmatch()`](https://rdrr.io/r/base/charmatch.html) to select
  protocol fields. Attribute reads also require
  `attr(object, "attribute", exact = TRUE)`; attribute assignment is
  already exact.
- **Enforce the rule**: Run the `exact-list-access` tests after changes.
  Their parser-based check covers R source and R chunks in
  documentation, including integration fixtures, and must not be
  weakened to allow new partial access. Dollar signs used as regex
  anchors, shell/JavaScript syntax, or literal diagnostic text are not R
  member access. Regenerate `.Rd` files from roxygen sources instead of
  editing generated documentation.
- **Incidental cleanup**: When editing a file that contains pre-existing
  style violations unrelated to your change, leave them alone unless the
  user requests a cleanup; do not perform incidental refactors.

## Core Code Paths

- [`oauth_module_server()`](https://lukakoning.github.io/shinyOAuth/reference/oauth_module_server.md)
  orchestrates redirect→callback→token→refresh, exposing a
  reactiveValues API (`request_login()`, `logout()`, `build_auth_url()`)
  and watchdogs for missing JS/browser tokens.
- Token exchange, refresh, and userinfo logic live in
  R/methods\_\_login.R, R/methods\_\_token.R, R/methods\_\_userinfo.R;
  these rely on `swap_code_for_token_set()` and expect httr2 requests to
  pass through `add_req_defaults()` and `req_with_retry()`.
- UI resources ship via inst/www/shinyOAuth.js and must be loaded once
  per app via
  [`use_shinyOAuth()`](https://lukakoning.github.io/shinyOAuth/reference/use_shinyOAuth.md);
  the watchdog warning fires if
  [`oauth_module_server()`](https://lukakoning.github.io/shinyOAuth/reference/oauth_module_server.md)
  runs before this helper sets the flag.

## Security & State

- OAuthClient instances seal state payloads with AES-GCM using
  `client@state_key` and single-use cache entries
  (`state_store_get_remove()`); in production, pass the same `state_key`
  (typically loaded from an env var such as `SHINYOAUTH_STATE_KEY`) and
  a shared cache backend (for example a Redis-backed `cachem` cache) to
  [`oauth_client()`](https://lukakoning.github.io/shinyOAuth/reference/oauth_client.md)
  in every worker.
- Host validation is centralized in
  [`is_ok_host()`](https://lukakoning.github.io/shinyOAuth/reference/is_ok_host.md)
  and enforced by OAuthProvider validators; always pipe new endpoints
  through these helpers and avoid bypassing the checks.
- Provider objects gate PKCE/nonce/id-token policies and `token_type`
  enforcement; align new provider helpers with existing defaults in
  R/providers.R (e.g., `allowed_algs`, `allowed_token_types`).

## HTTP & External Providers

- Parse JSON text with
  [`jsonlite::parse_json()`](https://rdrr.io/pkg/jsonlite/man/read_json.html)
  and specify `simplifyVector` explicitly. Never pass protocol text to
  [`jsonlite::fromJSON()`](https://rdrr.io/pkg/jsonlite/man/fromJSON.html)
  or
  [`httr2::resp_body_json()`](https://httr2.r-lib.org/reference/resp_body_raw.html):
  their URL/file input handling can perform I/O before payload
  validation, including on unauthenticated state envelopes. Network
  fetching must remain separate and pass the package’s transport policy.
- Every outbound call should wrap
  [`httr2::request()`](https://httr2.r-lib.org/reference/request.html)
  with `add_req_defaults()` for timeout/UA and `req_with_retry()` for
  transient handling; tune via
  `options(shinyOAuth.timeout, shinyOAuth.retry_*)`.
- [`oauth_provider_oidc_discover()`](https://lukakoning.github.io/shinyOAuth/reference/oauth_provider_oidc_discover.md)
  intersects discovery metadata with caller `allowed_algs` and infers
  `token_auth_style`; surface configuration failures with
  `err_config()`/`err_http()` to retain trace ids.
- Built-in providers (`oauth_provider_github/google/microsoft/...`)
  illustrate `extra_token_headers`, JWKS pinning, and fingerprinting;
  mirror their structure when adding providers so tests can stub with
  `with_mocked_bindings()`.

## Shiny Integration

- Module cookies bind browser sessions using Web Crypto; tests and
  headless contexts can skip the requirement with
  `options(shinyOAuth.skip_browser_token = TRUE)` or by stubbing values
  via helper functions.
- Async dispatch prefers active mirai daemons (`mirai::daemons(2)`),
  then uses promises/future with a configured plan (for example
  `future::plan(future::multisession)`). If neither backend is
  available, it raises `shinyOAuth_no_async_backend`; it does not
  silently run synchronously.
- Tab title cleanup, cookie scope, and proactive refresh are all
  configurable arguments to
  [`oauth_module_server()`](https://lukakoning.github.io/shinyOAuth/reference/oauth_module_server.md);
  document new parameters with roxygen comments and guard them with
  `stopifnot` validations.

## Auditing & Diagnostics

- `audit_event()`/`emit_trace_event()` in R/errors\_\_events.R send
  redacted telemetry to `options(shinyOAuth.audit_hook)` and
  OpenTelemetry; preserve hashed identifiers via `string_digest()` when
  logging new fields.
- All error paths should raise via `err_abort` wrappers (`err_token()`,
  `err_invalid_state()`, `err_userinfo()`, etc.) so trace ids and
  structured context propagate to Shiny logs and audit hooks.
- Respect `shinyOAuth.expose_error_body` for diagnostic detail and the
  audit/OTel options documented in vignettes/package-options.Rmd.
  `log_condition()` accepts explicit `enabled` and `include_traceback`
  arguments; there are no `shinyOAuth.print_errors` or
  `shinyOAuth.print_traceback` options.

## Error Handling

- Throw failures with the typed helpers in R/errors\_\_constructors.R
  (`err_abort()` plus `err_token()`/`err_invalid_state()`/`err_http()`,
  etc.); they wrap
  [`rlang::abort`](https://rlang.r-lib.org/reference/abort.html) with
  package-specific classes and inject trace ids, so avoid base
  [`stop()`](https://rdrr.io/r/base/stop.html).
- For recoverable notices, prefer
  [`rlang::warn()`](https://rlang.r-lib.org/reference/abort.html)/`inform()`
  with cli-style bullet vectors and frequency guards (see
  `warn_about_missing_js_dependency()` and
  `client_state_store_max_age()`); surface structured context via
  `context = list()` and avoid
  [`message()`](https://rdrr.io/r/base/message.html)/[`warning()`](https://rdrr.io/r/base/warning.html).
- Use
  [`cli::cli_warn()`](https://cli.r-lib.org/reference/cli_abort.html)/`cli_inform()`
  only when matching surrounding file conventions or when direct CLI
  output is explicitly needed. Avoid
  [`cat()`](https://rdrr.io/r/base/cat.html)/[`print()`](https://rdrr.io/r/base/print.html)/[`message()`](https://rdrr.io/r/base/message.html)
  unless tests explicitly stub those paths.
- Prefer adding new `err_*` or `warn_*` helpers next to existing ones
  when a named condition helps tests assert on condition classes or
  keeps message formats consistent, even if the helper is currently used
  once.

## Testing Workflow

- Run tests from the repo root with
  `Rscript --vanilla tests/run-local.R`, optionally followed by a test
  filter. This selects curl’s OpenSSL backend before package loading on
  Windows; direct
  [`testthat::test_local()`](https://testthat.r-lib.org/reference/test_package.html)
  or `devtools::test()` can load curl too early and produce false mTLS
  failures.
- Tests extensively mock network calls with
  [`testthat::with_mocked_bindings()`](https://testthat.r-lib.org/reference/local_mocked_bindings.html)
  and spin up webfakes servers for HTTP integration tests; keep new HTTP
  helpers injectable and return httr2 responses so mocks remain simple.
- Use the existing test helpers in tests/testthat/helper-login.R:
  `make_test_client()`, `make_test_provider()`, `valid_browser_token()`,
  `parse_query_param()` instead of reimplementing fixtures.
- Async module tests reset `future::plan(future::sequential)` and use
  `poll_for_async()` helper to flush
  [`later::run_now()`](https://later.r-lib.org/reference/run_now.html)
  and `session[["flushReact"]]()` until conditions are met;
  timeout/interval configurable via `SHINYOAUTH_TEST_POLL_TIMEOUT` and
  `SHINYOAUTH_TEST_POLL_INTERVAL` env vars.
- Set `NOT_CRAN=true` environment variable to enable
  security/timing/webfakes tests that are skipped on CRAN (this is set
  automatically in CI workflows).
- Ensure state-store logic exposes `get`/`set`/`remove`/`missing`
  signatures so duck-typing checks in OAuthClient/OAuthProvider
  validators pass; use
  [`custom_cache()`](https://lukakoning.github.io/shinyOAuth/reference/custom_cache.md)
  wrapper for non-cachem backends.
- Any new exported function or new `err_*`/`warn_*` helper must add or
  update a testthat test that asserts on the return value or condition
  class. Prefer modifying existing tests and fixtures over duplicating
  them.
- The OAuth integration workflow
  (.github/workflows/integration-tests.yml) runs the browser suite,
  retained-connection checks, independent protocol fixture and
  Docker-based Keycloak tests. The GCP and Posit examples have separate
  deployment instructions.

## Documentation & Examples

- Roxygen comments in R/ generate man/ via
  `Rscript -e "devtools::document()"`; never hand-edit .Rd files.
- Example Shiny integrations live in inst/examples/ (shipped with
  package) and playground/ (development only, not shipped); long-form
  guidance in vignettes/\*.Rmd.
- Write user documentation for an R/Shiny app author using this package
  for the first time. Start each page, section, and argument with its
  purpose and ordinary use; introduce protocol terms before relying on
  them. Put necessary technical contracts after the practical
  explanation. Keep package internals and implementation history in
  contributor guidance or NEWS, and avoid repeating them in user guides.
- Keep the tone appropriate for R package documentation. Use descriptive
  headings that name the operation, function, or configuration; avoid
  article-style hooks such as “login in five steps”. Prefer focused
  prose and code examples over added overview tables. Preserve effective
  existing wording and structure when simplifying.
- Function descriptions must explain what the function does, when to use
  it, and why it is needed, with concrete deployment or workflow
  examples where helpful. Calling a function “advanced” or saying that
  most apps do not need it is not a substitute for documenting its
  purpose. Explain the choice between a helper and its higher-level
  alternative.
- Preserve useful example coverage when simplifying: complete apps,
  provider variants, authenticated API calls, error handling, and
  explanations of which tasks the module handles automatically. Put a
  basic example first and fuller examples after it; shorten repetition
  rather than removing distinct use cases or configuration details. If a
  long example is moved, keep a direct link to the complete source or
  rendered example.
- Retain standard feature names and acronyms after the plain-language
  explanation, often in parentheses (for example, certificate-based
  authentication using mutual TLS, mTLS). Include them in function
  titles when they help users recognize or find a feature.
- Vignettes: `usage.Rmd` (usage and app setup),
  `authentication-flow.Rmd` (login explained), `advanced-security.Rmd`
  (optional provider features), `package-options.Rmd` (global options
  reference), `audit-logging.Rmd` and `opentelemetry.Rmd` (monitoring),
  `example-spotify.Rmd` (small provider example; the full dashboard is
  in `inst/examples/spotify-dashboard.R`).
- Make documentation cross-references clickable: use roxygen links such
  as `[OAuthToken]` and `[oauth_client()]`, and explicit reference-page
  links in vignettes. Link vignette mentions to their articles rather
  than leaving only a `?topic` or
  [`vignette()`](https://rdrr.io/r/utils/vignette.html) command.
- Update examples and vignettes alongside API changes so pkgdown docs
  stay accurate
- `.onLoad()` already registers S7 methods (R/zzz.R); when adding
  generics ensure
  [`S7::methods_register()`](https://rconsortium.github.io/S7/reference/S7_on_load.html)
  is triggered and namespace imports remain consistent.
- Linting: run `jarl check .` to check for errors; use
  `jarl check . --fix --allow-dirty` to check & fix
- Formatting: run `air format .` to format all files

## Backwards Compatibility

- Pre-release stage: no previous release to maintain backwards
  compatibility with. Breaking changes are acceptable; do not leave
  leftover compatibility shims.
- If you think backwards compatibility code is needed, discuss first.

## Async Development Caveat

- **mirai daemon workers load the installed package**, not the
  `devtools::load_all()` version. When developing or testing code that
  runs inside daemon workers (e.g., `emit_trace_event`,
  `with_async_options`, condition capture), you must run
  `devtools::install(quick = TRUE, upgrade = "never")` first so daemons
  pick up the latest source. Tests using `mirai::daemons(sync = TRUE)`
  run in-process and do use the loaded version, but true-async tests
  (`mirai::daemons(2)`) always use the installed package.

## Global Options

- Do not add new global options unless specifically requested. Document
  options in `vignettes/package-options.Rmd`, linked from the usage
  vignette.
- If a change appears to require a new option, stop and ask the user
  before implementing; propose the option name, default, and which
  section of the options reference would document it.
