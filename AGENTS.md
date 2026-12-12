# shinyOAuth contributor guide

Use this file for repository-wide instructions. Keep changes focused on the
requested work and leave unrelated cleanup for a separate task.

## Running R during reviews

Run from the repository root. Reuse the review label if one was supplied.
Cite the run IDs that support your findings and keep audit logs local.

- In an audited shell, invoke `Rscript` on PATH. An absolute path bypasses
  the audit shim. The shell records the review label automatically.
- For explicit MCP calls, use the `r-audit` server's `run_r` tool. Pass
  `purpose` (the question to answer), the optional `review` label and
  either `code` or `file`. Pass script arguments in `args`.
- Outside an audited shell without MCP, use the CLI below. Choose the matching
  agent label (`codex`, `claude-code`, `copilot-cli` or `copilot-vscode`).
  Add `--review LABEL` when supplied. Use `--code` for an expression or
  `--file` for a script, with script arguments after `--`.

```sh
node tools/r-audit/r-audit.mjs run --agent codex --purpose "Check exact member access" --file tests/run-local.R -- exact-list-access
```

Let the runner detect session and thread IDs. Share the review label with
subagents and let each use its own thread ID. Only supply IDs manually if
you know them. See [R execution audit](tools/r-audit/README.md) for setup
and [finding runs by session](tools/r-audit/README.md#find-runs-by-session-or-subagent).

## Where to work

- `R/classes__*.R` defines the S7 provider, client and token classes.
  Prefer `oauth_provider_*()`, `oauth_client()` and `smart_client()` for
  construction. `OAuthConnection` is an R6 class.
- `R/providers*.R` covers provider helpers and OAuth and OpenID Connect
  (OIDC) discovery. `R/methods__*.R` contains methods for login, token
  exchange, refresh, UserInfo and API requests. Use `R/utils__*.R` for
  related groups of internal helpers.
- `R/oauth_module_server.R` manages a single login, including
  `request_login()`, `build_auth_url()`, refresh, logout and the browser
  dependency checks. `R/oauth_connections*.R` manages multiple logins.
  `R/connection_*.R` covers access, retention, ownership and API targets.
  `R/smart_*.R` covers SMART on FHIR discovery, launch, context and scopes.
- Use `oauth_ui()` for query callbacks, `oauth_form_post_ui()` for POST
  callbacks and `oauth_connections_ui()` with the connection manager. These
  wrappers already include `inst/www/shinyOAuth.js`. For custom HTTP
  integrations, `use_shinyOAuth()` supplies the browser dependency only.
  Preserve browser binding, callback handling and response headers.

## R style and compatibility

- Put entry points first, followed by increasingly specific helpers. Add a
  short introduction where useful. During refactors keep related functions
  together and revisit names and file boundaries.
- Use numbered, sentence-case section comments (`# 1`, `## 1.2`, `### 1.2.1`).
  Pad each heading with dashes to exactly 80 columns. Leave at least two blank
  lines before a new section and one after its heading.
- Inline one-use helpers by default. Keep one if a test references it by
  name, it contains more than ten lines of logic, it is exported or
  documented, or a named `err_*` or `warn_*` condition improves testing or
  reuse. Use `%||%` for NULL defaults, `compact_list()` to drop NULL and
  scalar NA entries, and `is_valid_string()` for a nonempty string.
- Use [S7](https://rconsortium.github.io/S7/) properties with `@`, define
  them with `S7::new_property()` and use class validators. Follow the
  existing generic and method patterns. Keep imports and registration in
  sync with the S7 lifecycle hooks in `R/zzz.R`.
- Respect the released API. Check [NEWS.md](NEWS.md), public signatures
  and compatibility tests before changing behavior. Preserve existing
  argument names, positions and aliases where applicable. See
  `R/aaa-api-compatibility.R`. Discuss new compatibility code with the user
  first unless already requested.
- Only add global options when explicitly requested. If an option seems
  necessary, first propose its name, default and documentation location.
  Document it in [package options](vignettes/package-options.Rmd) and keep
  the link from the usage guide current.

### Exact member access

Use `object[["field"]]` for reads and `object[["field"]] <- value` for writes.
Use `object[[field_name]]` for dynamic names and validate names, required
fields and types explicitly. Apply this to lists, environments, R6 methods
and Shiny reactive values throughout source, tests, fixtures, integration
runners, examples, vignette chunks and roxygen examples. Keep `@` for S7.

- Never use `$` directly or indirectly for R member access. A missing field
  must stay missing even when a longer name has the same prefix. Literal
  dollar signs in diagnostics, regular expressions, JavaScript and shell
  syntax are fine. In NEWS prose, references such as `$request()` are
  method names. Use `connection[["request"]](...)` in executable examples.
- Use the exact default for `[[` without an `exact` argument. Never use
  `pmatch()` or `charmatch()` to select protocol fields. For attribute reads
  use `attr(object, "attribute", exact = TRUE)`. Assignment is already exact.
- Run the `exact-list-access` tests after changes. They check cache and
  state-store behavior. Review edited R code and documentation examples for
  exact access as well. Keep regression coverage for prefix collisions.

## State, providers and HTTP

- Preserve AES-GCM encryption, single-use consumption and client binding
  in both state transport modes. Workers sharing logins need the same
  `state_key`, client and provider settings, and a shared store with expiry.
  Keep state access and connection-owner checks in the main process.
- `custom_cache()` takes `get(key, missing = NULL)`, `set(key, value)` and
  `remove(key)`. Shared state requires atomic `take(key, missing = NULL)`.
  GET and POST callback bridges also require atomic
  `set_if_absent(key, value, ttl = NULL)`. See [custom caches](R/custom_cache.R)
  for the separate signing-key cache contract.
- Reuse provider and client validators for PKCE, nonces, ID tokens and token
  types. Use the current `id_token_allowed_algs` and `allowed_token_types`
  argument names. When updating OIDC discovery, preserve the distinction
  between ID token algorithm conflicts reported at discovery for `fapi2`
  and at client configuration for standard ID token or nonce checks.
- Apply `is_ok_host()` and the relevant endpoint, discovery or resource
  URL rules. Keep HTTPS, redirect and response-size checks in place.
- Parse protocol text with `jsonlite::parse_json()` and set
  `simplifyVector` explicitly. Keep network and file access separate.
  Never feed protocol text to `jsonlite::fromJSON()` or
  `httr2::resp_body_json()`, which can interpret input as a path or URL.
- Follow the httr2 helpers in `R/utils__http_requests.R`. Use
  `add_req_defaults()` and the appropriate `req_with_retry()` or
  `req_with_dpop_retry()` path. Preserve `idempotent = FALSE` for code
  exchange, refresh and pushed authorization requests. Keep DPoP nonce
  retries separate from ordinary retries and specific to the endpoint role.
  Respect the `shinyOAuth.timeout` and `shinyOAuth.retry_*` options.

## Shiny and async work

- Follow the module's `err_input()` checks for new parameters, including
  browser cookie paths, tab titles and refresh timers. Preserve browser
  binding through cookies, tab storage and Web Crypto. Limit
  `shinyOAuth.skip_browser_token` to isolated tests or interactive debugging.
- `async_dispatch()` in `R/utils__shiny_dispatch.R` prefers configured mirai
  daemons, then `promises::future_promise()`. A sequential future plan can
  still run in the current process. Use a plan such as
  `future::plan(future::multisession)` for background work. When neither
  backend is available, `async_dispatch()` raises
  `shinyOAuth_no_async_backend`.
- Preserve the warning and local execution path for clients that cannot be
  serialized safely. To use a custom JWKS cache in workers, declare
  `worker_safe = TRUE` only if each operation can safely reconnect to its
  resources in the worker.
  GET and POST callback wrappers verify signed responses (JARM)
  synchronously, even with `async = TRUE`.

## Conditions and diagnostics

- Raise failures through the typed helpers in `R/errors__constructors.R`
  such as `err_input()`, `err_config()`, `err_http()`, `err_invalid_state()`,
  `err_token()` and `err_userinfo()`. Preserve condition classes, trace IDs
  and structured `context`. Avoid bare `stop()`.
- Use `warn_pkg()` and `inform_pkg()` or the surrounding rlang conventions
  for notices. Use named conditions, CLI-style bullets and frequency guards
  where useful. Reserve direct CLI output for explicit display paths. Avoid
  ad hoc `warning()`, `message()`, `print()` and `cat()` calls.
- Follow `audit_event()` and `emit_trace_event()` in `R/errors__events.R`.
  Preserve redaction for `shinyOAuth.audit_hook` and OpenTelemetry.
  Use `string_digest()` for identifiers that need correlation. Keep tokens,
  secrets and sensitive query values out of logs and traces.
- Respect `shinyOAuth.expose_error_body` for sanitized diagnostics.
  Control `log_condition()` with `enabled` and `include_traceback`.

## Testing and formatting

Use the audited execution methods above for R commands.

- Run `Rscript --vanilla tests/run-local.R` from the root. The optional
  first argument is a testthat filter, for example `exact-list-access`.
  The runner sets `NOT_CRAN=true`, selects OpenSSL before curl loads on
  Windows and installs the checkout into a temporary library for workers.
  A direct `testthat::test_local()` or `devtools::test()` can miss this setup.
- Separate mirai processes load the installed package. The test runner
  handles installation. For manual worker experiments, install the checkout
  into a library visible to the workers and restart them after changes.
  `devtools::load_all()` only affects the current process.
- Cover each new export or named error or warning helper with a testthat
  assertion on the result or condition class. Extend existing tests and
  fixtures. Reuse `make_test_client()`, `make_test_provider()`,
  `valid_browser_token()` and `parse_query_param()` from
  `tests/testthat/helper-login.R`. Keep HTTP helpers mockable with testthat
  bindings and httr2 responses. Use webfakes for local HTTP tests.
- Restore future plans after tests. Use `local_daemons()` for mirai tests
  and `poll_for_async()` to advance the Shiny and `later` event loops.
  `SHINYOAUTH_TEST_POLL_TIMEOUT` and `SHINYOAUTH_TEST_POLL_INTERVAL`
  control polling in seconds.
- Run `Rscript --vanilla tests/run-browser-tests.R` with Chrome for browser
  changes. Mark browser test files with the exact line
  `# shinyOAuth-browser-suite`. The runner enables browser tests and fails
  on skips. See the [OAuth](.github/workflows/integration-tests.yml) and
  [SMART](.github/workflows/smart-fhir.yml) workflows for integration
  commands, including retained connections, protocol fixtures and Keycloak.
  [GCP](integration/gcp/README.md) and [Posit](integration/posit/README.md)
  have separate deployment instructions.
- Lint with `jarl check .`. Check formatting with `air format --check` on
  the relevant R paths. Scope `air format` or `jarl check --fix` to the
  intended files and inspect the diff.

## Documentation and examples

- Document every named function with roxygen2, including internal helpers.
  Give it a title, plain-language description, `@param` entries and
  `@return`. Add `@keywords internal` and `@noRd` for non-exported helpers.
  Run `devtools::document()` through the audit runner to regenerate
  `man/` and `NAMESPACE`. Never hand-edit generated Rd files.
- Write for a first-time R/Shiny app author. Start each page, section and
  argument with its purpose and ordinary use. Explain when and why to use
  a function, including when to choose a helper over a lower-level API.
  Use descriptive headings, concrete examples and short explanations.
  Prefer focused prose and examples over overview tables or catchy headings.
  Introduce technical terms before relying on them. Keep standard names
  and acronyms where they help readers find a feature.
- Update examples and vignettes with API changes. Start with a simple
  example. Keep complete apps, provider variants, authenticated requests,
  error handling and explanations of what the module handles automatically.
  Preserve useful wording and link directly to any example you move.
- `inst/examples/` ships with the package. `playground/` holds manual
  provider demos. See [the vignettes](vignettes/) for longer guides on
  login, multiple authorizations, token targets, SMART on FHIR, security
  and diagnostics. The [Spotify guide](vignettes/example-spotify.Rmd)
  accompanies the [dashboard](inst/examples/spotify-dashboard.R).
- Use clickable roxygen links such as `[OAuthToken]` and
  `[oauth_client()]`. Link to reference pages and rendered articles in
  vignettes. Keep implementation history in contributor material.

## Writing release notes

Write [NEWS.md](NEWS.md) for people building or maintaining Shiny apps.

- Update the development section in the same commit as a user-facing change.
  Leave published entries alone. Skip internal refactors, tests and tooling
  unless they change what users experience.
- Explain what changed, who is affected and why it matters. For a fix, name
  the symptom and when it occurred. For a new feature, say what it enables.
  Distinguish new functions from changes to existing behavior.
- If users need to act, describe the change before giving the function,
  argument or setting they need. Explain how a changed default affects
  existing apps. A bare instruction like "Use `$request()`" leaves readers
  guessing what changed.
- Group related changes by task. Read the surrounding entries and merge
  overlapping points. Use a few plain-language sentences per bullet, with
  enough context to decide whether to update an app. Leave detailed setup
  instructions and protocol background to the guides.
- Use plain group labels, indented bullets and backticks for code. Avoid
  bold and other decorative formatting. Leave out branch names, commit IDs,
  review numbers and implementation history.

This example explains a fix and identifies an existing way to call the API.

```markdown
* API requests

  - When a client requires DPoP, `$access_token()` now fails before fetching
    a token it cannot export. Previously, a failed call could replace the
    refresh token shared by several APIs. You can still call these APIs
    with `$request()`.
```

## CRAN release preparation

### Updating `cran-comments.md`

- Keep the `## R CMD check results` heading and the standard count line.
  Use the actual counts, for example `0 errors | 0 warnings | 0 notes`.
  Omit platform details and commentary about passing checks.
- If a patch needs a brief explanation, put it directly below the count
  line, before the reverse dependency report.
- Copy the entire `## revdepcheck results` section verbatim from
  `revdep/cran.md`, as generated by `revdepcheck::revdep_report_cran()`.
  Preserve the heading, wording, counts, spacing and bullets. Keep any
  additional analysis in the release checklist.
