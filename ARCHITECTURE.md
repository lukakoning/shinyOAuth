# Maintaining shinyOAuth

## Where a change belongs

Start with the decision that changes. Client and provider settings belong in
the S7 validators. The public constructors normalize inputs and resolve aliases.
Keep validation on the classes so direct construction and property updates use
the same rules. Report the first problem in the existing order. The checks in
`validation__*.R` return a problem string or `NULL`.

Protocol code prepares requests, verifies responses and returns data. Test
these decisions with a client, token and local HTTP fixtures. The Shiny module
and the connection manager decide whether the result still belongs to the
current authorization. Use `shiny::testServer()` for those decisions.

## Finding the implementation

| Change | Entry point or implementation |
| --- | --- |
| Client and provider policy | [Client validator](R/classes__OAuthClient.R), [provider validator](R/classes__OAuthProvider.R) and `validation__*.R` |
| Session setup and reactive observers | [Single login](R/oauth_module_server.R) and [multiple logins](R/oauth_connections_server.R) |
| Login ownership, expiry and errors | [Authorization lifecycle](R/module__lifecycle.R), [expiry observer](R/module__expiry.R) and [error formatting](R/module__errors.R) |
| Browser binding and callback routing | [Browser controller](R/module__browser.R), [router](R/module__callback_router.R) and [query helpers](R/module__callback_query.R) |
| Callback delivery | [Signed and error responses](R/module__callback_response.R), [code handler](R/module__callback_code.R) and [transaction validation](R/callback__validation.R) |
| Authorization request | [Interactive login](R/module__login.R), [preparation](R/methods__login.R), [request parameters](R/authorization__request.R) and [pushed requests](R/authorization__par.R) |
| Token protocol | [Public methods](R/methods__token.R), [exchange](R/token__exchange.R), [verification](R/token__verification.R), [introspection policy](R/token__introspection.R) and [refresh](R/token__refresh.R) |
| Refresh permissions | [Shared request preparation](R/utils__refresh_scopes.R) and [target selection](R/connection_targets.R) |
| Retained connections | [Session owner](R/oauth_connections.R), [reads](R/connection_manager__records.R), [refresh](R/connection_manager__refresh.R) and [cleanup](R/connection_manager__cleanup.R) |

## Following a login

1. The module prepares an authorization request for a browser binding. The
   connection manager can attach a bounded snapshot of the owner and grant
   being replaced. The state store owns the single-use transaction.
2. On return, the HTTP bridge or module routes the response. A signed response
   needs verification before the code or error is trusted. The direct callback
   API also checks its inputs because it can run without the module.
3. Before dispatching work, the main process checks the browser binding,
   validates managed ownership and consumes state. A worker gets only the
   prepared data and a worker-safe client. A local fallback reuses that data.
4. The owner checks that the operation still applies before installing a
   result. A late response cannot restore a session after logout or overwrite
   a replacement login. Failed exchanges clear only the binding they consumed.

## Following a refresh

The single-login controller in `connection_module.R` owns the session token,
expiry deadlines and retry timing. Retained connections use the manager's
owner, credential reservations and revision-checked store operations. Both
controllers validate scope and target choices before claiming a refresh.
Keep the caller's explicit request separate from permissions inferred for an
automatic refresh. Forward only a validated request to `refresh_token_dispatch()`.

A rejection can arrive after credentials have rotated. Preserve the outcome
attached by the token layer. Each controller must decide whether to retain or
discard credentials using its own current ownership and expiry information.
Exercise both paths when changing permission or retry policy.

## Choosing a configuration API

Keep the existing `oauth_client()` and `oauth_provider()` interfaces for this
release. Each exposes more than 60 formal arguments, but most applications
only supply a provider, credentials, a redirect URI and scopes. Flat named
arguments keep those calls short. Changing the grouping would also affect
positional callers, aliases, direct S7 construction and property updates.

For a future major version, evaluate a small optional group for DPoP first.
It has a clear boundary around key material, algorithm selection and binding
requirements. A helper could make these options easier to discover together.
It would also add a second way to supply the same setting. Before proposing
a public helper, compare equivalent calls in the provider and SMART examples
and check whether the grouped version simplifies real applications.

A prototype should produce the same validated client as today's constructor.
Resolve aliases once in the constructor, preserve the difference between
omitted values and explicit `FALSE`, and reject conflicting input before
using a key. Keep one representation in the S7 object so a property update,
a worker copy and a retained connection agree on the effective policy. Avoid
a generic options list that silently accepts misspelled fields.

Use the positional and alias cases in
[test-client-constructor-compatibility.R](tests/testthat/test-client-constructor-compatibility.R)
and the defaults in
[test-raw-constructor-security-defaults.R](tests/testthat/test-raw-constructor-security-defaults.R)
as the comparison baseline. Compare the effective defaults, diagnostics,
redacted display, policy fingerprints and worker behavior before deciding
whether the convenience warrants a new public API.

## Reviewing the size of a change

Run `tools/function-sizes.R` through the [R audit runner](tools/r-audit/README.md)
from the repository root. It parses the source without executing package code.
Compare the same functions on both branches. A nested function contributes to
its enclosing function's line count.

At `70180b73`, the single-login implementation contained 4,021 code lines,
the connection manager controller 1,419, the client validator 1,783 and the
provider validator 889. These measurements exclude comments and blank lines.
Use them to locate decisions that are hard to review together. Moving an
unchanged closure to a different file leaves its dependencies intact.

See [the contributor guide](AGENTS.md) for the audited test commands,
compatibility requirements and browser and worker test setup.
