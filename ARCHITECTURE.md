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
| Client settings before construction | [Issuer selection, binding flags and assertion profile](R/client__configuration.R) |
| Client and provider policy | [Client validator](R/classes__OAuthClient.R), [provider validator](R/classes__OAuthProvider.R) and `validation__*.R` |
| OAuth 2.1 assessment | [Report](R/check_oauth21.R) and [checks by topic](R/oauth21__checks.R) |
| Module startup and disconnect | [Session policy and configuration checks](R/module__setup.R) and [session cleanup](R/module__session.R) |
| Session setup and reactive observers | [Single login](R/oauth_module_server.R) and [multiple logins](R/oauth_connections_server.R) |
| Login ownership, expiry and errors | [Authorization lifecycle](R/module__lifecycle.R), [authentication and expiry](R/module__expiry.R) and [error formatting](R/module__errors.R) |
| Browser binding and callback routing | [Browser controller](R/module__browser.R), [router](R/module__callback_router.R) and [query helpers](R/module__callback_query.R) |
| Shared callback rules | [Registered routes](R/callback__route.R) and [state, browser and transaction checks](R/callback__state.R) |
| Callback delivery | [Signed and error responses](R/module__callback_response.R), [code handler](R/module__callback_code.R), [worker dispatch](R/module__callback_worker.R) and [transaction validation](R/callback__validation.R) |
| Authorization request | [Interactive login](R/module__login.R), [preparation](R/methods__login.R), [request parameters](R/authorization__request.R) and [pushed requests](R/authorization__par.R) |
| Provider discovery | [Request capabilities and negotiated defaults](R/providers__oidc_discovery.R) |
| Token protocol | [Public methods](R/methods__token.R), [exchange and token endpoint transport](R/token__exchange.R), [verification](R/token__verification.R), [introspection policy](R/token__introspection.R), [refresh](R/token__refresh.R) and [refresh response checks](R/token__refresh_response.R) |
| UserInfo | [Requests](R/methods__userinfo.R), [response and claim types](R/userinfo__response.R), [signed profiles](R/userinfo__jwt.R) and [subject matching](R/userinfo__subject.R) |
| Signing keys | [Selection and rotation](R/utils__jwks_keys.R) and [cache and retrieval](R/utils__jwks_fetch.R) |
| Refresh permissions | [Shared request preparation](R/utils__refresh_scopes.R) and [target selection](R/connection_targets.R) |
| Managed logins | [Session owner and client checks](R/connection_manager__session.R) and [pending logins and replacements](R/connection_manager__logins.R) |
| Retained connections | [Session controller](R/oauth_connections.R), [reads](R/connection_manager__records.R), [refresh](R/connection_manager__refresh.R) and [cleanup](R/connection_manager__cleanup.R) |

## Keeping protocol code independent of Shiny

A registered callback route is a property of the client. Match its origin,
path and fixed query values in the protocol layer. Only the Shiny adapter
needs to read the current browser URL, defer a response, or clear a query.
Pass captured session metadata into protocol functions for audit events.
Keep reactive values and session callbacks in the adapter.

The [dependency test](tests/testthat/test-architecture.R) parses the source
and checks the protocol, configuration, assessment and key helpers for
direct references to Shiny or the module and connection controllers. It
checks names in the source files. Review dynamic lookups and dependencies
through intermediate helpers separately.

## Following a login

`oauth_module_server()` collects the app's session policy.
`oauth_connections_server()` supplies the manager's hooks instead. Both call
[`start_login_module()`](R/oauth_module_server.R). It resolves the
[session policy](R/module__setup.R) before registering observers. The
[connection module](R/connection_module.R) uses the same policy for access,
refresh and expiry.

1. `prepare_call()`, `prepare_authorization_request()` and the Shiny login
   controller use [`start_authorization()`](R/methods__login.R). It binds
   single-use state to the browser. A manager can attach a bounded snapshot
   of the owner and grant being replaced, then register the transaction
   before a worker builds the request.
2. [`handle_callback()`](R/methods__login.R) checks direct inputs and the
   issuer. In Shiny, the [router](R/module__callback_router.R) checks
   the registered route before reading a POST handle or processing a query.
   The [response handlers](R/module__callback_response.R) verify signed
   responses and copy the code or error fields into a session record.
   Only the session supplies validation flags and previously checked state.
   The [browser controller](R/module__browser.R) queues a typed callback
   until the binding is ready. It discards callbacks from an earlier login
   or browser generation. The queued callback never holds a consumed state
   record. Provider errors also require a valid binding and state.
3. Direct and Shiny code exchanges use
   [`complete_authorization()`](R/callback__validation.R).
   Before dispatching work, the main process checks the browser binding,
   validates managed ownership and consumes state.
   [`dispatch_module_callback()`](R/module__callback_worker.R) passes the
   checked record to a worker. If the client needs local resources, the
   session completes the exchange with that same record. The public function
   accepts only the callback inputs.
4. The owner checks that the operation still applies before installing a
   result. A late response cannot restore a session after logout or overwrite
   a replacement login. Failed exchanges clear only the binding they consumed.

## Reading a retained connection

The [record reader](R/connection_manager__records.R) scopes store rows to the
current owner before choosing a connection. With no explicit ID, it checks
for a single connected candidate before opening any credentials. The selected
record still goes through the normal live read.

The [connections module](R/oauth_connections_server.R) builds its list from
redacted poll summaries. A changed record or policy requires another check.
Time can also change the displayed status without a store write, so the list
schedules a check at the earliest active expiry. Use
[`tools/benchmark-connections.R`](tools/benchmark-connections.R) to measure
list rebuilds separately from token access.

## Replacing a retained connection

The [session owner check](R/connection_manager__session.R) verifies the owner
and the registered client. In the [login queue](R/connection_manager__logins.R),
`connection_replacement_limits()` uses the last known scope limits even if a
refresh left no live token. The manager checks the replacement and reserves
capacity before disconnecting the old grant. `prepare_connection_grant()`
checks the returned permissions. The manager checks the owner again before
committing the sealed credentials. Closing one session releases its queued
replacements. Disconnecting all connections cancels pending
logins for that owner across sessions.

## Deciding when authentication ends

Use `module_session_deadlines()` for the access token, interactive login and
authentication deadlines. The redirect path needs the answer immediately,
while the observer needs to schedule its next check. Both use the same
deadlines. A target token can expire independently of the session. A pending
refresh may delay cleanup without extending the interactive login.

The [session lifecycle](R/module__lifecycle.R) owns the current grant.
Each operation records its kind, ID, authorization epoch and source token.
Starting another operation of the same kind replaces its ID. Advancing the
epoch clears all four IDs and resets retry timing.

- Use `can_apply(operation)` before installing a result. The session, epoch,
  operation ID and source token must still match.
- Use `finish(operation)` to release the operation after success or failure.
  It checks ownership without requiring the original token, since a successful
  operation may already have replaced it. A late completion cannot release
  its replacement. See the [race tests](tests/testthat/test-auth-operation-races.R).

| Event | Credentials and permission limits |
| --- | --- |
| Login succeeds | Install the validated grant and clear the pending login limits. |
| Refresh starts | Remember the existing grant in case rotation fails. |
| Refresh succeeds | Record the new grant. A target refresh updates its own limits. |
| Refresh fails | Keep the prior limits even if the session loses its token. |
| Login expires | Invalidate pending work and keep permission history. |
| Reauthorization starts | Clear the live token and carry the replacement limits into login. |
| Logout | Cancel pending work and forget the grant and replacement limits. |

## Following a refresh

The single-login controller in `connection_module.R` owns the session token,
expiry deadlines and retry timing. Retained connections use the manager's
owner, credential reservations and revision-checked store operations. Both
controllers validate scope and target choices before claiming a refresh.
Keep the caller's explicit request separate from permissions inferred for an
automatic refresh.

[`coordinate_refresh()`](R/methods__token.R) reserves a refresh credential.
Concurrent callers can share a pending promise only when the token, client
and policy match. [`exchange_refresh_token()`](R/token__refresh.R) handles
the grant and validates the result. A worker runs the exchange directly so
it can finish the operation without acquiring a second reservation.

The [retained connection manager](R/connection_manager__refresh.R) also
claims a specific record revision before dispatch. Only that claim can
commit the result. A second record may share the same refresh credential,
so the manager tracks work by credential as well. It releases the reservation
on function exit for synchronous work and in `promises::finally()` for a
pending refresh. Keep that cleanup in both paths, including setup failures.

Code exchange and refresh use `send_token_request()` for client authentication,
headers, transport and the HTTP span. Each grant builds its own parameters
and interprets the response. The refresh path records possible credential
consumption at dispatch so preparation errors remain distinguishable from a
lost response.

The [refresh response helpers](R/token__refresh_response.R) record credential
rotation, verify the grant and build a candidate token. Parsing, late delivery
and worker error handling use [the same rotation check](R/token__refresh.R).
Introspection, scope and identity checks can still reject the candidate.
Only a confirmed `not_consumed` outcome permits retrying the original refresh
credential. The owner receives any rejected token separately for cleanup.
Each controller uses its own ownership and expiry checks for this decision.
Test both standalone and managed refresh when changing permission or retry
policy.

## Following a UserInfo request

Manual requests, login and refresh all call
[`get_userinfo()`](R/methods__userinfo.R). The transport checks redirects
and HTTP status. The [response parser](R/userinfo__response.R) applies the
provider's media type policy and validates claim types before simplifying
JSON. [Signed responses](R/userinfo__jwt.R) also require signature and claim
verification.

Use the [subject checks](R/userinfo__subject.R) to compare the actual
`sub` claim with the validated ID token. A provider's custom ID selector
serves audit and introspection. It cannot replace this comparison.

## Testing login behavior

For a fixed successful response, use
[`mock_bearer_exchange()`](tests/testthat/helper-login.R) in the exchange
binding. When the request itself matters, use a test double that names the
arguments it checks and accepts the rest through `...`. Keep ordinary calls
in package code so a misspelled argument fails at its call site.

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
