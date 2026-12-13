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
