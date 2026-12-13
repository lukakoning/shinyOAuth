#' Review an OAuth client configuration before deployment
#'
#' @description
#' Check a configured [OAuthClient] for missing settings and recommendations.
#' The result includes a table of findings and suggested fixes.
#'
#' @details
#' The returned `checks` table contains individual findings.
#' `configuration_compliant` is `FALSE` for a known mandatory failure,
#' `NA` for unresolved mandatory settings, and `TRUE` when the applicable mandatory
#' configuration checks pass. Recommendations and unknown external behavior do not
#' change that result.
#'
#' This assessment uses OAuth 2.1 draft 16, ruleset `1.1.1`. It is not certification
#' or a test of the running provider. It assesses the supplied configuration.
#'
#' @param config An [OAuthClient] or [OAuthProvider]. A provider-only report is
#'   partial because it cannot check your client registration settings.
#' @param draft Target specification revision. Currently only
#'   `"draft-ietf-oauth-v2-1-16"` is supported; this is an Internet-Draft, not an RFC.
#' @param context Optional list. `operations` selects additional `"userinfo"`,
#'   `"introspection"` or `"revocation"` checks. The advanced `nonce_exception`
#'   declaration is described below and is unset by default.
#'
#' @return A `shinyOAuth_oauth21_assessment` list. `checks` is a data frame with
#'   `id`, `scope`, `status`, `requirement`, `message`, `remediation`, `reference`,
#'   `evidence_source`, `requirement_source` and `affects_verdict` columns.
#'   Statuses are `pass`, `fail`, `warn`, `unknown` and `not_applicable`.
#'   Only rows with `affects_verdict = TRUE` affect `configuration_compliant`.
#'
#'   The report also records `draft`, `ruleset_version`, `package_version`,
#'   `assessed_at`, `assessment_scope` and `operations`.
#'
#' @section Advanced assessment scope:
#' Checks cover code exchange, refresh, enabled PAR, required UserInfo and
#' introspection, selected extra operations and applicable signing-key retrieval.
#' Optional DPoP, mTLS, PAR, JAR and JARM are not required together.
#' Provider enforcement, registered redirects, secret storage, browser/proxy TLS
#' and future API requests need separate deployment checks.
#'
#' The checker does not open mTLS files, so applicable `mtls.credentials.*`
#' checks report `unknown` when paths are present; missing required paths fail.
#'
#' `requirement_source` distinguishes protocol requirements from security guidance
#' and package policy. Callback capacity thresholds are package recommendations,
#' not numeric limits from the draft. Reports exclude credentials, keys, endpoint
#' URLs and the configuration objects. Cache and state-store methods are not run.
#'
#' @section Advanced PKCE exception:
#' `context = list(nonce_exception = TRUE)` declares independently established
#' server assurance for the draft's confidential-client nonce exception
#' (section 7.5.1.1).
#'
#' @references
#' \url{https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-16}
#'
#' \url{https://www.rfc-editor.org/rfc/rfc10070.html}
#'
#' \url{https://www.rfc-editor.org/rfc/rfc9207.html}
#' @examples
#' provider <- oauth_provider(
#'   name = "Example",
#'   auth_url = "https://auth.example/authorize",
#'   token_url = "https://auth.example/token",
#'   token_auth_style = "public", use_pkce = TRUE, pkce_method = "S256"
#' )
#' client <- oauth_client(
#'   provider, client_id = "example-client",
#'   redirect_uri = "https://app.example/callback"
#' )
#' assessment <- check_oauth21(client)
#' assessment[["checks"]][assessment[["checks"]][["status"]] != "pass", ]
#' @export
check_oauth21 <- function(
  config,
  context = list(),
  draft = "draft-ietf-oauth-v2-1-16"
) {
  client <- config
  has_client <- S7::S7_inherits(client, OAuthClient)
  if (!has_client && !S7::S7_inherits(client, OAuthProvider)) {
    stop("config must be an OAuthClient or OAuthProvider", call. = FALSE)
  }
  if (!identical(draft, "draft-ietf-oauth-v2-1-16")) {
    stop("Unsupported draft; use 'draft-ietf-oauth-v2-1-16'", call. = FALSE)
  }
  oauth21_validate_context(context)
  provider <- if (has_client) client@provider else client
  checks <- list()
  ref <- function(section) {
    paste0(
      "https://datatracker.ietf.org/doc/html/",
      draft,
      "#section-",
      section
    )
  }
  add <- function(
    id,
    status,
    message,
    remediation = "",
    section = "1.8",
    requirement = "MUST",
    scope = "configuration",
    evidence = "configuration",
    reference = ref(section),
    affects = requirement == "MUST" && scope == "configuration",
    requirement_source = oauth21_requirement_source(reference)
  ) {
    checks[[length(checks) + 1L]] <<- data.frame(
      id = id,
      scope = scope,
      status = status,
      requirement = requirement,
      message = message,
      remediation = remediation,
      reference = reference,
      evidence_source = evidence,
      requirement_source = requirement_source,
      affects_verdict = affects,
      stringsAsFactors = FALSE
    )
  }
  external <- function(id, message, section, requirement = "MUST") {
    add(
      id,
      "unknown",
      message,
      "Obtain deployment or server evidence.",
      section,
      requirement,
      scope = "external",
      evidence = "not_observed"
    )
  }
  add(
    "grant.code_refresh",
    "pass",
    "The assessed package role uses authorization code and refresh grants.",
    section = "4",
    evidence = "package_contract"
  )
  if (!has_client) {
    add(
      "client.configuration",
      "unknown",
      "Provider-only assessment lacks client credentials, redirect and binding policy.",
      "Assess an OAuthClient for a complete local configuration scope.",
      section = "2"
    )
  }

  response <- if (has_client) {
    resolve_oauth_client_response_mode(client)
  } else {
    NULL
  }
  jarm <- has_client && response[["mode"]] %in% c("query.jwt", "form_post.jwt")
  oidc <- provider_uses_oidc(provider)
  validates_id <- isTRUE(provider@id_token_validation) ||
    isTRUE(provider@use_nonce) ||
    !is.null(inspect_auth_max_age(provider@extra_auth_params)[["value"]])
  par <- is_valid_string(provider@par_url) &&
    (isTRUE(provider@par_required) ||
      (has_client && client@request_object_mode != "request_uri"))
  operations <- c("authorization", "code", "refresh")
  if (par) {
    operations <- c(operations, "par")
  }
  if (isTRUE(provider@userinfo_required)) {
    operations <- c(operations, "userinfo")
  }
  if (has_client && isTRUE(client@introspect)) {
    operations <- c(operations, "introspection")
  }
  operations <- unique(c(operations, context[["operations"]]))
  endpoints <- c(
    "token",
    intersect(c("par", "userinfo", "introspection", "revocation"), operations)
  )
  key_dependencies <- resolve_oauth_key_dependencies(
    if (has_client) client else NULL,
    provider,
    operations,
    jarm,
    validates_id
  )
  needs_jwks <- any(
    key_dependencies %in% c("configured_jwks", "discovered_jwks")
  )
  if (needs_jwks) {
    operations <- c(operations, "jwks")
  }
  confidential <- oauth21_check_endpoints(
    add,
    client,
    provider,
    has_client,
    endpoints
  )
  oauth21_check_transport(
    add,
    external,
    client,
    provider,
    has_client,
    needs_jwks
  )
  oauth21_check_pkce(
    add,
    external,
    provider,
    context,
    has_client,
    confidential,
    oidc,
    validates_id
  )
  dev <- .is_test_or_interactive()
  oauth21_check_identity(
    add,
    provider,
    context,
    oidc,
    validates_id,
    operations,
    dev
  )
  oauth21_check_authorization(
    add,
    external,
    client,
    provider,
    has_client,
    jarm,
    dev
  )
  oauth21_check_tokens(
    add,
    external,
    client,
    provider,
    has_client,
    confidential
  )
  oauth21_check_deployment(add, external)

  checks <- do.call(rbind, checks)
  structure(
    list(
      configuration_compliant = oauth21_verdict(checks),
      checks = checks,
      draft = draft,
      ruleset_version = "1.1.1",
      package_version = as.character(utils::packageVersion("shinyOAuth")),
      assessed_at = Sys.time(),
      assessment_scope = if (has_client) {
        "client configuration; code/refresh and listed operations"
      } else {
        "partial provider configuration; client settings unresolved"
      },
      operations = operations
    ),
    class = "shinyOAuth_oauth21_assessment"
  )
}

#' @export
print.shinyOAuth_oauth21_assessment <- function(x, ...) {
  verdict <- if (is.na(x[["configuration_compliant"]])) {
    "Mandatory configuration checks are unresolved"
  } else if (x[["configuration_compliant"]]) {
    "Mandatory configuration checks passed"
  } else {
    "Mandatory configuration checks failed"
  }
  cat(verdict, "\n", sep = "")
  cat(x[["draft"]], "; ruleset ", x[["ruleset_version"]], "\n", sep = "")
  cat("Scope: ", x[["assessment_scope"]], "\n", sep = "")
  cat(
    "Unmet recommendations: ",
    sum(
      x[["checks"]][["requirement"]] == "SHOULD" &
        x[["checks"]][["status"]] == "fail"
    ),
    "; unknown external/request checks: ",
    sum(
      x[["checks"]][["scope"]] %in%
        c("external", "request") &
        x[["checks"]][["status"]] == "unknown"
    ),
    "\n",
    sep = ""
  )
  invisible(x)
}
