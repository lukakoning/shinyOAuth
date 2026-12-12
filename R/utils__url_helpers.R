# This file contains URL builders, normalizers, validation helpers, and host
# policy checks used across the package
# Used for building authorization URLs, parsing untrusted URLs, normalizing
# issuer and endpoint values, and enforcing allowed-host and HTTPS rules

# 1 URL entry points -----------------------------------------------------------

## 1.1 Check host policy -------------------------------------------------------

#' Check a URL against the package's host policy
#'
#' @description
#' Test whether a URL is allowed by shinyOAuth's ordinary scheme and host rules.
#' HTTPS is accepted by default. HTTP is limited to local development hosts
#' unless you change `allowed_non_https_hosts`. Supply `allowed_hosts` to
#' restrict which services your app may contact.
#'
#' Provider and API request helpers apply these checks internally. A direct call
#' reports the policy result without making a network request.
#'
#' @details
#' Both host lists support `*` (any characters), `?` (one character), and a
#' leading dot: `".example.com"` matches the domain and its subdomains.
#' `"*"` permits every host. If `allowed_hosts` is empty, only the scheme
#' rules apply. Missing values, empty strings, and malformed URLs return `FALSE`.
#'
#' If the scheme is absent, this helper tries HTTP, then HTTPS. Request helpers
#' can impose additional requirements, including an absolute URL. OIDC
#' discovery has a separate HTTPS policy and requires an explicit loopback
#' development opt-in; a `TRUE` result here does not override it.
#'
#' Defaults come from `shinyOAuth.allowed_hosts` and
#' `shinyOAuth.allowed_non_https_hosts`.
#'
#' @param url Single URL or vector of URLs (character; length 1 or more)
#' @param allowed_non_https_hosts Character vector of hostnames that are allowed
#' to use HTTP instead of HTTPS. Defaults to localhost equivalents. Supports globs
#' @param allowed_hosts Optional allowlist of hosts/domains; if supplied (length > 0),
#' only these hosts are permitted. Supports globs
#'
#' @return Logical indicator (TRUE if all URLs pass all checks; FALSE otherwise)
#'
#' @example inst/examples/is_ok_host.R
#'
#' @export
is_ok_host <- function(
  url,
  allowed_non_https_hosts = getOption(
    "shinyOAuth.allowed_non_https_hosts",
    # Note: host extraction removes square brackets for IPv6; include both forms for robustness
    default = c("localhost", "127.0.0.1", "::1", "[::1]")
  ),
  allowed_hosts = getOption("shinyOAuth.allowed_hosts", default = NULL)
) {
  # Handle NULL/empty input early; return FALSE for those
  if (is.null(url) || length(url) == 0) {
    return(FALSE)
  }

  # Check all URLs; return TRUE only if all pass
  all(vapply(
    url,
    is_ok_host_one,
    logical(1),
    allowed_non_https_hosts = allowed_non_https_hosts,
    allowed_hosts = allowed_hosts
  ))
}

## 1.2 Build request URLs ------------------------------------------------------

#' Internal: append query params to a URL while preserving repeated keys
#'
#' Used by authorization and outbound request builders.
#'
#' @param url URL string.
#' @param params Named parameter list.
#' @return Updated URL string.
#' @keywords internal
#' @noRd
url_append_query_params <- function(url, params) {
  if (!is_valid_string(url)) {
    return(url)
  }

  params <- compact_list(params)
  query <- encode_www_form_params(params)
  if (!is_valid_string(query)) {
    return(url)
  }

  match <- regexec("^([^#]*)(#.*)?$", url, perl = TRUE)
  parts <- regmatches(url, match)[[1]]
  if (length(parts) == 0L) {
    return(url)
  }

  base <- parts[[2]]
  fragment <- if (length(parts) >= 3L && !is.na(parts[[3]])) {
    parts[[3]]
  } else {
    ""
  }

  delimiter <- regexpr("?", base, fixed = TRUE)[[1L]]
  sep <- if (delimiter < 0L) {
    "?"
  } else if (delimiter == nchar(base) || endsWith(base, "&")) {
    ""
  } else {
    "&"
  }

  paste0(base, sep, query, fragment)
}

## 1.3 Normalize and validate issuer or endpoint URLs --------------------------

# Extract the escaped path without decoding reserved delimiters. Callers validate
# the absolute URL first; an empty HTTP path denotes the root resource.
url_raw_path <- function(url) {
  path <- sub("^[A-Za-z][A-Za-z0-9+.-]*://[^/?#]*", "", url)
  path <- sub("[?#].*$", "", path)
  if (nzchar(path)) path else "/"
}

url_raw_query <- function(url) {
  base <- sub("#.*$", "", url)
  if (!grepl("?", base, fixed = TRUE)) {
    return("")
  }
  sub("^[^?]*\\?", "", base)
}

# OAuth and OIDC authorization singleton fields; resource is repeatable under
# RFC 8707. Parameter names are case sensitive, including percent-decoded names.
authorization_singleton_params <- function() {
  c(
    "response_type",
    "client_id",
    "redirect_uri",
    "scope",
    "state",
    "nonce",
    "code_challenge",
    "code_challenge_method",
    "dpop_jkt",
    "response_mode",
    "request",
    "request_uri",
    "display",
    "prompt",
    "max_age",
    "ui_locales",
    "id_token_hint",
    "login_hint",
    "acr_values",
    "claims"
  )
}

# Pure resolver used by constructors, URL composition and configuration checks.
# Return only a generic problem message, never a configured URL or value.
authorization_query_resolution <- function(
  url,
  params = list(),
  require_managed = FALSE
) {
  fixed <- tryCatch(
    decode_form_pairs(url_raw_query(url), "Authorization endpoint query"),
    error = function(e) NULL
  )
  if (is.null(fixed)) {
    return(list(
      problem = "Authorization endpoint query contains malformed encoding"
    ))
  }
  params <- compact_list(params)
  singletons <- authorization_singleton_params()
  for (fields in list(fixed, params)) {
    managed <- fields[names(fields) %in% singletons]
    if (anyDuplicated(names(managed)) || any(lengths(managed) != 1L)) {
      return(list(
        problem = "Authorization parameters contain repeated managed singleton fields"
      ))
    }
  }
  # Policy parameters must flow through their typed configuration so the
  # callback policy, signed Request Object and PAR body all see the same value.
  policy_fields <- c(
    "scope",
    "resource",
    "response_mode",
    "display",
    "prompt",
    "max_age",
    "ui_locales",
    "id_token_hint",
    "login_hint",
    "acr_values",
    "claims"
  )
  if (any(names(fixed) %in% policy_fields)) {
    return(list(
      problem = paste(
        "Authorization endpoint query must not contain policy parameters;",
        "use client properties or extra_auth_params instead"
      )
    ))
  }
  if (
    isTRUE(require_managed) &&
      any(
        names(fixed) %in% singletons & !names(fixed) %in% names(params)
      )
  ) {
    return(list(
      problem = paste(
        "Authorization endpoint query contains protocol parameters",
        "that are not enabled in the client configuration"
      )
    ))
  }
  shared <- intersect(intersect(names(fixed), names(params)), singletons)
  if (
    !all(vapply(
      shared,
      function(key) {
        identical(as.character(fixed[[key]]), as.character(params[[key]]))
      },
      logical(1)
    ))
  ) {
    return(list(
      problem = "Authorization endpoint query conflicts with managed parameters"
    ))
  }
  list(problem = NULL, params = params[!names(params) %in% shared])
}

authorization_url_append <- function(url, params) {
  resolved <- authorization_query_resolution(url, params)
  if (!is.null(resolved[["problem"]])) {
    err_config(resolved[["problem"]])
  }
  url_append_query_params(url, resolved[["params"]])
}

#' Internal: Resolve issuer from discovery with issuer matching policy
#'
#' Requires the discovery issuer to be present and well-formed.
#'
#' Matching is controlled by `issuer_match`:
#' - "url": require code-point equality with the issuer URL used for discovery
#'   (including any trailing slash)
#' - "host": require scheme+host match only (explicit opt-out)
#' - "none": do not validate issuer consistency
#' Used after OIDC discovery fetches issuer metadata.
#'
#' @param issuer_input Issuer URL provided by the caller.
#' @param issuer_discovered Issuer URL returned by discovery metadata.
#' @param issuer_match Issuer-matching policy.
#' @return Discovered issuer string.
#' @keywords internal
#' @noRd
validate_discovery_issuer <- function(
  issuer_input,
  issuer_discovered,
  issuer_match = c("url", "host", "none")
) {
  issuer_match <- match.arg(issuer_match)

  if (
    !is.character(issuer_discovered) ||
      length(issuer_discovered) != 1L ||
      is.na(issuer_discovered) ||
      !nzchar(issuer_discovered)
  ) {
    err_parse(c(
      "x" = "Discovery missing required issuer metadata",
      "i" = "The discovery document must include issuer as a single non-empty string"
    ))
  }

  iss <- issuer_discovered

  if (identical(issuer_match, "none")) {
    return(iss)
  }

  if (identical(issuer_match, "host")) {
    p_in <- parse_url_components(issuer_input, "issuer")
    p_dc <- parse_url_components(issuer_discovered, "discovery issuer")

    if (
      !identical(
        p_in[["scheme"]],
        p_dc[["scheme"]]
      ) ||
        !identical(
          p_in[["host"]],
          p_dc[["host"]]
        )
    ) {
      err_config(
        c(
          "x" = "OIDC discovery issuer mismatch",
          "!" = sprintf(
            "Input '%s://%s' vs discovery '%s://%s'",
            p_in[["scheme"]],
            p_in[["host"]],
            p_dc[["scheme"]],
            p_dc[["host"]]
          )
        ),
        context = list(claim = "iss", reason = "discovery_issuer_mismatch")
      )
    }

    return(iss)
  }

  if (!identical(issuer_input, issuer_discovered)) {
    err_config(
      c(
        "x" = "OIDC discovery issuer mismatch",
        "!" = sprintf(
          "Input '%s' vs discovery '%s'",
          issuer_input,
          issuer_discovered
        ),
        "i" = "Set issuer_match = 'host' to compare only scheme+host (not recommended)"
      ),
      context = list(claim = "iss", reason = "discovery_issuer_mismatch")
    )
  }

  iss
}

#' Internal: validate absolute URL against allowed hosts
#'
#' Validates that one endpoint is an absolute URL and that its scheme and host
#' satisfy the current host policy. Used by discovery and provider endpoint
#' validation so endpoint failures raise one consistent configuration error.
#'
#' @param u Endpoint URL to validate.
#' @param allowed_hosts_vec Allowed host vector.
#' @return Invisibly returns `TRUE` on success. Otherwise this function raises a
#'   configuration error.
#' @keywords internal
#' @noRd
validate_endpoint <- function(u, allowed_hosts_vec) {
  is_scalar_string <- is.character(u) && length(u) == 1
  display_url <- otel_http_url_full(u) %||% "[invalid URL]"

  # Allow NA/empty to pass silently (callers may treat missing endpoints as optional)
  if (is_scalar_string && (is.na(u) || !nzchar(u))) {
    return(invisible(TRUE))
  }

  if (!(is_scalar_string && !is.na(u) && nzchar(u))) {
    err_config(
      c(
        "x" = "Endpoint must be an absolute URL",
        "i" = paste0(
          "Got invalid URL: ",
          display_url
        )
      ),
      context = list(endpoint = u)
    )
  }

  if (has_uri_fragment(u)) {
    err_config(
      "Endpoint must not contain a fragment component",
      context = list(endpoint = u)
    )
  }

  p <- try(httr2::url_parse(u), silent = TRUE)

  if (inherits(p, "try-error")) {
    err_config(
      c(
        "x" = "Endpoint must be an absolute URL",
        "i" = paste0(
          "Got invalid URL: ",
          display_url
        )
      ),
      context = list(endpoint = u)
    )
  }

  # absolute URL required
  if (
    is.null(p[["scheme"]]) ||
      !nzchar(p[["scheme"]]) ||
      is.null(p[["hostname"]]) ||
      !nzchar(p[["hostname"]])
  ) {
    err_config(
      c(
        "x" = "Endpoint must be an absolute URL",
        "i" = paste0(
          "Got invalid URL: ",
          display_url
        )
      ),
      context = list(endpoint = u)
    )
  }

  # Delegate scheme + host policy to is_ok_host using computed allowed_hosts.
  # This permits HTTP only for hosts in shinyOAuth.allowed_non_https_hosts,
  # while still pinning endpoints to the issuer host (or allowlist).
  if (!is_ok_host(u, allowed_hosts = allowed_hosts_vec)) {
    chost <- tolower(trimws(p[["hostname"]]))
    chost <- sub("\\.$", "", chost)
    err_config(
      c(
        "x" = "Endpoint host or scheme not allowed (see `?is_ok_host`)",
        "i" = paste0(
          "Got endpoint: ",
          display_url
        ),
        "i" = paste0(
          "Allowed hosts: ",
          paste(allowed_hosts_vec, collapse = ", ")
        )
      ),
      context = list(
        endpoint = u,
        endpoint_host = chost,
        allowed_hosts = allowed_hosts_vec
      )
    )
  }

  invisible(TRUE)
}

# 2 URL parsing helpers --------------------------------------------------------

## 2.1 Recognize and inspect URLs ----------------------------------------------

#' Internal: check if a string is an absolute URI
#'
#' Used by callback and provider URL sanitizers.
#'
#' @param x String to test.
#' @return `TRUE` when `x` looks like an absolute URI; otherwise `FALSE`.
#' @keywords internal
#' @noRd
is_absolute_uri <- function(x) {
  if (!is_valid_string(x)) {
    return(FALSE)
  }

  # Validate RFC 3986 syntax before using a URL parser: URL parsers can be
  # permissive about bad escapes, and often do not understand opaque URIs.
  atom <- "(?:[A-Za-z0-9._~!$&'()*+,;=-]|%[0-9A-Fa-f]{2})"
  pchar <- paste0("(?:", atom, "|[:@])")
  authority <- paste0(
    "(?:(?:",
    atom,
    "|:)*@)?(?:",
    atom,
    "*|\\[[A-Za-z0-9:._~!$&'()*+,;=-]+\\])(?::[0-9]*)?"
  )
  syntax <- paste0(
    "^[A-Za-z][A-Za-z0-9+.-]*:",
    "(?://",
    authority,
    "(?:/",
    pchar,
    "*)*|/?(?:",
    pchar,
    ")(?:",
    pchar,
    "|/)*|/|)",
    "(?:\\?(?:",
    pchar,
    "|[/?])*)?(?:#(?:",
    pchar,
    "|[/?])*)?\\z"
  )
  if (!grepl(syntax, x, perl = TRUE)) {
    return(FALSE)
  }
  # Brackets are reserved for IP literals in the authority.
  if (grepl("[", x, fixed = TRUE)) {
    literal <- sub("^[^[]*\\[([^]]+)\\].*$", "\\1", x)
    ipvfuture <- grepl(
      "^[vV][0-9A-Fa-f]+\\.[A-Za-z0-9._~!$&'()*+,;=:-]+$",
      literal
    )
    if (
      !ipvfuture &&
        inherits(
          try(
            normalize_mtls_registration_ipv6_literal(literal),
            silent = TRUE
          ),
          "try-error"
        )
    ) {
      return(FALSE)
    }
  }

  TRUE
}

#' Internal: check whether a URI includes a fragment component
#'
#' Used by endpoint, issuer, and resource-indicator validation.
#'
#' @param x URI string to inspect.
#' @return `TRUE` when `x` includes a fragment delimiter; otherwise `FALSE`.
#' @keywords internal
#' @noRd
has_uri_fragment <- function(x) {
  if (!is_valid_string(x)) {
    return(FALSE)
  }

  grepl("#", trimws(x), fixed = TRUE)
}

#' Internal: sanitize provider callback error_uri values
#'
#' Provider-supplied `error_uri` values are untrusted navigation inputs. Only
#' absolute HTTPS URLs on trusted hosts are surfaced; anything else is dropped.
#' Used when the module surfaces provider error callbacks.
#'
#' @param x Provider-supplied `error_uri` value.
#' @param provider Optional OAuth provider used to derive trusted hosts.
#' @return Sanitized HTTPS URL string, or `NULL` when the value should be
#'   dropped.
#' @keywords internal
#' @noRd
sanitize_callback_error_uri <- function(x, provider = NULL) {
  if (!is_valid_string(x)) {
    return(NULL)
  }

  x <- trimws(x)
  parsed <- try(httr2::url_parse(x), silent = TRUE)
  if (inherits(parsed, "try-error")) {
    return(NULL)
  }

  scheme <- tolower(parsed[["scheme"]] %||% "")
  host <- trimws(parsed[["hostname"]] %||% "")

  if (!identical(scheme, "https") || !nzchar(host)) {
    return(NULL)
  }

  allowed_hosts <- callback_error_uri_allowed_hosts(provider)
  if (!length(allowed_hosts) || !is_ok_host(x, allowed_hosts = allowed_hosts)) {
    return(NULL)
  }

  x
}

#' Internal: collect trusted hosts for callback error_uri values
#'
#' Provider callback docs should stay on the provider's own hosts unless the
#' app has already explicitly allowlisted an additional host.
#'
#' @param provider Optional OAuth provider used to derive trusted hosts.
#' @return Character vector of trusted hosts/patterns.
#' @keywords internal
#' @noRd
callback_error_uri_allowed_hosts <- function(provider = NULL) {
  provider_urls <- list()

  if (!is.null(provider)) {
    provider_urls <- list(
      provider@issuer %||% NULL,
      provider@auth_url %||% NULL,
      provider@token_url %||% NULL,
      provider@userinfo_url %||% NULL,
      provider@introspection_url %||% NULL,
      provider@revocation_url %||% NULL,
      provider@jwks_uri %||% NULL,
      provider@par_url %||% NULL
    )
  }

  provider_hosts <- vapply(
    provider_urls,
    function(url) {
      if (!is_valid_string(url)) {
        return(NA_character_)
      }

      tryCatch(
        parse_url_host(url),
        error = function(...) NA_character_
      )
    },
    character(1)
  )
  provider_hosts <- unique(provider_hosts[
    !is.na(provider_hosts) & nzchar(provider_hosts)
  ])

  configured_hosts <- getOption("shinyOAuth.allowed_hosts", default = NULL)
  if (!is.character(configured_hosts)) {
    configured_hosts <- character(0)
  }
  configured_hosts <- unique(configured_hosts[
    !is.na(configured_hosts) & nzchar(trimws(configured_hosts))
  ])

  unique(c(provider_hosts, configured_hosts))
}

#' Internal: validate RFC 8707 resource indicators
#'
#' Used before authorization and token requests include `resource` values.
#'
#' @param resource Resource-indicator value or vector.
#' @return `NULL` when `resource` is valid, otherwise a length-1 error message
#'   string describing the first problem.
#' @keywords internal
#' @noRd
resource_indicator_problem <- function(resource) {
  if (!is.character(resource)) {
    return("resource must be a character vector")
  }
  if (anyNA(resource)) {
    return("resource must not contain NA")
  }
  if (!all(nzchar(trimws(resource)))) {
    return("resource must not contain empty strings")
  }
  if (!all(vapply(resource, is_absolute_uri, logical(1)))) {
    return("resource must contain only absolute URI values")
  }
  if (any(vapply(resource, has_uri_fragment, logical(1)))) {
    return("resource must not include a fragment component")
  }

  NULL
}

#' Internal: normalize URL path without touching query/fragment
#'
#' Collapses multiple consecutive slashes in the path component of a URL while
#' preserving the query string and fragment verbatim (no re-encoding). Used by
#' URL normalization and host-policy helpers.
#'
#' @param u URL string to normalize.
#' @return URL string with repeated path slashes collapsed.
#' @keywords internal
#' @noRd
normalize_url <- function(u) {
  if (is.null(u) || is.na(u) || !nzchar(u)) {
    return(u)
  }

  # RFC 3986 components: scheme://authority path ?query #fragment
  m <- regexec(
    "^((?:[^:/?#]+:)?//[^/?#]*)([^?#]*)(\\?[^#]*)?(#.*)?$",
    u,
    perl = TRUE
  )

  parts <- regmatches(u, m)[[1]]
  if (length(parts) == 0) {
    return(u)
  }

  authority <- parts[2]
  path <- parts[3]
  query <- if (!is.na(parts[4])) parts[4] else ""
  fragment <- if (!is.na(parts[5])) parts[5] else ""
  path <- gsub("//+", "/", path)

  paste0(authority, path, query, fragment)
}

#' Internal: Right trim single trailing slash from URL
#'
#' Used by issuer and discovery URL builders.
#'
#' @param x URL string.
#' @return URL string with one trailing slash removed when present.
#' @keywords internal
#' @noRd
rtrim_slash <- function(x) sub("/$", "", x)

#' Internal: normalize text to UTF-8 without double-decoding valid bytes
#'
#' Some Windows locale/codepage combinations surface URL components as valid
#' UTF-8 bytes marked with `Encoding = "unknown"`. Used by URL and IDNA
#' helpers so Unicode hosts survive parsing and punycode conversion unchanged.
#'
#' @param text Character vector.
#' @return Character vector normalized to UTF-8 where possible.
#' @keywords internal
#' @noRd
text_force_utf8 <- function(text) {
  if (is.null(text) || length(text) == 0L) {
    return(text)
  }

  text <- as.character(text)
  if (!length(text)) {
    return(text)
  }

  looks_like_utf8 <- vapply(
    text,
    function(x) {
      !is.na(x) && isTRUE(validUTF8(x))
    },
    logical(1)
  )
  if (any(looks_like_utf8)) {
    Encoding(text[looks_like_utf8]) <- "UTF-8"
  }

  enc2utf8(text)
}

#' Internal: normalize hostnames to a stable ASCII comparison form
#'
#' Converts Unicode DNS labels to their A-label form so host comparisons work
#' consistently across locales and input forms. IP literals and wildcard-bearing
#' labels are left unchanged apart from lowercasing.
#'
#' @param host Host string or host pattern.
#' @param allow_glob Whether `*` and `?` wildcards are allowed within labels.
#' @return Normalized host string.
#' @keywords internal
#' @noRd
host_normalize_idna <- function(host, allow_glob = FALSE) {
  if (is.null(host) || is.na(host)) {
    return(host)
  }

  host <- trimws(text_force_utf8(host))
  if (!nzchar(host)) {
    return(host)
  }

  host <- sub("\\.$", "", host)
  lead_dot <- startsWith(host, ".")
  core <- if (lead_dot) substr(host, 2, nchar(host)) else host
  if (!nzchar(core)) {
    return(if (lead_dot) "." else core)
  }

  if (grepl(":", core, fixed = TRUE) || grepl("^[0-9.]+$", core)) {
    return(tolower(host))
  }

  labels <- strsplit(core, ".", fixed = TRUE)[[1]]
  labels <- vapply(
    labels,
    function(label) {
      if (!nzchar(label)) {
        return(label)
      }

      if (isTRUE(allow_glob) && grepl("[*?]", label)) {
        return(tolower(label))
      }

      label_utf8 <- text_force_utf8(label)
      if (all(utf8ToInt(label_utf8) < 128L)) {
        return(tolower(label_utf8))
      }

      tryCatch(
        tolower(urltools::puny_encode(label_utf8)),
        error = function(...) tolower(label_utf8)
      )
    },
    character(1),
    USE.NAMES = FALSE
  )

  out <- paste(labels, collapse = ".")
  if (lead_dot) {
    out <- paste0(".", out)
  }

  out
}

#' Internal: Parse URL and extract normalized scheme and host
#'
#' Returns a list with lowercased scheme and hostname. Errors with err_config
#' when the URL can't be parsed or has no hostname. Used by host-policy and
#' issuer/JWKS validation helpers.
#'
#' @param url URL string to parse.
#' @param label Human-readable label used in error messages.
#' @return List with normalized `scheme` and `host` entries.
#' @keywords internal
#' @noRd
parse_url_components <- function(url, label = "url") {
  url <- text_force_utf8(url)
  parsed <- try(httr2::url_parse(url), silent = TRUE)

  if (inherits(parsed, "try-error")) {
    err_config(protocol_diagnostic_message(
      sprintf("Could not parse %s", label),
      url
    ))
  }

  scheme <- tolower((parsed[["scheme"]] %||% ""))
  host <- tolower(trimws(parsed[["hostname"]] %||% ""))
  host <- sub("^\\[([^\\]]+)\\](?::.*)?$", "\\1", host, perl = TRUE)
  host <- host_normalize_idna(host)

  if (!nzchar(host)) {
    err_config(protocol_diagnostic_message(
      sprintf("%s does not include a hostname", label),
      url
    ))
  }

  list(scheme = scheme, host = host)
}

#' Internal: Parse URL and return normalized host only
#'
#' Used where only the hostname is needed for allowlist or issuer checks.
#'
#' @param url URL string to parse.
#' @param label Human-readable label used in error messages.
#' @return Normalized host string.
#' @keywords internal
#' @noRd
parse_url_host <- function(url, label = "url") {
  h <- parse_url_components(url, label)[["host"]]
  sub("^\\[([^\\]]+)\\]$", "\\1", h)
}

# 3 URL host policy helpers ----------------------------------------------------

## 3.1 Per-URL host validation -------------------------------------------------

#' Internal: validate one URL against host and scheme policy
#'
#' Used by [is_ok_host()] so vector inputs can be checked one URL at a time with
#' the same scheme normalization and allowlist semantics.
#'
#' @param x URL string to validate.
#' @param allowed_non_https_hosts Hosts allowed to use `http` instead of
#'   `https`.
#' @param allowed_hosts Optional host allowlist.
#' @return `TRUE` when the URL passes all host-policy checks.
#' @keywords internal
#' @noRd
is_ok_host_one <- function(x, allowed_non_https_hosts, allowed_hosts) {
  if (is.null(x) || is.na(x)) {
    return(FALSE)
  }
  x <- trimws(text_force_utf8(x))
  if (!nzchar(x)) {
    return(FALSE)
  }

  if (!grepl("^[A-Za-z][A-Za-z0-9+.-]*://", x)) {
    plausible <- (grepl("^\\[", x) ||
      grepl("localhost", x, ignore.case = TRUE) ||
      grepl("^[0-9]{1,3}(\\.[0-9]{1,3}){3}", x) ||
      grepl("::", x, fixed = TRUE) ||
      grepl("\\.", x) ||
      grepl(":[0-9]{1,5}", x)) &&
      !grepl("\\s", x)

    if (!plausible) {
      return(FALSE)
    }

    http_try <- paste0("http://", x)
    if (is_ok_host_one(http_try, allowed_non_https_hosts, allowed_hosts)) {
      return(TRUE)
    }

    https_try <- paste0("https://", x)
    return(is_ok_host_one(https_try, allowed_non_https_hosts, allowed_hosts))
  }

  parsed <- try(httr2::url_parse(x), silent = TRUE)
  if (inherits(parsed, "try-error")) {
    return(FALSE)
  }

  scheme <- tolower(parsed[["scheme"]] %||% "")
  host <- tolower(trimws(parsed[["hostname"]] %||% ""))

  if (!nzchar(host)) {
    mm <- regexec("^[A-Za-z][A-Za-z0-9+.-]*://([^/?#]+)", x, perl = TRUE)
    parts <- regmatches(x, mm)[[1]]
    if (length(parts) >= 2) {
      auth <- parts[2]
      if (grepl("^\\[", auth)) {
        host <- sub("^\\[([^\\]]+)\\].*$", "\\1", auth, perl = TRUE)
      } else {
        host <- sub(":.*$", "", auth, perl = TRUE)
      }
      host <- tolower(host)
    }
  }

  host <- sub("^\\[([^\\]]+)\\](?::.*)?$", "\\1", host, perl = TRUE)
  host <- host_normalize_idna(host)
  if (!nzchar(host)) {
    return(FALSE)
  }

  if (!host_matches_any(host, allowed_hosts)) {
    if (
      !is.null(allowed_hosts) &&
        length(allowed_hosts) > 0 &&
        grepl(":", host, fixed = TRUE)
    ) {
      ah <- tolower(vapply(
        allowed_hosts,
        host_normalize_pattern,
        character(1)
      ))
      if (!(host %in% ah || paste0("[", host, "]") %in% ah)) {
        return(FALSE)
      }
    } else {
      return(FALSE)
    }
  }

  if (scheme == "https") {
    return(TRUE)
  }

  if (scheme == "http") {
    if (
      is.null(allowed_non_https_hosts) || length(allowed_non_https_hosts) == 0
    ) {
      return(FALSE)
    }

    if (identical(tolower(host), "::1")) {
      allowed_http_hosts <- tolower(trimws(as.character(
        allowed_non_https_hosts
      )))
      if (any(allowed_http_hosts %in% c("::1", "[::1]"))) {
        return(TRUE)
      }
    }

    if (host_matches_any(host, allowed_non_https_hosts)) {
      return(TRUE)
    }
    return(FALSE)
  }

  FALSE
}

## 3.2 Host-pattern normalization and matching ---------------------------------

#' Internal: normalize a host pattern to a bare hostname
#'
#' Strips scheme and userinfo, drops path and (for non-IPv6) port
#' Preserves leading dot semantics (e.g., .example.com)
#' Handles bracketed IPv6 forms `[::1]`. Used by host allowlist helpers.
#'
#' @param pat Host-pattern string to normalize.
#' @return Bare normalized hostname or host pattern.
#' @keywords internal
#' @noRd
host_normalize_pattern <- function(pat) {
  if (is.null(pat) || is.na(pat)) {
    return(pat)
  }
  p <- trimws(as.character(pat))
  if (!nzchar(p)) {
    return(p)
  }

  # Preserve leading dot for subdomain semantics (e.g., .example.com)
  lead_dot <- startsWith(p, ".")

  # Remove scheme if present
  p <- sub("^[A-Za-z][A-Za-z0-9+.-]*://", "", p, perl = TRUE)

  # Strip userinfo
  p <- sub("^[^@]*@", "", p, perl = TRUE)

  # Cut at first '/' (drop any path)
  p <- sub("/.*$", "", p, perl = TRUE)

  # Extract host (IPv6 in [ ] or normal); drop port for non-IPv6 literals
  if (grepl("^\\[", p)) {
    # [IPv6] -> IPv6
    p <- sub("^\\[([^\\]]+)\\].*$", "\\1", p, perl = TRUE)
  } else {
    # Count colons to detect bracketless IPv6 literals; don't strip by ':' if IPv6
    m <- gregexpr(":", p, perl = TRUE)[[1]]
    ncol <- if (identical(m, -1L)) 0L else length(m)
    if (ncol >= 2) {
      # Looks like bracketless IPv6 literal: keep as-is (do not drop :port)
      p <- p
    } else {
      # Normal hostname or host:port -> drop :port if present
      p <- sub(":.*$", "", p, perl = TRUE)
    }
  }

  # Reapply leading dot if it was present originally and retained meaning
  if (lead_dot && !startsWith(p, ".")) {
    p <- paste0(".", p)
  }

  host_normalize_idna(p, allow_glob = TRUE)
}

#' Internal: convert a glob host pattern to a case-insensitive regex
#'
#' Supports '*' and '?' and leading-dot semantics (domain itself or any subdomain)
#' Used by host allowlist matching.
#'
#' @param pat Host pattern.
#' @return Regex string, or `NULL` for invalid patterns.
#' @keywords internal
#' @noRd
host_glob_to_regex <- function(pat) {
  # Be robust to NA/null/blank inputs
  if (is.null(pat) || is.na(pat)) {
    return(NULL)
  }
  pat <- trimws(tolower(pat))
  if (!isTRUE(nzchar(pat))) {
    return(NULL)
  }

  if (startsWith(pat, ".")) {
    core <- substr(pat, 2, nchar(pat))
    # Escape regex metacharacters EXCEPT * and ? which are glob wildcards
    core_esc <- gsub(
      "([.\\^$|()\\[\\]{}+\\\\])",
      "\\\\\\1",
      core,
      perl = TRUE
    )
    # Convert glob wildcards to regex equivalents
    core_esc <- gsub("*", ".*", core_esc, fixed = TRUE)
    core_esc <- gsub("?", ".", core_esc, fixed = TRUE)
    return(paste0("^(?:", core_esc, "|(?:[^.]+\\.)+", core_esc, ")$"))
  }

  # Escape regex metacharacters EXCEPT * and ? which are glob wildcards
  esc <- gsub("([.\\^$|()\\[\\]{}+\\\\])", "\\\\\\1", pat, perl = TRUE)
  # Convert glob wildcards to regex equivalents
  esc <- gsub("*", ".*", esc, fixed = TRUE)
  esc <- gsub("?", ".", esc, fixed = TRUE)
  paste0("^", esc, "$")
}

#' Check whether a host matches an allowlist
#'
#' When `patterns` is `NULL` or empty, this returns `TRUE`. Patterns may include
#' globs and leading-dot semantics. IPv6 bracket equivalence is handled. Used by
#' [is_ok_host()] and related validators.
#'
#' @param host Host string to test.
#' @param patterns Allowlist patterns.
#' @return `TRUE` when `host` matches at least one allowlist pattern; otherwise
#'   `FALSE`.
#' @keywords internal
#' @noRd
host_matches_any <- function(host, patterns) {
  if (is.null(patterns) || length(patterns) == 0) {
    return(TRUE)
  }
  # Remember original length to detect degenerate post-filter empties
  orig_len <- length(patterns)
  # Be forgiving if callers accidentally include scheme/port; normalize to hostname
  patterns <- vapply(patterns, host_normalize_pattern, character(1))
  # Drop NA/blank entries early to avoid regex generation surprises
  patterns <- patterns[!is.na(patterns) & nzchar(patterns)]
  patterns <- vapply(
    patterns,
    host_normalize_idna,
    character(1),
    allow_glob = TRUE
  )
  # If the caller provided entries but nothing remained after normalization,
  # deny by default rather than silently allowing any host
  if (orig_len > 0 && length(patterns) == 0) {
    return(FALSE)
  }
  host_lc <- host_normalize_idna(host)
  # Direct equality: also consider bracketed/unbracketed IPv6 equivalence
  if (host_lc %in% patterns) {
    return(TRUE)
  }
  host_br <- if (grepl(":", host_lc, fixed = TRUE) && !grepl("^\\[", host_lc)) {
    paste0("[", host_lc, "]")
  } else {
    host_lc
  }
  if (host_br %in% patterns) {
    return(TRUE)
  }
  rxs <- Filter(Negate(is.null), lapply(patterns, host_glob_to_regex))
  # If patterns were supplied but yielded no usable regexes, deny rather than allow-all
  if (orig_len > 0 && length(rxs) == 0) {
    return(FALSE)
  }
  any(vapply(
    rxs,
    function(rx) grepl(rx, tolower(host), perl = TRUE),
    logical(1)
  ))
}
