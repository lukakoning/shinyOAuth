# This file contains the format() and print() helpers for shinyOAuth objects
# Used for producing readable console output without printing secrets or noisy
# internal details in full

# 1 Print helpers --------------------------------------------------------------

## 1.1 Shared formatting helpers -----------------------------------------------

#' Render object-like fields for console output
#'
#' Converts nested S7 objects and other structured values into short labels
#' instead of dumping internals. Used by the shared print formatter so client,
#' provider, and token objects stay readable and do not expose unnecessary data.
#'
#' @param x Object or value to label.
#' @return A length-1 character label for `x`.
#' @keywords internal
#' @noRd
.shinyoauth_object_label <- function(x) {
  if (S7::S7_inherits(x, OAuthProvider)) {
    provider_name <- x@name %||% NA_character_
    if (
      is.character(provider_name) &&
        length(provider_name) == 1L &&
        !is.na(provider_name) &&
        nzchar(provider_name)
    ) {
      return(paste0(
        "<OAuthProvider ",
        encodeString(provider_name, quote = '"'),
        ">"
      ))
    }
    return("<OAuthProvider>")
  }

  classes <- class(x)
  classes <- classes[!is.na(classes) & nzchar(classes)]

  if (length(classes) == 0L) {
    return(paste0("<", typeof(x), ">"))
  }

  paste0("<", classes[[1]], ">")
}

#' Format one field for console output
#'
#' Redacts secret values and converts nested objects or vectors into short,
#' readable summaries for console display. Used by the shared object formatter.
#'
#' @param x Value to render.
#' @param secret Whether `x` should be redacted.
#' @param max_items Maximum number of vector or list entries to preview.
#' @return A length-1 display string.
#' @keywords internal
#' @noRd
.shinyoauth_format_field <- function(
  x,
  secret = FALSE,
  max_items = 4L
) {
  if (is.null(x)) {
    return("NULL")
  }

  if (isTRUE(secret)) {
    if (is.raw(x)) {
      return(paste0("<redacted raw[", length(x), "]>"))
    }

    if (is.character(x)) {
      if (length(x) == 0L) {
        return("<redacted chr[0]>")
      }

      if (length(x) != 1L) {
        return(paste0("<redacted chr[", length(x), "]>"))
      }

      value <- x[[1]]
      if (is.na(value)) {
        return("NA")
      }
      if (!nzchar(value)) {
        return("<redacted>")
      }

      pem_header <- strsplit(value, "\n", fixed = TRUE)[[1]][[1]]
      pem_header <- sub("\r$", "", pem_header)
      if (
        grepl(
          "BEGIN (?:RSA |EC |ENCRYPTED )?PRIVATE KEY",
          pem_header,
          ignore.case = TRUE,
          perl = TRUE
        )
      ) {
        key_label <- sub(
          ".*BEGIN ((?:RSA |EC |ENCRYPTED )?PRIVATE KEY).*",
          "\\1",
          pem_header,
          ignore.case = TRUE,
          perl = TRUE
        )
        return(paste0("<redacted ", toupper(key_label), ">"))
      }

      return("<redacted>")
    }

    return(paste0("<redacted ", .shinyoauth_object_label(x), ">"))
  }

  if (is.raw(x)) {
    return(paste0("raw [", length(x), "]"))
  }

  if (is.character(x)) {
    if (length(x) == 0L) {
      return("chr [0]")
    }

    if (length(x) == 1L) {
      if (is.na(x)) {
        return("NA")
      }
      return(paste0("chr ", encodeString(x, quote = '"')))
    }

    shown <- utils::head(x, max_items)
    suffix <- if (length(x) > max_items) ", ..." else ""
    items <- vapply(
      shown,
      function(item) {
        if (is.na(item)) {
          return("NA")
        }
        encodeString(item, quote = '"')
      },
      character(1)
    )

    return(paste0(
      "chr [",
      length(x),
      "] c(",
      paste(items, collapse = ", "),
      suffix,
      ")"
    ))
  }

  if (is.numeric(x)) {
    if (length(x) == 0L) {
      return("num [0]")
    }
    if (length(x) == 1L) {
      if (is.na(x)) {
        return("NA")
      }
      return(paste0("num ", format(x, scientific = FALSE, trim = TRUE)))
    }
    return(paste0("num [", length(x), "]"))
  }

  if (is.logical(x)) {
    if (length(x) == 0L) {
      return("logi [0]")
    }
    if (length(x) == 1L) {
      if (is.na(x)) {
        return("NA")
      }
      return(paste0("logi ", if (isTRUE(x)) "TRUE" else "FALSE"))
    }
    return(paste0("logi [", length(x), "]"))
  }

  if (is.list(x)) {
    entry_names <- names(x)
    entry_names <- entry_names[!is.na(entry_names) & nzchar(entry_names)]

    if (length(entry_names) == 0L) {
      return(
        if (length(x) == 0L) "list()" else paste0("list [", length(x), "]")
      )
    }

    # Provider-controlled member names can contain terminal controls, URL
    # credentials, or very long strings. Bound and quote each displayed name.
    shown <- vapply(
      utils::head(entry_names, max_items),
      function(name) {
        encodeString(
          sanitize_diagnostic_text(name, max_bytes = 80L) %||% "<invalid name>",
          quote = '"'
        )
      },
      character(1)
    )
    suffix <- if (length(entry_names) > max_items) ", ..." else ""

    return(paste0(
      "list [",
      length(x),
      "] (",
      paste(shown, collapse = ", "),
      suffix,
      ")"
    ))
  }

  .shinyoauth_object_label(x)
}

#' Format a shinyOAuth object for display
#'
#' Builds the aligned multi-line display shared by shinyOAuth console methods.
#' Used by the S7 `format()` methods in this file.
#'
#' @param class_name Name shown in the display header.
#' @param fields Named list of visible fields to render.
#' @param secret_fields Character vector naming fields that should be redacted.
#' @return A character vector of display lines.
#' @keywords internal
#' @noRd
.shinyoauth_format_object <- function(
  class_name,
  fields,
  secret_fields = character(0)
) {
  rendered <- vapply(
    names(fields),
    function(name) {
      value <- fields[[name]]
      if (
        is.character(value) &&
          grepl("(_urls?|_uris?|issuers?|audiences?)$", name)
      ) {
        value <- vapply(
          value,
          function(url) {
            otel_http_url_full(url) %||% NA_character_
          },
          character(1),
          USE.NAMES = FALSE
        )
      }
      .shinyoauth_format_field(
        value,
        secret = name %in% secret_fields
      )
    },
    character(1)
  )
  field_width <- max(nchar(names(rendered), type = "width"))

  c(
    paste0("<shinyOAuth::", class_name, ">"),
    vapply(
      names(rendered),
      function(i) {
        sprintf(
          " @ %-*s: %s",
          field_width,
          i,
          rendered[[i]]
        )
      },
      character(1)
    )
  )
}

#' Print a shinyOAuth object via its format method
#'
#' Used by the S7 `print()` methods so formatting stays centralized in one
#' place.
#'
#' @param x Object to print.
#' @param ... Additional arguments forwarded to [format()].
#' @return Invisibly returns `x`.
#' @keywords internal
#' @noRd
.shinyoauth_print_object <- function(x, ...) {
  cat(format(x, ...), sep = "\n")
  invisible(x)
}

# 2 S7 format and print methods ------------------------------------------------

# Keep provider output explicit: arbitrary custom values may be credentials.
method(format, OAuthProvider) <- function(x, ...) {
  .shinyoauth_format_object(
    "OAuthProvider",
    list(
      name = x@name,
      auth_url = x@auth_url,
      token_url = x@token_url,
      issuer = x@issuer,
      userinfo_url = x@userinfo_url,
      jwks_uri = x@jwks_uri,
      introspection_url = x@introspection_url,
      revocation_url = x@revocation_url,
      token_auth_style = x@token_auth_style,
      use_pkce = x@use_pkce,
      use_nonce = x@use_nonce,
      extra_auth_params = x@extra_auth_params,
      extra_token_params = x@extra_token_params,
      extra_token_headers = as.list(x@extra_token_headers)
    )
  )
}

method(print, OAuthProvider) <- function(x, ...) {
  .shinyoauth_print_object(x, ...)
}

## 2.1 OAuthToken methods ------------------------------------------------------

#' Internal OAuthToken formatter
#'
#' Used when [OAuthToken] objects are formatted or printed at the console.
#'
#' @param x [OAuthToken] instance.
#' @param ... Unused extra formatting arguments.
#' @return A character vector of display lines.
#' @keywords internal
#' @noRd
method(format, OAuthToken) <- function(x, ...) {
  # Keep the visible field list explicit so the redaction policy is obvious.
  .shinyoauth_format_object(
    "OAuthToken",
    list(
      access_token = x@access_token,
      token_type = x@token_type,
      refresh_token = x@refresh_token,
      id_token = x@id_token,
      expires_at = x@expires_at,
      userinfo = x@userinfo,
      granted_scopes = display_scopes(x@granted_scopes),
      granted_scopes_verified = x@granted_scopes_verified,
      id_token_validated = x@id_token_validated,
      extra_fields = x@extra_fields,
      initial_extra_fields = x@initial_extra_fields
    ),
    secret_fields = c(
      "access_token",
      "refresh_token",
      "id_token",
      "extra_fields",
      "initial_extra_fields"
    )
  )
}

#' Internal OAuthToken printer
#'
#' Used when [OAuthToken] objects are printed at the console.
#'
#' @param x [OAuthToken] instance.
#' @param ... Additional arguments forwarded to the shared printer.
#' @return Invisibly returns `x`.
#' @keywords internal
#' @noRd
method(print, OAuthToken) <- function(x, ...) {
  .shinyoauth_print_object(x, ...)
}

## 2.2 OAuthClient methods -----------------------------------------------------

#' Internal OAuthClient formatter
#'
#' Used when [OAuthClient] objects are formatted or printed at the console.
#'
#' @param x [OAuthClient] instance.
#' @param ... Unused extra formatting arguments.
#' @return A character vector of display lines.
#' @keywords internal
#' @noRd
method(format, OAuthClient) <- function(x, ...) {
  # Keep the visible field list explicit so the redaction policy is obvious.
  .shinyoauth_format_object(
    "OAuthClient",
    list(
      provider = x@provider,
      client_id = x@client_id,
      client_secret = x@client_secret,
      client_assertion_private_key = x@client_assertion_private_key,
      client_assertion_private_key_kid = x@client_assertion_private_key_kid,
      client_assertion_alg = x@client_assertion_alg,
      client_assertion_audience = x@client_assertion_audience,
      client_assertion_typ = x@client_assertion_typ,
      dpop_private_key = x@dpop_private_key,
      dpop_private_key_kid = x@dpop_private_key_kid,
      dpop_signing_alg = x@dpop_signing_alg,
      dpop_require_access_token = x@dpop_require_access_token,
      dpop_require_observed_cnf = x@dpop_require_observed_cnf,
      mtls_certificate_bound_access_tokens = x@mtls_certificate_bound_access_tokens,
      mtls_require_observed_cnf = x@mtls_require_observed_cnf,
      redirect_uri = x@redirect_uri,
      enforce_callback_issuer = x@enforce_callback_issuer,
      compare_callback_issuer = x@compare_callback_issuer,
      authorization_server_mode = x@authorization_server_mode,
      authorization_server_redirect_uris = x@authorization_server_redirect_uris,
      scopes = display_scopes(x@scopes),
      claims = if (is.character(x@claims) && is_valid_string(x@claims)) {
        tryCatch(
          jsonlite::parse_json(x@claims, simplifyVector = FALSE),
          error = function(...) list()
        )
      } else {
        x@claims
      },
      state_store = x@state_store,
      state_payload_max_age = x@state_payload_max_age,
      jarm_max_lifetime = x@jarm_max_lifetime,
      state_entropy = x@state_entropy,
      state_key = x@state_key,
      scope_validation = x@scope_validation,
      claims_validation = x@claims_validation,
      required_acr_values = x@required_acr_values,
      introspect = x@introspect,
      introspect_elements = x@introspect_elements
    ),
    secret_fields = c(
      "client_secret",
      "client_assertion_private_key",
      "dpop_private_key",
      "state_key"
    )
  )
}

#' Internal OAuthClient printer
#'
#' Used when [OAuthClient] objects are printed at the console.
#'
#' @param x [OAuthClient] instance.
#' @param ... Additional arguments forwarded to the shared printer.
#' @return Invisibly returns `x`.
#' @keywords internal
#' @noRd
method(print, OAuthClient) <- function(x, ...) {
  .shinyoauth_print_object(x, ...)
}
