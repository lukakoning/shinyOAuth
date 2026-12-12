#' Validate HTTP header syntax without exposing header content
#'
#' Shared by request builders and configuration validators. HTTP field names
#' use RFC 9110 token grammar; values may contain horizontal tabs but no other
#' ASCII controls. Removal values are permitted only at request-shaping inputs.
#'
#' @param headers Named character vector or list of atomic header values.
#' @param allow_removal Whether NULL list values may remove a header.
#' @return A diagnostic string, or NULL for valid headers.
#' @keywords internal
#' @noRd
http_headers_problem <- function(headers, allow_removal = FALSE) {
  if (is.null(headers) || length(headers) == 0L) {
    return(NULL)
  }
  if (!is.list(headers) && !is.character(headers)) {
    return("HTTP headers must be a named list or named character vector")
  }
  field_names <- names(headers)
  if (
    is.null(field_names) || anyNA(field_names) ||
      !all(grepl("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$", field_names))
  ) {
    return("HTTP header names must use valid field-name token syntax")
  }
  if (anyDuplicated(tolower(field_names))) {
    return("HTTP header names must be unique ignoring case")
  }
  for (value in headers) {
    if (is.null(value) && isTRUE(allow_removal)) {
      next
    }
    # httr2 1.2 and 1.3 store redacted header values as weak references.
    if (rlang::is_weakref(value)) {
      value <- rlang::wref_value(value)
    }
    # A secret wrapper can have an atomic underlying value.
    if (inherits(value, c("httr2_secret", "httr2_obfuscated"))) {
      return("HTTP header value uses an unsupported secret representation")
    }
    if (!is.atomic(value) || !length(value) || anyNA(value)) {
      return("HTTP header values must be non-missing atomic values (no NA)")
    }
    value <- as.character(value)
    if (any(grepl("[\\x00-\\x08\\x0a-\\x1f\\x7f]", value, perl = TRUE))) {
      return("HTTP header values must not contain prohibited control characters")
    }
  }
  NULL
}

#' Assert HTTP header syntax before attaching credentials
#'
#' @param headers Named character vector or list of atomic header values.
#' @param allow_removal Whether NULL list values may remove a header.
#' @return Invisibly returns NULL on success; otherwise raises an input error.
#' @keywords internal
#' @noRd
validate_http_headers <- function(headers, allow_removal = FALSE) {
  problem <- http_headers_problem(headers, allow_removal)
  if (!is.null(problem)) {
    err_input(problem)
  }
  invisible(NULL)
}

#' Validate explicit and body-generated HTTP headers
#'
#' @param req An httr2 request.
#' @return Invisibly returns NULL on success; otherwise raises an input error.
#' @keywords internal
#' @noRd
validate_http_request_headers <- function(req) {
  validate_http_headers(
    http_request_headers_for_validation(req),
    allow_removal = TRUE
  )
  content_type <- req[["body"]][["content_type"]]
  if (!is.null(content_type)) {
    validate_http_headers(list(`Content-Type` = content_type))
  }
  invisible(NULL)
}

http_request_headers_for_validation <- function(req, headers = req[["headers"]]) {
  if (!is.list(headers)) {
    return(headers)
  }

  stored_secret <- vapply(
    headers,
    function(value) {
      inherits(value, "httr2_secret") &&
        inherits(value, c("httr2_secret_value", "httr2_obfuscated"))
    },
    logical(1)
  )
  if (any(stored_secret)) {
    # Leave ordinary values unchanged so the validator sees missing values
    # and NULL removals as supplied. Deferred secrets may change at send time.
    headers <- unclass(headers)
    req[["headers"]] <- headers[stored_secret]
    headers[stored_secret] <- tryCatch(
      httr2::req_get_headers(req, "reveal"),
      error = function(e) {
        if (inherits(e, "httr2_secret_dropped")) {
          err_input("HTTP header secret is no longer available. Re-create the request.")
        }
        err_input("Could not read HTTP header secret.")
      }
    )
  }
  headers
}

#' Split comma-separated HTTP values outside quoted strings
#'
#' Limit the combined field before parsing quoted strings and escapes.
#' @param value Combined field value.
#' @param field Field name for diagnostics.
#' @param parts_label Description of the bounded list elements.
#' @return Character vector of parts, or NULL for an unterminated quote.
#' @keywords internal
#' @noRd
http_field_parts <- function(value, field, parts_label) {
  # Bound untrusted work before allocating or scanning. Header/body transport
  # limits and HTTP timeouts do not constrain CPU spent parsing a response.
  if (nchar(value, type = "bytes") > 65536L) {
    err_token(
      paste(field, "response header exceeds the maximum of 65536 bytes")
    )
  }
  chars <- strsplit(value, "", fixed = TRUE)[[1]]
  separators <- integer(255L)
  count <- 0L
  quoted <- FALSE
  escaped <- FALSE
  for (i in seq_along(chars)) {
    ch <- chars[[i]]
    if (escaped) {
      escaped <- FALSE
      next
    }
    if (quoted && identical(ch, "\\")) {
      escaped <- TRUE
      next
    }
    if (identical(ch, '"')) {
      quoted <- !quoted
      next
    }
    if (!quoted && identical(ch, ",")) {
      if (count == length(separators)) {
        err_token(
          paste(
            field,
            "response header exceeds the maximum of 256",
            parts_label
          )
        )
      }
      count <- count + 1L
      separators[[count]] <- i
    }
  }
  if (quoted) {
    return(NULL)
  }
  separators <- separators[seq_len(count)]
  # Slice each part once instead of copying a growing vector per character.
  parts <- trimws(substring(
    value,
    c(1L, separators + 1L),
    c(separators - 1L, length(chars))
  ))
  parts[nzchar(parts)]
}
