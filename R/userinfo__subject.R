# 1 Resolve and compare UserInfo subjects --------------------------------------

#' Resolve the authenticated subject from a userinfo payload
#'
#' Uses the provider's `userinfo_id_selector` when configured, falling back to
#' `userinfo[["sub"]]` only when no selector is configured. Used by login auditing
#' and token-introspection subject checks.
#'
#' @param oauth_client [OAuthClient] carrying the provider selector.
#' @param userinfo Userinfo payload list.
#' @return Scalar character subject, or `NA_character_` when unavailable.
#' @keywords internal
#' @noRd
resolve_userinfo_subject <- function(oauth_client, userinfo) {
  S7::check_is_S7(oauth_client, class = OAuthClient)

  if (!is.list(userinfo) || length(userinfo) == 0L) {
    return(NA_character_)
  }

  selector <- oauth_client@provider@userinfo_id_selector
  if (is.function(selector)) {
    subject <- try(selector(userinfo), silent = TRUE)
    if (
      inherits(subject, "try-error") ||
        is.null(subject) ||
        length(subject) != 1L
    ) {
      return(NA_character_)
    }

    if (!is.character(subject)) {
      subject <- try(as.character(subject), silent = TRUE)
      if (inherits(subject, "try-error") || length(subject) != 1L) {
        return(NA_character_)
      }
    }

    subject <- subject[[1]]
    if (is_valid_string(subject)) {
      return(subject)
    }

    return(NA_character_)
  }

  subject <- userinfo[["sub"]] %||% NA_character_
  if (!is_valid_string(subject)) {
    return(NA_character_)
  }

  as.character(subject)[[1]]
}

#' Verify UserInfo and ID token subject consistency
#'
#' Used once both the ID token and UserInfo payload are available. OIDC requires
#' the actual `sub` claims to match; provider-specific identity selectors are
#' reserved for application identity and audit fields.
#'
#' @param oauth_client OAuth client carrying provider policy.
#' @param userinfo UserInfo claim list.
#' @param id_token Raw ID token string.
#' @return Invisibly returns `TRUE` on success. Otherwise this function raises a
#'   UserInfo error.
#' @keywords internal
#' @noRd
normalize_userinfo_subject_value <- function(ui_val, strict = FALSE) {
  if (inherits(ui_val, "try-error") || is.null(ui_val) || length(ui_val) == 0) {
    if (isTRUE(strict)) {
      err_userinfo(c(
        "x" = "userinfo_id_selector returned no value",
        "i" = "Expected a scalar string"
      ))
    }
    return(NA_character_)
  }

  if (length(ui_val) > 1) {
    if (isTRUE(strict)) {
      err_userinfo(c(
        "x" = "userinfo_id_selector returned multiple values",
        "i" = "Expected a scalar string"
      ))
    }
    return(NA_character_)
  }

  if (!is.character(ui_val)) {
    ui_val <- try(as.character(ui_val), silent = TRUE)
    if (inherits(ui_val, "try-error")) {
      if (isTRUE(strict)) {
        err_userinfo(c(
          "x" = paste(
            "userinfo_id_selector returned a value that could not be",
            "coerced to character"
          ),
          "i" = "Expected a scalar string"
        ))
      }
      return(NA_character_)
    }
  }

  ui_sub <- ui_val[[1]]
  if (!is_valid_string(ui_sub)) {
    if (isTRUE(strict)) {
      err_userinfo("Missing sub claim in id_token or invalid userinfo subject")
    }
    return(NA_character_)
  }

  ui_sub
}

#' Verify UserInfo and ID token subject consistency
#'
#' Used once both the ID token and UserInfo payload are available. OIDC requires
#' the actual `sub` claims to match; provider-specific identity selectors are
#' reserved for application identity and audit fields.
#'
#' @param oauth_client OAuth client carrying provider policy.
#' @param userinfo UserInfo claim list.
#' @param id_token Raw ID token string.
#' @return Invisibly returns `TRUE` on success. Otherwise this function raises a
#'   UserInfo error.
#' @keywords internal
#' @noRd
verify_userinfo_id_token_subject_match <- function(
  oauth_client,
  userinfo,
  id_token
) {
  # Type checks/helpers --------------------------------------------------------

  S7::check_is_S7(oauth_client, OAuthClient)

  if (!is.list(userinfo) || length(userinfo) == 0) {
    err_input("userinfo must be a non-empty list")
  }

  if (!is_valid_string(id_token)) {
    err_input("id_token must be a valid string")
  }

  # Compare -----------------------------------------------------------------

  # Parse id_token payload without re-validating signature
  # (already validated in earlier step)
  id_payload <- try(parse_jwt_payload(id_token), silent = TRUE)

  if (inherits(id_payload, "try-error")) {
    err_userinfo(c(
      "x" = "Failed to parse id_token payload",
      "i" = "Needed for userinfo/ID token subject check"
    ))
  }

  id_sub <- id_payload[["sub"]]
  ui_sub <- userinfo[["sub"]]

  if (!is_valid_oidc_sub(id_sub) || !is_valid_oidc_sub(ui_sub)) {
    err_userinfo("Missing or invalid sub claim in id_token or userinfo")
  }

  if (!identical(id_sub, ui_sub)) {
    err_userinfo_mismatch("userinfo subject does not match id_token subject")
  }

  return(invisible(TRUE))
}

#' Enforce UserInfo subject binding against a validated ID token baseline
#'
#' Used after UserInfo is fetched during login or refresh. Whenever a
#' validated ID token is available, shinyOAuth always cross-checks the UserInfo
#' subject against it. When `userinfo_id_token_match = TRUE`, the absence of a
#' validated ID token baseline is treated as an error rather than silently
#' accepting unbound UserInfo data.
#'
#' @param oauth_client OAuth client carrying provider policy.
#' @param userinfo UserInfo claim list.
#' @param token_set Optional token response list containing `id_token` and
#'   `.id_token_validated`.
#' @param token Optional prior [OAuthToken] used as the refresh-time baseline
#'   when a new response omits the ID token.
#' @return Invisibly returns `TRUE` when a comparison was performed, otherwise
#'   `FALSE` when no validated baseline was available and policy did not require
#'   one.
#' @keywords internal
#' @noRd
enforce_userinfo_id_token_subject_match <- function(
  oauth_client,
  userinfo,
  token_set = NULL,
  token = NULL
) {
  baseline_id_token <- NA_character_

  if (
    is.list(token_set) &&
      isTRUE(token_set[[".id_token_validated"]]) &&
      is_valid_string(token_set[["id_token"]])
  ) {
    baseline_id_token <- token_set[["id_token"]]
  }

  if (!is_valid_string(baseline_id_token) && !is.null(token)) {
    S7::check_is_S7(token, OAuthToken)
    if (isTRUE(token@id_token_validated) && is_valid_string(token@id_token)) {
      baseline_id_token <- token@id_token
    }
  }

  if (!is_valid_string(baseline_id_token)) {
    if (isTRUE(oauth_client@provider@userinfo_id_token_match)) {
      err_userinfo(c(
        "x" = "Cannot verify UserInfo subject against a validated ID token",
        "i" = paste(
          "userinfo_id_token_match = TRUE requires a new or preserved",
          "validated ID token when userinfo is fetched"
        )
      ))
    }
    return(invisible(FALSE))
  }

  verify_userinfo_id_token_subject_match(
    oauth_client,
    userinfo = userinfo,
    id_token = baseline_id_token
  )

  invisible(TRUE)
}
