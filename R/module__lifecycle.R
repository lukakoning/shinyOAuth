# 1 Session operations and authorization transitions ---------------------------

#' Coordinate the lifetime of a single authorization
#'
#' Give callbacks and refreshes the same operation ownership checks. Keep
#' policy needed for a replacement login separate from the credentials that
#' are retired.
#'
#' @param client The [OAuthClient] for this login.
#' @param values Reactive state for this module.
#' @param .managed Optional hooks for the connection manager.
#' @param async Whether to dispatch revocations asynchronously.
#' @param revoke_on_session_end Whether to revoke automatically retired
#'   credentials.
#' @param auto_redirect Whether expiry starts a new login.
#' @return Session operations, the reactive authorization epoch and
#'   transition functions.
#' @keywords internal
#' @noRd
module_authorization_lifecycle <- function(
  client,
  values,
  .managed,
  async,
  revoke_on_session_end,
  auto_redirect
) {
  # Authentication work can outlive the state that launched it. Keep a
  # non-reactive lifecycle epoch and per-operation owner IDs so late promise
  # callbacks cannot install credentials or overwrite newer state.
  auth_operations <- new.env(parent = emptyenv())
  auth_operations[["epoch"]] <- 0
  auth_operations[["next_id"]] <- 0
  auth_operations[["active_login_id"]] <- NULL
  auth_operations[["active_refresh_id"]] <- NULL
  auth_operations[["session_active"]] <- TRUE
  auth_operations[["force_oidc_reauth"]] <- FALSE
  authorization_epoch <- shiny::reactiveVal(0)

  advance_auth_epoch <- function() {
    values[["pending_callback"]] <- NULL
    values[["targets"]] <- NULL
    auth_operations[["refresh_scope_narrowed"]] <- FALSE
    auth_operations[["target_next_attempt"]] <- list()
    auth_operations[["target_failure_count"]] <- list()
    auth_operations[["refresh_retry_after_at"]] <- 0
    auth_operations[["epoch"]] <- auth_operations[["epoch"]] + 1
    auth_operations[["active_login_id"]] <- NULL
    auth_operations[["active_refresh_id"]] <- NULL
    values[["refresh_in_progress"]] <- FALSE
    values[["refresh_next_attempt_at"]] <- 0
    values[["refresh_failure_count"]] <- 0L
    authorization_epoch(auth_operations[["epoch"]])
    invisible(auth_operations[["epoch"]])
  }

  begin_auth_operation <- function(kind, source_token, new_epoch = FALSE) {
    if (isTRUE(new_epoch)) {
      advance_auth_epoch()
    }

    auth_operations[["next_id"]] <- auth_operations[["next_id"]] + 1
    operation <- list(
      epoch = auth_operations[["epoch"]],
      id = auth_operations[["next_id"]],
      source_token = source_token
    )
    auth_operations[[paste0("active_", kind, "_id")]] <- operation[["id"]]
    if (identical(kind, "refresh")) {
      values[["refresh_in_progress"]] <- TRUE
    }
    operation
  }

  auth_operation_is_owner <- function(operation, kind) {
    isTRUE(auth_operations[["session_active"]]) &&
      identical(auth_operations[["epoch"]], operation[["epoch"]]) &&
      identical(
        auth_operations[[paste0("active_", kind, "_id")]],
        operation[["id"]]
      )
  }

  auth_operation_can_apply <- function(operation, kind) {
    auth_operation_is_owner(operation, kind) &&
      identical(values[["token"]], operation[["source_token"]])
  }

  finish_auth_operation <- function(operation, kind) {
    if (!isTRUE(auth_operation_is_owner(operation, kind))) {
      return(invisible(FALSE))
    }

    auth_operations[[paste0("active_", kind, "_id")]] <- NULL
    if (identical(kind, "refresh")) {
      values[["refresh_in_progress"]] <- FALSE
    }
    invisible(TRUE)
  }

  # Internal helper: write the module's exposed error fields.
  # Used throughout `oauth_module_server()` whenever login, callback, or
  # refresh work fails, so reactive error state stays consistent.
  # @param code Stable module error code.
  # @param e Optional condition to format.
  # @param phase Optional phase label passed to `oauth_module_compose_error()`.
  # @param description Optional explicit user-facing description.
  # @return No return value; mutates `values[["error"]]`,
  #   `values[["error_description"]]`, and `values[["error_uri"]]`.
  set_error <- function(code, e = NULL, phase = NULL, description = NULL) {
    values[["error"]] <- code
    values[["error_description"]] <- description %||%
      if (!is.null(e)) oauth_module_compose_error(e, phase) else NULL
    # Internal errors never carry error_uri; clear any stale provider value.
    values[["error_uri"]] <- NULL
  }

  revoke_stale_credentials <- function(
    tok,
    shiny_session = NULL,
    cleanup = NULL,
    operation_epoch = NULL,
    bounded = FALSE
  ) {
    if (
      !is.null(operation_epoch) &&
        operation_epoch <=
          (auth_operations[["no_revoke_before_epoch"]] %||% -Inf)
    ) {
      return(invisible(NULL))
    }
    if (!S7::S7_inherits(tok, OAuthToken)) {
      return(invisible(NULL))
    }

    if (!is.null(.managed)) {
      try(
        if (is.null(cleanup)) {
          .managed[["discard"]](tok)
        } else {
          cleanup[["discard"]](tok)
        },
        silent = TRUE
      )
      return(invisible(NULL))
    }

    use_async_revocation <- isTRUE(async)
    if (isTRUE(bounded)) {
      try(
        module_revoke_targets(
          client,
          tok,
          secondary = NULL,
          async = use_async_revocation,
          shiny_session = shiny_session
        ),
        silent = TRUE
      )
      return(invisible(NULL))
    }
    try(
      revoke_token(
        client,
        tok,
        token_kind = "refresh",
        async = use_async_revocation,
        shiny_session = shiny_session
      ),
      silent = TRUE
    )
    try(
      revoke_token(
        client,
        tok,
        token_kind = "access",
        async = use_async_revocation,
        shiny_session = shiny_session
      ),
      silent = TRUE
    )
    invisible(NULL)
  }

  revoke_automatically_retired_credentials <- function(tok, secondary) {
    if (!isTRUE(revoke_on_session_end)) {
      return(invisible(NULL))
    }
    # Local access has already been cleared. Retire this batch immediately
    # so a later login cannot overwrite credentials awaiting session cleanup.
    try(
      module_revoke_targets(
        client,
        tok,
        secondary,
        async = isTRUE(async),
        shiny_session = capture_shiny_session_context(
          is_async = isTRUE(async)
        )
      ),
      silent = TRUE
    )
    invisible(NULL)
  }

  interactive_auth_started_at <- function(tok) {
    now <- as.numeric(Sys.time())
    if (
      !S7::S7_inherits(tok, OAuthToken) ||
        !isTRUE(tok@id_token_validated)
    ) {
      return(now)
    }

    auth_time <- suppressWarnings(as.numeric(
      tok@id_token_claims[["auth_time"]] %||% NA_real_
    ))
    if (length(auth_time) != 1L || !is.finite(auth_time)) {
      return(now)
    }
    min(auth_time, now)
  }

  # A verified replacement remains restricted even if code exchange fails or
  # consent is denied in a new callback session. Call only after browser binding
  # and single-use state validation, never merely after decrypting state.
  retain_reauthorization_policy <- function(payload) {
    if (!is.null(.managed) || !is.null(values[["token"]])) {
      return(invisible(NULL))
    }
    # A callback can start a new Shiny session, even after a denial.
    if (identical(payload_requested_max_age(payload), 0)) {
      auth_operations[["force_oidc_reauth"]] <- TRUE
    }
    if (
      is.null(payload[["configured_scopes"]]) &&
        is.null(payload[["accepted_extra_scopes"]])
    ) {
      return(invisible(NULL))
    }
    scopes <- if (!is.null(payload[["configured_scopes"]])) {
      authorization_scope_limit(client, as_scope_tokens(payload[["scopes"]]))
    }
    limits <- if (!is.null(payload[["target_limits"]])) {
      validate_token_target_limits(
        client,
        connection_data_decode(payload[["target_limits"]])
      )
    }
    extra <- if (!is.null(payload[["accepted_extra_scopes"]])) {
      connection_data_decode(payload[["accepted_extra_scopes"]])
    }
    extra <- authorization_extra_scope_limit(client, extra, scopes)
    auth_operations[["reauth_scopes"]] <- scopes
    auth_operations[["reauth_extra_scopes"]] <- extra
    auth_operations[["target_limits"]] <- limits
    invisible(NULL)
  }

  # These limits survive an epoch change. Only logout forgets the grant.
  remember_grant <- function(scopes, extra_scopes, narrowed) {
    auth_operations[["last_authorized_scopes"]] <- scopes
    auth_operations[["last_authorized_extra_scopes"]] <- extra_scopes
    auth_operations[["last_authorized_scope_narrowed"]] <- narrowed
  }

  accept_login_token <- function(
    tok,
    context,
    target_limits = NULL,
    refresh_scope_narrowed = !is.null(auth_operations[["reauth_scopes"]]) ||
      !is.null(auth_operations[["reauth_extra_scopes"]]),
    requested_scopes = auth_operations[["reauth_scopes"]] %||%
      effective_client_scopes(client),
    operation_epoch = NULL,
    shiny_session = NULL
  ) {
    if (is.null(.managed)) {
      # Compute all fallible acceptance state before retaining the result.
      # A successful exchange rejected locally still owns live credentials.
      accepted <- tryCatch(
        {
          validate_token_acceptance_deadline(tok)
          targets <- token_target_bundle(client, tok, target_limits)
          extra_scopes <- authorization_extra_scopes(client, tok)
          scopes <- if (token_targets_configured(client)) {
            token_target_authorization_scopes(client, targets[["limits"]])
          } else {
            authorization_retained_scopes(client, tok, requested_scopes)
          }
          auth_started_at <- interactive_auth_started_at(tok)
          validate_token_acceptance_deadline(tok)
          list(
            targets = targets,
            extra_scopes = extra_scopes,
            scopes = scopes,
            auth_started_at = auth_started_at
          )
        },
        error = function(e) {
          revoke_stale_credentials(
            tok,
            shiny_session = shiny_session,
            operation_epoch = operation_epoch
          )
          stop(e)
        }
      )
      values[["targets"]] <- accepted[["targets"]]
      auth_operations[["target_limits"]] <- accepted[["targets"]][["limits"]]
      auth_operations[["refresh_scope_narrowed"]] <- refresh_scope_narrowed
      remember_grant(
        accepted[["scopes"]],
        accepted[["extra_scopes"]],
        refresh_scope_narrowed
      )
      values[["auth_started_at"]] <- accepted[["auth_started_at"]]
      values[["token"]] <- tok
    } else {
      tryCatch(
        {
          validate_token_acceptance_deadline(tok)
          if (!isTRUE(.managed[["validate"]](context[["data"]]))) {
            err_invalid_state("Managed authorization owner is unavailable")
          }
          .managed[["accept"]](
            tok,
            context[["data"]],
            interactive_auth_started_at(tok)
          )
        },
        error = function(e) {
          revoke_stale_credentials(
            tok,
            cleanup = context[["cleanup"]],
            operation_epoch = operation_epoch
          )
          stop(e)
        }
      )
      # The existing module must never refresh or revoke a retained grant.
      values[["token"]] <- NULL
      values[["auth_started_at"]] <- NULL
    }
    # The replacement request has completed. Keep its accepted permission
    # history above, but do not apply this request override to ordinary login
    # after a later authentication-age or access-token expiry.
    auth_operations[["reauth_scopes"]] <- NULL
    auth_operations[["reauth_extra_scopes"]] <- NULL
    set_error(NULL)
    values[["token_stale"]] <- FALSE
    invisible(NULL)
  }

  # Record the current grant before rotation can remove the live token.
  # Target grants already have their own limits in the bundle.
  begin_refresh <- function(primary, target) {
    if (is.null(target)) {
      scopes <- authorization_retained_scopes(
        client,
        primary,
        auth_operations[["last_authorized_scopes"]] %||% primary@granted_scopes
      )
      extra <- authorization_extra_scopes(client, primary)
      remember_grant(
        scopes,
        extra,
        isTRUE(auth_operations[["refresh_scope_narrowed"]])
      )
    }
    operation <- begin_auth_operation("refresh", primary)
    values[["refresh_last_attempt_at"]] <- as.numeric(Sys.time())
    operation
  }

  # Retire credentials after a failed refresh
  #
  # Keep independently usable targets on retryable failures. Never reuse a
  # refresh token after an uncertain rotation.
  #
  # @param error Refresh failure.
  # @param target Requested target or NULL.
  # @param async Whether this refresh used a worker.
  # @param indefinite_session Whether the session can retain stale credentials.
  # @param reauth_after_seconds Maximum login age or NULL.
  # @return Whether the targets were retained.
  fail_refresh <- function(
    error,
    target,
    async,
    indefinite_session,
    reauth_after_seconds
  ) {
    retired_token <- values[["token"]]
    retired_targets <- values[["targets"]][["tokens"]]
    retryable <- refresh_credential_retryable(error)
    if (!retryable) {
      retained <- retired_token
      retained@refresh_token <- NA_character_
      auth_operations[["retired_refresh_snapshot"]] <- retained
      values[["token"]] <- retained
    }
    expired <- module_authorization_expired(
      values,
      indefinite_session,
      reauth_after_seconds
    )
    if (expired) {
      auth_operations[["force_oidc_reauth"]] <- provider_uses_oidc(
        client@provider
      )
    }
    keep_targets <- !expired &&
      !is.null(target) &&
      retryable
    if (!indefinite_session && !keep_targets) {
      values[["token"]] <- NULL
      values[["targets"]] <- NULL
      revoke_automatically_retired_credentials(retired_token, retired_targets)
    }
    if (!keep_targets) {
      values[["token_stale"]] <- indefinite_session
      phase <- if (async) "async_token_refresh" else "sync_token_refresh"
      set_error("token_refresh_error", error, phase = phase)
    }
    keep_targets
  }

  # Install a successful refresh
  #
  # Update permissions with the token while preserving the original interactive
  # login time.
  #
  # @param fresh Validated refresh result.
  # @param committed Committed token bundle for a target, or NULL.
  # @param target Requested resource or NULL.
  # @param narrowed Whether refresh requested narrower permissions.
  # @param retained_scopes Permissions retained from the current authorization.
  # @return No return value.
  accept_refresh <- function(
    fresh,
    committed,
    target,
    narrowed,
    retained_scopes
  ) {
    if (!is.null(committed)) {
      values[["targets"]] <- committed[["targets"]]
      values[["token"]] <- committed[["token"]]
      auth_operations[["target_limits"]] <- committed[["targets"]][["limits"]]
      auth_operations[[
        "last_authorized_scopes"
      ]] <- token_target_authorization_scopes(
        client,
        auth_operations[["target_limits"]]
      )
    } else {
      values[["token"]] <- fresh
      remember_grant(
        authorization_retained_scopes(client, fresh, retained_scopes),
        authorization_extra_scopes(client, fresh),
        narrowed
      )
    }
    auth_operations[["refresh_scope_narrowed"]] <- narrowed
    set_error(NULL)
    # A successful secondary acquisition does not renew the primary token
    # exposed through the module's compatibility interface.
    primary_expiry <- values[["token"]]@expires_at
    values[["token_stale"]] <- !is.null(target) &&
      is.finite(primary_expiry) &&
      primary_expiry <= as.numeric(Sys.time())
    values[["reauth_triggered"]] <- FALSE
  }

  # End the current authorization
  #
  # Forget the permission history and invalidate outstanding work before provider
  # cleanup.
  #
  # @return No return value.
  logout <- function() {
    auth_operations[["reauth_scopes"]] <- NULL
    auth_operations[["reauth_extra_scopes"]] <- NULL
    remember_grant(NULL, NULL, NULL)
    auth_operations[["target_limits"]] <- NULL
    advance_auth_epoch()
    auth_operations[["force_oidc_reauth"]] <- FALSE
    values[["token"]] <- NULL
    set_error("logged_out")
    values[["token_stale"]] <- FALSE
  }

  # Start a replacement authorization
  #
  # Retain the requested permission limits while clearing the local credentials.
  #
  # @param limits Permission limits from authorization_replacement_limits().
  # @param force_oidc_reauth Whether to require a fresh interactive login.
  # @return No return value.
  reauthorize <- function(limits, force_oidc_reauth) {
    auth_operations[["target_limits"]] <- limits[["target_limits"]]
    auth_operations[["reauth_scopes"]] <- limits[["scopes"]]
    auth_operations[["reauth_extra_scopes"]] <- limits[["extra_scopes"]]
    auth_operations[["no_revoke_before_epoch"]] <- auth_operations[["epoch"]]
    advance_auth_epoch()
    values[["token"]] <- NULL
    values[["token_stale"]] <- FALSE
    values[["auth_started_at"]] <- NA_real_
    set_error(NULL)
    auth_operations[["force_oidc_reauth"]] <- force_oidc_reauth
  }

  # Both the expiry observer and a late refresh can retire a token.
  expire <- function(tok, reauth_after_seconds = NULL) {
    reauth <- !is.null(reauth_after_seconds)
    secondary <- values[["targets"]][["tokens"]]
    advance_auth_epoch()
    auth_operations[["force_oidc_reauth"]] <- reauth &&
      provider_uses_oidc(client@provider)
    values[["token"]] <- NULL
    values[["error"]] <- if (reauth) "reauth_required" else "token_expired"
    revoke_automatically_retired_credentials(tok, secondary)
    values[["error_description"]] <- if (reauth) {
      paste0(
        "Reauthentication required after ",
        format(reauth_after_seconds, scientific = FALSE, trim = TRUE),
        " seconds"
      )
    } else {
      "Access token expired"
    }
    try(
      audit_event(
        "session_cleared",
        context = list(
          provider = client@provider@name %||% NA_character_,
          issuer = client@provider@issuer %||% NA_character_,
          client_id_digest = string_digest(client@client_id),
          reason = if (reauth) "reauth_window" else "token_expired"
        )
      ),
      silent = TRUE
    )
    if (
      isTRUE(auto_redirect) &&
        !isTRUE(values[["reauth_triggered"]])
    ) {
      values[["reauth_triggered"]] <- TRUE
      try(values[["request_login"]]())
    }
  }

  list(
    operations = auth_operations,
    epoch = authorization_epoch,
    advance = advance_auth_epoch,
    begin = begin_auth_operation,
    can_apply = auth_operation_can_apply,
    finish = finish_auth_operation,
    discard = revoke_stale_credentials,
    accept = accept_login_token,
    retain_policy = retain_reauthorization_policy,
    logout = logout,
    reauthorize = reauthorize,
    expire = expire,
    begin_refresh = begin_refresh,
    accept_refresh = accept_refresh,
    fail_refresh = fail_refresh,
    set_error = set_error
  )
}
