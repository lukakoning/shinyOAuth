# 1 Refresh and acquire credentials --------------------------------------------

#' Coordinate refreshes of retained credentials
#'
#' Serialize requests for the same credential. Check the owner and grant
#' again before committing a response to the store.
#'
#' @param manager The connection manager.
#' @param owner The owner established for this session.
#' @param refresh_lead_seconds Time allowed for proactive refresh.
#' @param read Read a current record after checking the owner.
#' @param verify_owner Check ownership at commit time.
#' @param check_client_fingerprint Check the client against the registered
#'   policy.
#' @param begin_cleanup Reserve cleanup for the operation.
#' @param signal Notify sessions observing this owner.
#' @return Functions to refresh a connection or acquire a target token.
#' @keywords internal
#' @noRd
connection_manager_refresh <- function(
  manager,
  owner,
  refresh_lead_seconds,
  read,
  verify_owner,
  check_client_fingerprint,
  begin_cleanup,
  signal
) {
  state <- manager[["state"]]
  store <- manager[["store"]]
  next_refresh <- state[["next_refresh"]]

  pace_refresh <- function(credential, current_credential, pacing_key, fresh) {
    # Pace every successful refresh by the acquired token's lifetime.
    # Keep ordinary and target bounds when the shared credential rotates.
    now <- as.numeric(Sys.time())
    next_attempt <- now +
      proactive_refresh_success_delay(fresh, now, refresh_lead_seconds)
    next_refresh[[pacing_key]] <- next_attempt
    if (
      !is.null(current_credential) &&
        !identical(current_credential, credential)
    ) {
      keys <- ls(next_refresh, all.names = TRUE)
      keys <- keys[
        keys == credential | startsWith(keys, paste0(credential, ":"))
      ]
      for (key in keys) {
        current_key <- paste0(
          current_credential,
          substring(key, nchar(credential) + 1L)
        )
        next_refresh[[current_key]] <- max(
          next_refresh[[current_key]] %||% 0,
          next_refresh[[key]]
        )
      }
    }
  }

  refresh <- function(
    id,
    async = FALSE,
    touch = TRUE,
    scopes = NULL,
    target = NULL
  ) {
    for (key in ls(next_refresh, all.names = TRUE)) {
      if (next_refresh[[key]] <= as.numeric(Sys.time())) {
        rm(list = key, envir = next_refresh)
      }
    }
    record <- read(id, touch)
    id <- record[["stored"]][["id"]]
    target <- token_target_name(record[["client"]], target)
    if (!is.null(target) && identical(record[["status"]], "refreshing")) {
      return(acquire(
        id,
        async = async,
        target = target,
        scopes = scopes,
        touch = touch
      ))
    }
    if (
      !identical(record[["status"]], "active") || is.null(record[["token"]])
    ) {
      err_token("Connection cannot be refreshed in its current state")
    }
    if (!is_valid_string(record[["token"]]@refresh_token)) {
      err_token("Connection has no refresh credential")
    }
    credential <- connection_credential_keys(
      manager,
      record[["client"]],
      record[["token"]]
    )[["refresh"]]
    flights <- state[["credential_flights"]]
    outstanding <- flights[[credential]]
    if (!is.null(outstanding)) {
      if (!isTRUE(async) || is.null(outstanding[["promise"]])) {
        err_token(
          "Shared credential refresh is in progress; await its completion"
        )
      }
      # Re-read after completion. A queued call must never capture and later
      # dispatch the old token snapshot, even if the earlier call failed.
      resume <- function(...) {
        refresh(
          id,
          async = TRUE,
          touch = touch,
          scopes = scopes,
          target = target
        )
      }
      return(promises::then(outstanding[["promise"]], resume, resume))
    }
    pacing_key <- paste0(credential, if (!is.null(target)) paste0(":", target))
    retry_after_key <- paste0("retry-after:", credential)
    if (as.numeric(Sys.time()) < (next_refresh[[retry_after_key]] %||% 0)) {
      connection_access_error("refresh_unavailable")
    }
    # Automatic retries share the physical credential's cooldown across owners,
    # records and sessions, including calls resumed after an in-flight failure.
    if (
      !touch && as.numeric(Sys.time()) < (next_refresh[[pacing_key]] %||% 0)
    ) {
      return(invisible(FALSE))
    }
    # Validate before taking the refresh claim or sending any credentials.
    # After explicit narrowing, automatic calls retain the accepted grant.
    request <- prepare_connection_refresh(record, target, scopes)
    target_request <- request[["target_request"]]
    scope_request <- request[["scope_request"]]
    flight <- new.env(parent = emptyenv())
    cleanup <- begin_cleanup(record[["stored"]][["client"]], id)
    release_retirement <- NULL
    deferred <- FALSE
    # Setup can fail before the reservation or store claim succeeds.
    # A pending promise takes over cleanup once its finalizer is installed.
    release <- function() {
      on.exit(cleanup[["finish"]](), add = TRUE)
      if (identical(flights[[credential]], flight)) {
        rm(list = credential, envir = flights)
      }
      if (!is.null(release_retirement)) {
        release_retirement()
      }
    }
    on.exit(if (!deferred) release(), add = TRUE)
    release_retirement <- connection_credential_reserve(
      manager,
      list(refresh = credential)
    )
    claim <- store[["begin_refresh"]](
      owner[["id"]],
      id,
      record[["stored"]][["revision"]]
    )
    if (is.null(claim)) {
      err_token("Connection refresh is already in progress or unavailable")
    }
    flight[["connection_id"]] <- id
    flight[["target"]] <- target
    flight[["scopes"]] <- request[["scopes"]]
    flight[["expires_at"]] <- claim[["operation_expires_at"]]
    flights[[credential]] <- flight
    next_refresh[[pacing_key]] <- as.numeric(Sys.time()) + 30
    signal()
    fail <- function(error, rejected = NULL) {
      retryable <- refresh_credential_retryable(error)
      if (!is.null(rejected)) {
        # The store decides whether the original grant is still active.
        # Only discard a shared, unchanged credential after ownership ends.
        on.exit(
          {
            retained <- tryCatch(read(id), error = function(...) NULL)
            if (!retryable || !identical(retained[["status"]], "active")) {
              cleanup[["discard"]](rejected)
            }
          },
          add = TRUE
        )
      }
      next_refresh[[pacing_key]] <- as.numeric(Sys.time()) + 30
      retry_after <- refresh_condition_retry_after(error)
      if (is.finite(retry_after)) {
        # Share provider backpressure across target names, retained records and
        # owners using this credential. Explicit refresh cannot bypass it.
        next_refresh[[retry_after_key]] <- max(
          next_refresh[[retry_after_key]] %||% 0,
          as.numeric(Sys.time()) + retry_after
        )
      }
      outcome <- error[["refresh_credential_outcome"]]
      if (!retryable) {
        connection_credential_retire(manager, list(refresh = credential))
        # The store treats rejected and unknown outcomes as uncertain.
        if (!identical(outcome, "consumed")) {
          outcome <- "possibly_consumed"
        }
      }
      try(
        store[["fail_refresh"]](
          owner[["id"]],
          id,
          claim[["operation"]],
          claim[["revision"]],
          outcome
        ),
        silent = TRUE
      )
      signal()
      err_token("Connection refresh failed; inspect its status before retrying")
    }
    succeed <- function(token) {
      if (inherits(token, "shinyOAuth_rejected_refresh")) {
        fail(token[["error"]], rejected = token[["token"]])
      }
      committed <- FALSE
      fresh <- token
      on.exit(if (!committed) cleanup[["discard"]](fresh), add = TRUE)
      tryCatch(
        {
          validate_token_acceptance_deadline(token)
          validate_refresh_scope_grant(
            record[["client"]],
            token@granted_scopes,
            scope_request
          )
          if (is.null(verify_owner(require_session = FALSE))) {
            err_token("Connection owner is unavailable")
          }
          client_name <- claim[["client"]]
          fingerprint <- check_client_fingerprint(
            client_name,
            record[["client"]]
          )
          if (
            connection_credential_unusable(manager, list(refresh = credential))
          ) {
            err_token("Shared refresh credential is no longer usable")
          }
          grant <- prepare_refreshed_grant(
            manager,
            record,
            token,
            target_request,
            scopes
          )
          token <- grant[["token"]]
          targets <- grant[["targets"]]
          authorization_scopes <- grant[["scopes"]]
          sealed <- connection_credentials_seal(
            token,
            owner[["id"]],
            id,
            record[["client"]],
            manager[["keys"]][["credentials"]],
            record[["authenticated_at"]],
            refresh_scope_narrowed = !is.null(scope_request),
            targets = targets,
            authorization_scopes = authorization_scopes,
            checked_fingerprint = fingerprint
          )
          current_credential <- connection_credential_keys(
            manager,
            record[["client"]],
            token
          )[["refresh"]]
          if (is.null(verify_owner(require_session = FALSE))) {
            err_token("Connection owner is unavailable")
          }
          # The account resolver can change policy even after sealing.
          check_client_fingerprint(client_name, record[["client"]])
          if (!identical(credential, current_credential)) {
            connection_credential_retire(
              manager,
              list(refresh = credential),
              except = id
            )
          }
          installed <- store[["commit_refresh"]](
            owner[["id"]],
            id,
            claim[["operation"]],
            claim[["revision"]],
            sealed
          )
          if (is.null(installed)) {
            err_token("Connection refresh could not be committed")
          }
          connection_credential_track(manager, installed, token, targets)
          metadata <- state[["authorization_metadata"]][[id]] %||% list()
          metadata[["scopes"]] <- authorization_scopes %||% token@granted_scopes
          metadata[["scope_narrowed"]] <- !is.null(scope_request)
          metadata[["extra_scopes"]] <- authorization_extra_scopes(
            record[["client"]],
            token
          )
          metadata[["target_limits"]] <- targets[["limits"]]
          metadata[["expires_at"]] <- installed[["expires_at"]]
          state[["authorization_metadata"]][[id]] <- metadata
          pace_refresh(credential, current_credential, pacing_key, fresh)
          committed <- TRUE
          signal()
          TRUE
        },
        error = function(e) fail(refresh_outcome_error(e, "consumed"))
      )
    }
    result <- tryCatch(
      coordinate_refresh(
        record[["client"]],
        request[["source"]],
        async = async,
        scope_request = scope_request,
        target_request = target_request,
        .capture_rejected = TRUE
      ),
      error = fail
    )
    if (inherits(result, "promise")) {
      pending <- promises::finally(
        promises::then(result, onFulfilled = succeed, onRejected = fail),
        release
      )
      flight[["promise"]] <- pending
      deferred <- TRUE
      pending
    } else {
      succeed(result)
    }
  }
  acquire <- function(
    id,
    async = FALSE,
    target = NULL,
    scopes = NULL,
    touch = FALSE,
    wait_only = FALSE,
    reuse_cached = NULL
  ) {
    record <- read(id)
    id <- record[["stored"]][["id"]]
    target <- token_target_name(record[["client"]], target)
    if (identical(record[["status"]], "refreshing")) {
      for (key in ls(state[["credential_flights"]], all.names = TRUE)) {
        flight <- state[["credential_flights"]][[key]]
        if (
          identical(flight[["connection_id"]], id) &&
            isTRUE(async) &&
            inherits(flight[["promise"]], "promise")
        ) {
          if (wait_only || refresh_matches_request(flight, target, scopes)) {
            return(flight[["promise"]])
          }
          resume <- function(...) {
            if (is.function(reuse_cached) && isTRUE(reuse_cached())) {
              return(TRUE)
            }
            acquire(
              id,
              async = TRUE,
              touch = touch,
              scopes = scopes,
              target = target,
              reuse_cached = reuse_cached
            )
          }
          return(promises::then(flight[["promise"]], resume, resume))
        }
      }
      connection_access_error("refresh_pending")
    }
    if (wait_only) {
      return(promises::promise_resolve(TRUE))
    }
    refresh(id, async = async, touch = touch, scopes = scopes, target = target)
  }

  list(refresh = refresh, acquire = acquire)
}


# 2 Apply the refresh to the retained grant ------------------------------------

#' Prepare the grant for storage after refresh
#'
#' An ordinary refresh replaces the primary token. A target refresh can update
#' the shared refresh credential while keeping a different primary access token.
#'
#' @param manager Connection manager holding the credential retirement history.
#' @param record Current connection record.
#' @param token Token returned by refresh.
#' @param target_request Requested target and scope limits, or NULL.
#' @param scopes Explicit scope request, if any.
#' @return Primary token, target bundle and ordinary authorization scopes to
#'   seal together.
#' @keywords internal
#' @noRd
prepare_refreshed_grant <- function(
  manager,
  record,
  token,
  target_request,
  scopes
) {
  client <- record[["client"]]
  targets <- record[["targets"]]
  if (
    !is.null(target_request) &&
      connection_credential_unusable(
        manager,
        connection_credential_keys(manager, client, token)
      )
  ) {
    err_token("Returned target credentials are retired")
  }
  if (!is.null(target_request)) {
    updated <- token_target_commit(
      client,
      record[["token"]],
      targets,
      token,
      target_request
    )
    token <- updated[["token"]]
    targets <- updated[["targets"]]
  }
  authorization_scopes <- if (is.null(targets)) {
    authorization_retained_scopes(
      client,
      token,
      scopes %||% record[["authorization_scopes"]]
    )
  } else {
    NULL
  }
  list(token = token, targets = targets, scopes = authorization_scopes)
}
