# 1 Disconnect and clean up credentials ----------------------------------------

#' Coordinate cleanup of retained credentials
#'
#' Track the removal decision for pending work and apply it when credentials
#' arrive. Deduplicate revocations across disconnected records.
#'
#' @param manager The connection manager.
#' @param owner The owner established for this session.
#' @param client_for Resolve a registered client with optional policy
#'   validation.
#' @return Functions to track outstanding work and dispose of removed
#'   credentials.
#' @keywords internal
#' @noRd
connection_manager_cleanup <- function(manager, owner, client_for) {
  state <- manager[["state"]]

  discard <- function(client_name, token) {
    connection_manager_revoke(
      manager,
      client_for(client_name, check = FALSE),
      token,
      as.numeric(Sys.time()) + 10
    )
    invisible(NULL)
  }
  # Keep removal intent with live work, including work started by another
  # controller for this owner. No credentials are retained in this registry.
  begin_cleanup <- function(client_name, connection = NULL) {
    if (length(state[["cleanup"]]) >= 2000L) {
      err_token("Too many pending connection operations")
    }
    key <- random_urlsafe(32)
    intent <- new.env(parent = emptyenv())
    intent[["owner"]] <- owner[["id"]]
    intent[["connection"]] <- connection
    intent[["revoke"]] <- TRUE
    intent[["removed"]] <- FALSE
    state[["cleanup"]][[key]] <- intent
    list(
      discard = function(token) {
        if (isTRUE(intent[["revoke"]])) {
          discard(client_name, token)
        }
        invisible(NULL)
      },
      finish = function() {
        if (exists(key, state[["cleanup"]], inherits = FALSE)) {
          rm(list = key, envir = state[["cleanup"]])
        }
        invisible(NULL)
      }
    )
  }
  mark_cleanup <- function(revoke, connection = NULL) {
    for (key in ls(state[["cleanup"]], all.names = TRUE)) {
      intent <- state[["cleanup"]][[key]]
      if (
        identical(intent[["owner"]], owner[["id"]]) &&
          !intent[["removed"]] &&
          (is.null(connection) || identical(intent[["connection"]], connection))
      ) {
        intent[["revoke"]] <- revoke
        intent[["removed"]] <- TRUE
      }
    }
    invisible(NULL)
  }

  cleanup_records <- function(
    previous,
    revoke,
    reason = "disconnect",
    batch = FALSE
  ) {
    # Local removal has already committed. Record it even when remote cleanup
    # cannot finish; never expose credentials, raw owner IDs or connection IDs.
    trace_id <- resolve_trace_id(NULL)
    owner_digest <- string_digest(owner[["id"]])
    if (batch) {
      on.exit(
        audit_event(
          "connections_disconnected",
          context = list(
            owner_digest = owner_digest,
            connection_count = sum(!vapply(previous, is.null, logical(1))),
            retention = manager[["retention"]],
            reason = reason,
            local_outcome = "disconnected",
            revoke_requested = revoke
          ),
          trace_id = trace_id
        ),
        add = TRUE
      )
    }
    deadline <- as.numeric(Sys.time()) + 10
    attempted <- new.env(parent = emptyenv())
    revoke_once <- function(
      client_name,
      token,
      kinds = c("refresh", "access")
    ) {
      client <- client_for(client_name, check = FALSE)
      result <- list(refresh = "not_attempted", access = "not_attempted")
      if (is.null(token)) {
        return(result)
      }
      keys <- connection_credential_keys(manager, client, token)
      keys <- lapply(kinds, function(kind) {
        paste0(client_name, ":", kind, ":", keys[[kind]] %||% "missing")
      })
      names(keys) <- kinds
      pending <- kinds[
        !vapply(keys, exists, logical(1), envir = attempted, inherits = FALSE)
      ]
      if (length(pending)) {
        response <- connection_manager_revoke(
          manager,
          client,
          token,
          deadline,
          kinds = pending
        )
        for (kind in pending) {
          attempted[[keys[[kind]]]] <- response[[kind]]
        }
      }
      # Reuse the outcome even after the deadline, so aliases do not turn an
      # accepted revocation into an incomplete result. Client contexts stay separate.
      for (kind in kinds) {
        result[[kind]] <- attempted[[keys[[kind]]]]
      }
      result
    }
    lapply(previous, function(record) {
      remote <- "not_requested"
      if (!is.null(record)) {
        if (
          exists(
            record[["id"]],
            state[["authorization_metadata"]],
            inherits = FALSE
          )
        ) {
          rm(list = record[["id"]], envir = state[["authorization_metadata"]])
        }
        on.exit(
          audit_event(
            "connection_disconnected",
            context = list(
              owner_digest = owner_digest,
              connection_id_digest = string_digest(record[["id"]]),
              retention = manager[["retention"]],
              reason = reason,
              local_outcome = "disconnected",
              revoke_requested = revoke,
              remote_refresh_outcome = if (is.list(remote)) {
                remote[["refresh"]]
              } else {
                remote
              },
              remote_access_outcome = if (is.list(remote)) {
                remote[["access"]]
              } else {
                remote
              }
            ),
            trace_id = trace_id
          ),
          add = TRUE
        )
      }
      if (revoke && !is.null(record)) {
        remote <- list(refresh = "not_attempted", access = "not_attempted")
        opened <- tryCatch(
          connection_credentials_open(
            record[["sealed"]],
            owner[["id"]],
            record[["id"]],
            client_for(record[["client"]]),
            manager[["keys"]][["credentials"]]
          ),
          error = function(...) NULL
        )
        remote <- revoke_once(
          record[["client"]],
          opened[["token"]]
        )
        for (entry in opened[["targets"]][["tokens"]]) {
          target_remote <- revoke_once(
            record[["client"]],
            entry,
            kinds = "access"
          )
          remote[["access"]] <- connection_revocation_outcome(c(
            remote[["access"]],
            target_remote[["access"]]
          ))
        }
      }
      list(local = "disconnected", remote = remote)
    })
  }

  list(
    discard = discard,
    begin = begin_cleanup,
    mark = mark_cleanup,
    records = cleanup_records
  )
}
