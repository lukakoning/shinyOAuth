# 1 Read and poll retained records ---------------------------------------------

#' Read and poll retained connections
#'
#' Check the owner before reading. Reuse fingerprints across a batch and keep
#' poll summaries separate from decrypted tokens.
#'
#' @param manager The connection manager.
#' @param owner The owner established for this session.
#' @param guard Verify session ownership and optionally touch the owner.
#' @param client_for Resolve a registered client with optional policy
#'   validation.
#' @return Functions to read a connection, list records and poll summaries.
#' @keywords internal
#' @noRd
connection_manager_records <- function(manager, owner, guard, client_for) {
  state <- manager[["state"]]
  store <- manager[["store"]]
  next_refresh <- state[["next_refresh"]]

  decode <- function(record, checked_fingerprint = NULL) {
    client <- client_for(record[["client"]], check = FALSE)
    result <- list(
      client = client,
      token = NULL,
      status = record[["status"]],
      stored = record
    )
    result[["replaces_connection_id"]] <- state[[
      "authorization_metadata"
    ]][[record[["id"]]]][["replaces_connection_id"]]
    if (!identical(record[["status"]], "active")) {
      return(result)
    }
    value <- tryCatch(
      {
        connection_credentials_open(
          record[["sealed"]],
          owner[["id"]],
          record[["id"]],
          client,
          manager[["keys"]][["credentials"]],
          expected_fingerprint = manager[["fingerprints"]][[record[[
            "client"
          ]]]],
          checked_fingerprint = checked_fingerprint %||%
            connection_client_fingerprint(client)
        )
      },
      error = function(...) NULL
    )
    if (is.null(value)) {
      result[["status"]] <- "unavailable"
    } else {
      keys <- connection_credential_keys(manager, client, value[["token"]])
      if (connection_credential_unusable(manager, keys)) {
        connection_credential_retire(
          manager,
          connection_credential_retired(manager, keys)
        )
        result[["status"]] <- "uncertain"
        result[["stored"]] <- store[["read"]](owner[["id"]], record[["id"]])
        return(result)
      }
      if (!is.null(value[["targets"]])) {
        value[["targets"]][["tokens"]] <- Filter(
          function(entry) {
            !connection_credential_unusable(
              manager,
              connection_credential_keys(manager, client, entry)
            )
          },
          value[["targets"]][["tokens"]]
        )
      }
      connection_credential_track(
        manager,
        record,
        value[["token"]],
        value[["targets"]]
      )
      result[["token"]] <- value[["token"]]
      result[["targets"]] <- value[["targets"]]
      result[["authorization_scopes"]] <- value[["authorization_scopes"]]
      result[["authenticated_at"]] <- value[["authenticated_at"]]
      result[["refresh_scope_narrowed"]] <- value[["refresh_scope_narrowed"]]
      # Reconstruct replacement policy from authenticated storage before a
      # refresh can make the credential unavailable (including after restart).
      metadata <- state[["authorization_metadata"]][[record[["id"]]]] %||%
        list()
      metadata[["scopes"]] <- value[["authorization_scopes"]]
      metadata[["scope_narrowed"]] <- value[["refresh_scope_narrowed"]]
      metadata[["extra_scopes"]] <- authorization_extra_scopes(
        client,
        value[["token"]]
      )
      metadata[["target_limits"]] <- value[["targets"]][["limits"]]
      metadata[["expires_at"]] <- record[["expires_at"]]
      state[["authorization_metadata"]][[record[["id"]]]] <- metadata
    }
    result
  }
  prune_records <- function() {
    now <- as.numeric(Sys.time())
    for (name in c("authorization_metadata", "lifecycle_metadata")) {
      entries <- state[[name]]
      for (key in ls(entries, all.names = TRUE)) {
        if (entries[[key]][["expires_at"]] <= now) {
          rm(list = key, envir = entries)
        }
      }
    }
    connection_credential_prune(manager)
  }
  read <- function(id, touch = FALSE) {
    guard(touch)
    prune_records()
    record <- store[["read"]](owner[["id"]], id)
    if (is.null(record)) {
      err_token("Connection is unavailable")
    }
    decode(record)
  }
  # Selection only needs the owner-scoped IDs and status. Access to an
  # individual connection always goes through read() and full validation.
  owner_rows <- function() {
    guard()
    prune_records()
    store[["list"]](owner[["id"]])
  }
  records <- function() {
    rows <- owner_rows()
    fingerprints <- batch_fingerprints(rows)
    lapply(rows, function(row) {
      record <- store[["read"]](owner[["id"]], row[["id"]])
      if (is.null(record)) {
        err_token("Connection is unavailable")
      }
      decode(record, fingerprints[[row[["client"]]]])
    })
  }
  # A batch is synchronous and cannot yield. Recheck current client policy once
  # per client here; individual credential/request/refresh reads still recheck it.
  batch_fingerprints <- function(rows) {
    clients <- unique(vapply(rows, function(row) row[["client"]], character(1)))
    stats::setNames(
      lapply(clients, function(name) {
        tryCatch(
          connection_client_fingerprint(client_for(name, check = FALSE)),
          error = function(...) NA_character_
        )
      }),
      clients
    )
  }

  poll <- function() {
    rows <- owner_rows()
    fingerprints <- batch_fingerprints(rows)
    key_id <- raw_to_hex_lower(openssl::sha256(connection_credential_key(
      manager[["keys"]][["credentials"]]
    )))
    cache <- state[["lifecycle_metadata"]]
    retained <- vapply(rows, function(row) row[["id"]], character(1))
    cached_ids <- ls(cache, all.names = TRUE)
    owned <- vapply(
      cached_ids,
      function(id) {
        identical(cache[[id]][["owner"]], owner[["id"]])
      },
      logical(1)
    )
    removed <- setdiff(cached_ids[owned], retained)
    if (length(removed)) {
      rm(list = removed, envir = cache)
    }
    Filter(
      Negate(is.null),
      lapply(rows, function(row) {
        id <- row[["id"]]
        fingerprint <- fingerprints[[row[["client"]]]]
        cached <- cache[[id]]
        now <- as.numeric(Sys.time())
        if (
          !is.null(cached) &&
            identical(cached[["owner"]], owner[["id"]]) &&
            identical(cached[["row"]], row) &&
            identical(cached[["fingerprint"]], fingerprint) &&
            identical(cached[["key_id"]], key_id) &&
            now < cached[["deadline"]] &&
            !connection_credential_unusable(manager, cached[["keys"]]) &&
            !any(vapply(
              cached[["secondary"]],
              function(key) {
                connection_credential_unusable(manager, list(access = key))
              },
              logical(1)
            ))
        ) {
          return(connection_paced_summary(cached, client_for, next_refresh))
        }
        stored <- store[["read"]](owner[["id"]], id)
        if (is.null(stored)) {
          return(NULL)
        }
        record <- decode(stored, fingerprint)
        token <- record[["token"]]
        expiry <- if (is.null(token)) NA_real_ else token@expires_at
        deadlines <- c(
          expiry,
          vapply(
            record[["targets"]][["tokens"]],
            function(token) {
              token@expires_at
            },
            numeric(1)
          )
        )
        deadlines <- deadlines[!is.na(deadlines) & deadlines > now]
        # Polling and the UI use the same validated view. Only the reactive
        # reader schedules invalidation when an access token expires.
        display <- connection_record_summary(record, id, observe_expiry = FALSE)
        summary <- list(
          display = display,
          stored = row,
          status = record[["status"]],
          lifecycle_status = display[["status"]],
          refresh_at = expiry,
          refreshable = !is.null(token) && is_valid_string(token@refresh_token)
        )
        tracked <- state[["credential_records"]][[id]]
        # Retain only redacted metadata and keyed digests across sessions.
        # Credentials and decrypted envelopes must stay out of this cache.
        cache[[id]] <- list(
          owner = owner[["id"]],
          expires_at = row[["expires_at"]],
          row = row,
          fingerprint = fingerprint,
          key_id = key_id,
          deadline = min(c(Inf, deadlines)),
          summary = summary,
          keys = if (is.null(token)) NULL else tracked[["keys"]],
          secondary = if (is.null(token)) {
            character()
          } else {
            tracked[["secondary_access"]]
          }
        )
        connection_paced_summary(cache[[id]], client_for, next_refresh)
      })
    )
  }

  list(read = read, rows = owner_rows, records = records, poll = poll)
}

#' Apply current shared refresh deadlines to a cached lifecycle summary
#'
#' Cooldowns can change without changes to the record itself.
#' @param entry Cached record with credential digests.
#' @param client_for Resolve the client for a cached record.
#' @param next_refresh Shared deadlines for each credential and target.
#' @return Lifecycle summary with the earliest permitted automatic refresh.
#' @keywords internal
#' @noRd
connection_paced_summary <- function(entry, client_for, next_refresh) {
  summary <- entry[["summary"]]
  credential <- entry[["keys"]][["refresh"]]
  if (is_valid_string(credential)) {
    target <- token_target_name(client_for(
      summary[["stored"]][["client"]],
      check = FALSE
    ))
    key <- paste0(credential, if (!is.null(target)) paste0(":", target))
    summary[["refresh_not_before"]] <- max(
      next_refresh[[key]] %||% 0,
      next_refresh[[paste0("retry-after:", credential)]] %||% 0
    )
  }
  summary
}
