# 1 Pending logins and replacement transactions --------------------------------

#' Manage pending logins for one connection owner
#'
#' Keep launch and replacement queues local to the session. Verify the owner and
#' transaction again before committing credentials to the shared store.
#'
#' @param manager Manager containing registered clients and pending
#'   transactions.
#' @param ownership Owner and live checks for the current session.
#' @param read_record Read the current version of a retained connection.
#' @param disconnect End a local connection with optional revocation.
#' @param cleanup Credential cleanup methods for interrupted logins.
#' @return Login hooks, launch and replacement actions, and cancellation
#'   methods.
#' @keywords internal
#' @noRd
connection_manager_logins <- function(
  manager,
  ownership,
  read_record,
  disconnect,
  cleanup
) {
  state <- manager[["state"]]
  store <- manager[["store"]]
  owner <- ownership[["owner"]]
  subscription <- ownership[["subscription"]]
  guard <- ownership[["guard"]]
  client_for <- ownership[["client_for"]]
  check_client_fingerprint <- ownership[["check_client_fingerprint"]]

  launch_queue <- new.env(parent = emptyenv())
  reauthorization_queue <- new.env(parent = emptyenv())
  # Other sessions for this owner may disconnect while this session waits
  # for the browser. Discard its queued parameters before the next login.
  queued_generation <- subscription[["login_generation"]]()
  login_generation <- function() {
    current <- subscription[["login_generation"]]()
    if (!identical(queued_generation, current)) {
      for (queue in list(launch_queue, reauthorization_queue)) {
        rm(list = ls(queue, all.names = TRUE), envir = queue)
      }
      queued_generation <<- current
    }
    current
  }
  resume_launch <- function(id) {
    login_generation()
    verified <- guard(touch = TRUE)
    if (!is_valid_string(id) || !grepl("^[A-Za-z0-9_-]{32}$", id)) {
      err_input("Invalid SMART continuation")
    }
    smart_launch_prune(manager)
    entry <- state[["launches"]][[id]]
    if (is.null(entry)) {
      err_token("SMART launch is unavailable")
    }
    launch <- smart_launch_open(manager, entry, verified, id)
    if (!is.null(launch_queue[[launch[["client"]]]])) {
      err_token("A SMART launch is already pending")
    }
    # Atomic process-local take after owner and client checks. Another browser
    # or failed lookup cannot consume a valid launch belonging to its owner.
    rm(list = id, envir = state[["launches"]])
    launch_queue[[launch[["client"]]]] <- entry
    launch[["client"]]
  }

  prepare <- function(client_name, replacement_context = NULL) {
    login_generation()
    verified <- guard(touch = TRUE)
    client <- client_for(client_name)
    now <- as.numeric(Sys.time())
    for (id in ls(state[["pending"]], all.names = TRUE)) {
      if (state[["pending"]][[id]][["context"]][["expires_at"]] <= now) {
        connection_router_cancel(manager, id)
      }
    }
    queued <- reauthorization_queue[[client_name]]
    if (!is.null(queued)) {
      if (!is.null(replacement_context) && validate(queued)) {
        err_token("A replacement for this client is already pending")
      }
      rm(list = client_name, envir = reauthorization_queue)
      if (is.null(replacement_context)) {
        if (!validate(queued)) {
          err_token("Pending replacement is unavailable")
        }
        return(queued)
      }
    }
    if (length(state[["pending"]]) >= 1000L) {
      err_token("Pending connection capacity reached")
    }
    context <- replacement_context %||%
      connection_login_context(manager, client_name, client, verified)
    launch_entry <- NULL
    if (identical(client@smart[["launch"]], "ehr")) {
      launch_entry <- launch_queue[[client_name]]
      if (is.null(launch_entry)) {
        err_token("Start a fresh EHR launch to reconnect")
      }
      launch <- smart_launch_open(manager, launch_entry, verified)
      rm(list = client_name, envir = launch_queue)
      context[["smart"]] <- list(
        launch_id = launch[["id"]],
        fhir_base = launch[["fhir_base"]],
        launch_digest = state_policy_value_digest(launch[["launch"]])
      )
    }
    if (manager[["retention"]] == "browser") {
      state[["owners"]][["protect"]](
        verified,
        context[["transaction"]],
        context[["expires_at"]]
      )
    }
    state[["pending"]][[context[["transaction"]]]] <- list(
      context = context,
      initiating_owner = owner[["id"]],
      launch_entry = launch_entry
    )
    context
  }

  validate <- function(context) {
    if (
      is.null(ownership[["verify_owner"]]()) ||
        !is.list(context) ||
        !is_valid_string(context[["transaction"]])
    ) {
      return(FALSE)
    }
    pending <- state[["pending"]][[context[["transaction"]]]]
    if (
      is.null(pending) ||
        !identical(
          authorization_context_json(context),
          authorization_context_json(pending[["context"]])
        ) ||
        context[["expires_at"]] <= as.numeric(Sys.time())
    ) {
      return(FALSE)
    }
    if (
      manager[["retention"]] != "shiny" &&
        (!identical(context[["owner"]], owner[["id"]]) ||
          !identical(context[["generation"]], owner[["generation"]]))
    ) {
      return(FALSE)
    }
    client_name <- context[["client"]]
    client <- client_for(client_name, check = FALSE)
    identical(
      context[["fingerprint"]],
      check_client_fingerprint(client_name, client)
    )
  }

  cancel <- function(context) {
    if (
      is.list(context) &&
        is_valid_string(context[["transaction"]]) &&
        exists(context[["transaction"]], state[["pending"]], inherits = FALSE)
    ) {
      connection_router_cancel(manager, context[["transaction"]])
    }
    invisible(NULL)
  }

  accept <- function(token, context, authenticated_at) {
    if (!validate(context)) {
      err_token("Managed authorization owner is unavailable")
    }
    # Callback JSON preserves values but turns scope vectors into lists. The
    # exact context was verified above; recover its original server-side types.
    context <- state[["pending"]][[context[["transaction"]]]][["context"]]
    client <- client_for(context[["client"]], check = FALSE)
    grant <- prepare_connection_grant(manager, client, token, context)
    id <- grant[["id"]]
    targets <- grant[["targets"]]
    sealed <- connection_credentials_seal(
      token,
      owner[["id"]],
      id,
      client,
      manager[["keys"]][["credentials"]],
      authenticated_at,
      refresh_scope_narrowed = grant[["narrowed"]],
      targets = targets,
      authorization_scopes = grant[["scopes"]],
      checked_fingerprint = context[["fingerprint"]]
    )
    # Recheck live policy before committing the sealed credentials.
    if (!validate(context)) {
      err_token("Managed authorization owner is unavailable")
    }
    expiry <- as.numeric(Sys.time()) + manager[["retention_seconds"]]
    if (manager[["retention"]] != "account") {
      expiry <- min(expiry, owner[["expires_at"]])
    }
    # The store mutation does not yield. Cancel the ticket before attempting the
    # commit so a failed/uncertain backend result cannot be blindly imported again.
    if (manager[["retention"]] == "browser") {
      state[["owners"]][["retain"]](owner)
    }
    cancel(context)
    record <- store[["create"]](
      owner[["id"]],
      id,
      context[["transaction"]],
      context[["client"]],
      context[["fingerprint"]],
      sealed,
      expiry
    )
    if (is.null(record)) {
      err_token("Connection credentials could not be committed")
    }
    connection_credential_track(manager, record, token, targets)
    state[["authorization_metadata"]][[id]] <- list(
      scopes = grant[["scopes"]] %||% token@granted_scopes,
      extra_scopes = authorization_extra_scopes(client, token),
      scope_narrowed = grant[["narrowed"]],
      target_limits = targets[["limits"]],
      expires_at = record[["expires_at"]],
      replaces_connection_id = context[["replaces_connection_id"]]
    )
    ownership[["signal"]]()
    invisible(TRUE)
  }

  # Disconnecting the owner invalidates queued work in every session.
  cancel_owner_pending <- function() {
    subscription[["cancel_logins"]]()
    login_generation()
    for (id in ls(state[["launches"]], all.names = TRUE)) {
      if (identical(state[["launches"]][[id]][["owner"]], owner[["id"]])) {
        rm(list = id, envir = state[["launches"]])
      }
    }
    for (id in ls(state[["pending"]], all.names = TRUE)) {
      pending <- state[["pending"]][[id]]
      if (identical(pending[["initiating_owner"]], owner[["id"]])) {
        connection_router_cancel(manager, id)
      }
    }
  }

  reauthorize <- function(id) {
    login_generation()
    record <- read_record(id, touch = TRUE)
    id <- record[["stored"]][["id"]]
    client_name <- record[["stored"]][["client"]]
    if (identical(record[["client"]]@smart[["launch"]], "ehr")) {
      err_config("Start a fresh EHR launch to reconnect this authorization")
    }
    replacement <- connection_replacement_limits(
      record,
      state[["authorization_metadata"]][[id]]
    )
    # Serialization must succeed before ending the current authorization.
    # prepare() uses this same constructor when the module starts the login.
    client <- client_for(client_name)
    context <- connection_login_context(
      manager,
      client_name,
      client,
      guard(),
      replacement
    )
    preflight_reauthorization(
      record[["client"]],
      scopes = replacement[["scopes"]],
      target_limits = replacement[["target_limits"]],
      extra_scopes = replacement[["extra_scopes"]],
      context = context
    )
    # Hold both slots while waiting for the browser. The process-local store
    # releases its reservation on cancellation or immediately before create().
    prepare(client_name, context)
    committed <- FALSE
    on.exit(if (!committed) cancel(context), add = TRUE)
    if (is.function(store[["reserve"]])) {
      transaction <- context[["transaction"]]
      state[["pending"]][[transaction]][["release"]] <- store[["reserve"]](
        transaction,
        context[["expires_at"]]
      )
    }
    disconnect(id, revoke = FALSE)
    reauthorization_queue[[client_name]] <- context
    committed <- TRUE
    client_name
  }

  # Closing just this session releases only its own queued replacements.
  release_queues <- function() {
    for (queued in as.list(reauthorization_queue)) {
      cancel(queued)
    }
    rm(list = ls(launch_queue, all.names = TRUE), envir = launch_queue)
    rm(
      list = ls(reauthorization_queue, all.names = TRUE),
      envir = reauthorization_queue
    )
    invisible(NULL)
  }

  hooks <- function(client_name) {
    client_for(client_name)
    list(
      login_generation = login_generation,
      prepare = function() prepare(client_name),
      prepared = if (identical(manager[["callback_policy"]], "shared_routes")) {
        function(prepared, context) {
          if (
            !validate(context) || !identical(context[["client"]], client_name)
          ) {
            err_token("Managed authorization owner is unavailable")
          }
          connection_router_register(manager, client_name, context, prepared)
        }
      } else {
        NULL
      },
      parameters = function(context) {
        parameters <- if (length(context[["requested_scopes"]])) {
          list(requested_scopes = context[["requested_scopes"]])
        } else {
          list()
        }
        parameters[["target_limits"]] <- context[["target_limits"]]
        parameters[["accepted_extra_scopes"]] <- context[[
          "accepted_extra_scopes"
        ]]
        if (!identical(client_for(client_name)@smart[["launch"]], "ehr")) {
          return(parameters)
        }
        if (!validate(context)) {
          err_token("SMART launch owner is unavailable")
        }
        pending <- state[["pending"]][[context[["transaction"]]]]
        if (is.null(pending[["launch_entry"]])) {
          err_token("Start a fresh EHR launch to reconnect")
        }
        launch <- smart_launch_open(
          manager,
          pending[["launch_entry"]],
          guard(),
          context[["smart"]][["launch_id"]]
        )
        pending[["launch_entry"]] <- NULL
        state[["pending"]][[context[["transaction"]]]] <- pending
        c(parameters, list(launch = launch[["launch"]]))
      },
      validate = function(context) {
        is.list(context) &&
          identical(context[["client"]], client_name) &&
          validate(context)
      },
      accept = accept,
      cancel = cancel,
      begin_cleanup = function(context) {
        if (
          !validate(context) || !identical(context[["client"]], client_name)
        ) {
          err_token("Managed authorization owner is unavailable")
        }
        cleanup[["begin"]](client_name)
      },
      discard = function(token) cleanup[["discard"]](client_name, token)
    )
  }
  list(
    hooks = hooks,
    resume_launch = resume_launch,
    reauthorize = reauthorize,
    cancel_owner_pending = cancel_owner_pending,
    release_queues = release_queues
  )
}


# 2 Bind the owner and grant to a login ----------------------------------------

#' Build a managed login transaction
#'
#' Bind the login to the checked registration, owner and expiry. Check
#' serialization before queueing work or disconnecting a grant.
#'
#' @param manager Connection manager with locked client registrations.
#' @param client_name Name of the client in the manager.
#' @param client Registered client after its configuration check.
#' @param verified Verified owner and deadline.
#' @param replacement Replacement limits or NULL for a new grant.
#' @return The transaction context to validate when the login returns.
#' @keywords internal
#' @noRd
connection_login_context <- function(
  manager,
  client_name,
  client,
  verified,
  replacement = NULL
) {
  context <- list(
    version = 1L,
    manager = manager[["state"]][["id"]],
    transaction = random_urlsafe(32L),
    client = client_name,
    fingerprint = manager[["fingerprints"]][[client_name]],
    retention = manager[["retention"]],
    owner = if (manager[["retention"]] == "shiny") {
      "shiny"
    } else {
      verified[["id"]]
    },
    generation = if (manager[["retention"]] == "shiny") {
      "shiny"
    } else {
      verified[["generation"]]
    },
    expires_at = min(
      verified[["expires_at"]],
      as.numeric(Sys.time()) + client@state_payload_max_age
    )
  )
  if (!is.null(replacement)) {
    context[["requested_scopes"]] <- replacement[["scopes"]]
    context[["accepted_extra_scopes"]] <- replacement[["extra_scopes"]]
    context[["target_limits"]] <- replacement[["target_limits"]]
    context[["replaces_connection_id"]] <- replacement[["id"]]
  }
  authorization_context_json(context)
  context
}

#' Choose the scope limits for a replacement login
#'
#' Keep the limits established by a previous grant even when an uncertain
#' refresh left the connection without a live token.
#'
#' @param record The retained connection and its current token, if present.
#' @param metadata Last known authorization limits for this connection.
#' @return Connection ID and scope limits shared by preflight and the
#'   replacement login.
#' @keywords internal
#' @noRd
connection_replacement_limits <- function(record, metadata) {
  client <- record[["client"]]
  token <- record[["token"]]
  limits <- record[["targets"]][["limits"]] %||%
    metadata[["target_limits"]]
  limits <- token_target_reauthorization_limits(client, limits)
  scopes <- if (token_targets_configured(client)) {
    token_target_authorization_scopes(client, limits)
  } else if (!is.null(token)) {
    record[["authorization_scopes"]]
  } else {
    metadata[["scopes"]]
  }
  scopes <- authorization_replacement_scopes(client, scopes)
  extra_scopes <- authorization_extra_scope_limit(
    client,
    if (!is.null(token)) {
      authorization_extra_scopes(client, token)
    } else {
      metadata[["extra_scopes"]]
    },
    scopes
  )
  # Preserve an empty bound after narrowing, including an uncertain refresh.
  # A client that has never retained scope evidence keeps ordinary login.
  if (
    !length(extra_scopes) &&
      !isTRUE(metadata[["scope_narrowed"]])
  ) {
    extra_scopes <- NULL
  }
  list(
    id = record[["stored"]][["id"]],
    scopes = scopes,
    extra_scopes = extra_scopes,
    target_limits = limits
  )
}

#' Determine which permissions to retain for a new connection
#'
#' Check the grant against the replacement limits and the manager's retired
#' credentials. Compute the scope and target limits once for sealing and
#' storage.
#'
#' @param manager Manager tracking retired credentials.
#' @param client Registered client for this grant.
#' @param token Newly issued token.
#' @param context Verified server-side login context.
#' @return A fresh connection ID, target bundle, retained scopes and narrowing
#'   flag.
#' @keywords internal
#' @noRd
prepare_connection_grant <- function(manager, client, token, context) {
  narrowed <- !is.null(context[["requested_scopes"]]) ||
    !is.null(context[["accepted_extra_scopes"]])
  if (!token_targets_configured(client) && narrowed) {
    validate_refresh_scope_grant(
      client,
      token@granted_scopes,
      list(
        scopes = context[["requested_scopes"]],
        required_scopes = client@required_scopes,
        accepted_extra_scopes = context[["accepted_extra_scopes"]]
      )
    )
  }
  connection_credential_prune(manager)
  if (
    connection_credential_unusable(
      manager,
      connection_credential_keys(manager, client, token)
    )
  ) {
    err_token(
      "Authorization returned a credential already retired by this manager"
    )
  }
  id <- random_urlsafe(32L)
  targets <- token_target_bundle(client, token, context[["target_limits"]])
  authorization_scopes <- if (is.null(targets)) {
    authorization_retained_scopes(
      client,
      token,
      context[["requested_scopes"]] %||% effective_client_scopes(client)
    )
  } else {
    NULL
  }
  list(
    id = id,
    targets = targets,
    scopes = authorization_scopes,
    narrowed = narrowed
  )
}
