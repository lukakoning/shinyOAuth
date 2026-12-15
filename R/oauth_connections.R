#' Manage several OAuth connections in one Shiny app
#'
#' Let users connect several services or accounts in one Shiny app. Create the
#' manager outside `server()` with named clients from [oauth_client()] or
#' [smart_client()], then use [oauth_connections_ui()] and
#' [oauth_connections_server()] to display and use their saved connections.
#'
#' By default, connections last for one Shiny session. Optional browser or local
#' account retention can restore them after navigation. See
#' `vignette("multiple-authorizations", package = "shinyOAuth")`
#' ([online guide](https://lukakoning.github.io/shinyOAuth/articles/multiple-authorizations.html))
#' for a complete example.
#'
#' @param clients Non-empty named list of [OAuthClient] objects, at most 64.
#'   `resource_bases` is required only for connection `$request()` calls; clients
#'   used solely to supply tokens to an SDK can omit it. Names select local
#'   configurations (for example `hospital_a`), independently of OAuth `client_id`:
#'   a letter followed by letters, digits, `_` or `-`, at most 64 characters.
#' @param app_origin Public application origin, including a non-default port.
#'   HTTPS is required for retained owners, except an explicit browser-owner
#'   HTTP loopback exception. Session-only development also permits loopback HTTP.
#' @param callback_policy `"distinct_routes"` (default) gives each client its own
#'   registered callback route. With several clients, configure every client with
#'   `authorization_server_mode = "multi_redirect_uri"` and the complete set of
#'   routes in `authorization_server_redirect_uris`. Every client's declared set
#'   must include all manager callback routes; additional application routes are
#'   permitted. Routes are compared by canonical origin and path.
#'   `"issuer"` allows shared routes for distinct authorization-server issuers.
#'   `"shared_routes"` additionally supports several clients or registrations at
#'   one issuer through a protected pending-state index. Both opt-in policies
#'   require explicit `authorization_server_mode = "multi_issuer"` clients, with
#'   RFC 9207 issuer responses or signed JARM. Encrypted JARM requires
#'   distinct routes. Routing never substitutes for callback authentication.
#' @param retention `"shiny"` (default) discards connections at Shiny session end.
#'   `"browser"` restores the browser owner's connections after navigation;
#'   `"account"` uses a trusted local application login.
#' @param store A store from [oauth_connection_store_memory()]. Required for
#'   retained modes; session-only mode creates a memory store by default. Only
#'   the supplied memory store in one R process is supported.
#' @param owner_policy [oauth_browser_owner()] or [oauth_account_owner()] matching the
#'   retained mode. Must be `NULL` for session-only retention.
#' @param keys Named list with `credentials` and `owner`, each a deployment-held
#'   raw vector of 32 bytes. Required for retained modes. Session-only mode creates
#'   ephemeral keys if omitted. Keys are held by the manager, separately from
#'   the ciphertext-only connection store.
#' @param retention_seconds Maximum lifetime of each stored grant, in seconds.
#'   Positive and finite, no larger than the store's `max_age`. Refresh never
#'   resets it. Browser retention is also capped by the owner's absolute expiry.
#' @return An `OAuthConnections` server-side configuration object. Printing shows
#'   only the retention mode and client count. It holds client configuration
#'   and deployment keys for the UI and server modules.
#' @details
#' The manager's named clients select the configuration for each login.
#' Connections are separate local records, but the provider may reuse one grant;
#' revoking a connection can therefore affect other tokens from that grant.
#'
#' @section Advanced deployment and shared credentials:
#' Refreshes using one shared credential are coordinated. Rotation or an
#' uncertain refresh can require other connections sharing that credential to
#' reconnect; one connection's response never replaces another's identity or
#' permissions. Revocation can also affect related provider grants.
#'
#' A manager is bound to one UI/server module ID and one public origin.
#' The memory store and owner registries
#' survive Shiny sessions, not R restarts. Copies in another R process are rejected.
#'
#' In session-only mode, a pending authorization survives navigation through the
#' existing single-use OAuth state and browser binding, while existing grants are
#' discarded with the old Shiny session. Browser/account mode additionally binds
#' authorization to the initiating local owner and its session generation.
#'
#' The manager supports generic OAuth clients and the SMART discovery, scope and
#' launch policies configured by [smart_client()].
#' @seealso [oauth_connections_ui()], [oauth_connections_server()]
#' @example inst/examples/oauth_connections.R
#' @export
oauth_connections <- function(
  clients,
  app_origin,
  retention = c("shiny", "browser", "account"),
  retention_seconds = 28800,
  owner_policy = NULL,
  store = NULL,
  keys = NULL,
  callback_policy = "distinct_routes"
) {
  owner <- owner_policy
  retention <- match.arg(retention)
  if (
    !is_valid_string(callback_policy) ||
      !callback_policy %in% c("distinct_routes", "issuer", "shared_routes")
  ) {
    err_config(
      "callback_policy must be distinct_routes, issuer or shared_routes"
    )
  }
  if (
    !is.list(clients) ||
      !length(clients) ||
      length(clients) > 64L ||
      is.null(names(clients)) ||
      anyNA(names(clients)) ||
      anyDuplicated(names(clients)) ||
      !all(grepl("^[A-Za-z][A-Za-z0-9_-]{0,63}$", names(clients))) ||
      !all(vapply(clients, S7::S7_inherits, logical(1), OAuthClient))
  ) {
    err_config("clients must be a named list of OAuthClient configurations")
  }
  if (retention == "shiny") {
    if (!is.null(owner)) {
      err_config("Session-only retention does not use an owner policy")
    }
    origin_policy <- list(allow_http_loopback = TRUE)
    store <- store %||% oauth_connection_store_memory()
    keys <- keys %||%
      list(
        credentials = openssl::rand_bytes(32L),
        owner = openssl::rand_bytes(32L)
      )
  } else {
    if (
      !inherits(owner, "OAuthOwnerPolicy") ||
        !identical(owner[["mode"]], retention)
    ) {
      err_config("Retained connections require the matching local owner policy")
    }
    origin_policy <- owner
  }
  app_origin <- connection_owner_origin(app_origin, origin_policy)
  if (
    !inherits(store, "OAuthConnectionStore") ||
      !identical(store[["scope"]], "process") ||
      !identical(store[["version"]], 1L)
  ) {
    err_config("A process-local connection store is required")
  }
  connection_owner_timeouts(retention_seconds, retention_seconds)
  if (retention_seconds > store[["max_age"]]) {
    err_config("Retention exceeds the store's maximum age")
  }
  if (
    !is.list(keys) ||
      !setequal(names(keys), c("credentials", "owner")) ||
      anyDuplicated(names(keys)) ||
      !all(vapply(
        keys,
        function(key) {
          is.raw(key) && length(key) == 32L
        },
        logical(1)
      ))
  ) {
    err_config(
      "Connection keys must contain 32-byte credentials and owner keys"
    )
  }
  fingerprints <- vapply(
    clients,
    connection_client_fingerprint,
    character(1),
    full_validation = TRUE
  )
  routes <- lapply(clients, function(client) {
    if (
      !token_targets_configured(client) &&
        !authorization_scopes_bounded(
          effective_client_scopes(client, warn = FALSE),
          client
        )
    ) {
      err_config(
        "Requested scopes exceed the managed authorization scope limit"
      )
    }
    if (
      identical(callback_policy, "distinct_routes") &&
        length(clients) > 1L &&
        !identical(client@authorization_server_mode, "multi_redirect_uri")
    ) {
      err_config("Multiple clients require multi_redirect_uri clients")
    }
    if (
      callback_policy != "distinct_routes" &&
        !identical(client@authorization_server_mode, "multi_issuer")
    ) {
      err_config(
        "Issuer-based callback policies require explicit multi_issuer clients"
      )
    }
    if (!connection_manager_same_origin(client@redirect_uri, app_origin)) {
      err_config("Every callback must use the configured application origin")
    }
    oauth_callback_route(client@redirect_uri)
  })
  if (identical(callback_policy, "distinct_routes")) {
    route_key <- function(route) {
      as.character(jsonlite::toJSON(route, auto_unbox = TRUE))
    }
    route_keys <- vapply(routes, route_key, character(1))
    if (anyDuplicated(route_keys)) {
      err_config("Each client requires a distinct callback route")
    }
    if (length(clients) > 1L) {
      for (client in clients) {
        declared <- vapply(
          lapply(
            client@authorization_server_redirect_uris,
            oauth_callback_route
          ),
          route_key,
          character(1)
        )
        if (!all(route_keys %in% declared)) {
          err_config(paste0(
            "Every client must include all manager callback routes in ",
            "authorization_server_redirect_uris"
          ))
        }
      }
    }
  }
  if (callback_policy != "distinct_routes") {
    oauth_callback_registry(
      clients,
      allow_shared_issuer = identical(callback_policy, "shared_routes"),
      allow_shared_encrypted = FALSE,
      mark_ui = FALSE
    )
  }
  state <- new.env(parent = emptyenv())
  state[["id"]] <- NULL
  state[["ui_bound"]] <- FALSE
  state[["owners"]] <- NULL
  state[["pending"]] <- new.env(parent = emptyenv())
  state[["routes"]] <- new.env(parent = emptyenv())
  state[["launches"]] <- new.env(parent = emptyenv())
  state[["next_refresh"]] <- new.env(parent = emptyenv())
  state[["signals"]] <- new.env(parent = emptyenv())
  state[["cleanup"]] <- new.env(parent = emptyenv())
  state[["credential_records"]] <- new.env(parent = emptyenv())
  state[["credential_retirements"]] <- new.env(parent = emptyenv())
  state[["credential_flights"]] <- new.env(parent = emptyenv())
  state[["authorization_metadata"]] <- new.env(parent = emptyenv())
  state[["lifecycle_metadata"]] <- new.env(parent = emptyenv())
  manager <- new.env(parent = emptyenv())
  for (name in c(
    "clients",
    "app_origin",
    "callback_policy",
    "retention",
    "store",
    "owner",
    "keys",
    "retention_seconds"
  )) {
    manager[[name]] <- get(name)
  }
  manager[["process"]] <- Sys.getpid()
  manager[["fingerprints"]] <- fingerprints
  manager[["state"]] <- state
  class(manager) <- "OAuthConnections"
  lockEnvironment(manager, bindings = TRUE)
  manager
}

#' @rdname oauth_connections
#' @param x A connection manager to print.
#' @param ... Unused print arguments.
#' @export
print.OAuthConnections <- function(x, ...) {
  cat(
    "<OAuthConnections: ",
    length(x[["clients"]]),
    " client(s); ",
    x[["retention"]],
    " retention; credentials redacted>\n",
    sep = ""
  )
  invisible(x)
}

connection_manager_check <- function(manager) {
  if (
    !inherits(manager, "OAuthConnections") ||
      !is.environment(manager) ||
      !identical(manager[["process"]], Sys.getpid())
  ) {
    err_config(
      "The connection manager is available only in its original R process"
    )
  }
  invisible(NULL)
}

connection_manager_same_origin <- function(uri, origin) {
  tryCatch(
    identical(
      resource_binding_components(uri)[c("scheme", "host", "port")],
      resource_binding_components(origin)[c("scheme", "host", "port")]
    ),
    error = function(...) FALSE
  )
}

connection_manager_bind <- function(manager, id) {
  connection_manager_check(manager)
  connection_owner_namespace(id)
  state <- manager[["state"]]
  if (!is.null(state[["id"]])) {
    if (!identical(state[["id"]], id)) {
      err_config("A manager can use only one module namespace")
    }
    return(invisible(NULL))
  }
  owners <- switch(
    manager[["retention"]],
    browser = connection_browser_sessions(
      manager[["owner"]],
      manager[["app_origin"]],
      id,
      manager[["keys"]][["owner"]],
      max_entries = manager[["owner"]][["max_entries"]] %||% 1000L
    ),
    account = connection_account_sessions(
      manager[["owner"]],
      manager[["app_origin"]],
      id,
      manager[["keys"]][["owner"]],
      max_entries = manager[["owner"]][["max_entries"]] %||% 1000L
    ),
    shiny = NULL
  )
  state[["id"]] <- id
  state[["owners"]] <- owners
  invisible(NULL)
}

connection_manager_subscribe <- function(manager, owner) {
  signals <- manager[["state"]][["signals"]]
  entry <- signals[[owner]]
  if (is.null(entry)) {
    entry <- new.env(parent = emptyenv())
    # This owner notification is shared across sessions. It must outlive the
    # module that first subscribes; the last subscriber releases it below.
    entry[["signal"]] <- shiny::withReactiveDomain(NULL, shiny::reactiveVal(0))
    entry[["subscribers"]] <- 0L
    entry[["login_generation"]] <- 0
    signals[[owner]] <- entry
  }
  entry[["subscribers"]] <- entry[["subscribers"]] + 1L
  subscribed <- TRUE
  list(
    changed = entry[["signal"]],
    login_generation = function() entry[["login_generation"]],
    cancel_logins = function() {
      entry[["login_generation"]] <- entry[["login_generation"]] + 1
    },
    release = function() {
      if (subscribed) {
        subscribed <<- FALSE
        entry[["subscribers"]] <- entry[["subscribers"]] - 1L
        if (entry[["subscribers"]] == 0L) rm(list = owner, envir = signals)
      }
      invisible(NULL)
    }
  )
}

connection_manager_signal <- function(manager, owner) {
  # Look up the current subscription at notification time. A retained refresh
  # can finish after its initiating session ends and a new session subscribes.
  entry <- manager[["state"]][["signals"]][[owner]]
  if (!is.null(entry)) {
    signal <- entry[["signal"]]
    signal(shiny::isolate(signal()) + 1)
  }
  invisible(NULL)
}

# At most ten seconds for a batch, with a single attempt per credential. Report
# remote acceptance separately: a successful revocation response does not prove
# that the provider previously recognized the token (RFC 7009 section 2.2).
connection_manager_revoke <- function(
  manager,
  client,
  token,
  deadline,
  kinds = c("refresh", "access")
) {
  if (is.null(token)) {
    return(list(refresh = "not_attempted", access = "not_attempted"))
  }
  unchanged <- tryCatch(
    {
      index <- which(vapply(
        manager[["clients"]],
        identical,
        logical(1),
        client
      ))
      if (
        !length(index) ||
          !identical(
            connection_client_fingerprint(client),
            unname(manager[["fingerprints"]][[index[[1L]]]])
          )
      ) {
        err_token("Connection client configuration changed")
      }
      TRUE
    },
    error = function(...) FALSE
  )
  if (!unchanged) {
    return(list(refresh = "not_attempted", access = "not_attempted"))
  }
  result <- lapply(c("refresh", "access"), function(which) {
    if (!which %in% kinds) {
      return("not_attempted")
    }
    if (deadline - as.numeric(Sys.time()) < 0.001) {
      return("not_attempted")
    }
    keys <- connection_credential_keys(manager, client, token)
    release <- tryCatch(
      connection_credential_reserve(manager, keys[which]),
      error = function(...) NULL
    )
    if (is.null(release)) {
      return("not_attempted")
    }
    on.exit(release(), add = TRUE)
    settings <- capture_async_options()
    # Reservation and option capture consume the same logout budget. A timeout
    # below one millisecond would select the HTTP helper's default instead.
    remaining <- deadline - as.numeric(Sys.time())
    if (remaining < 0.001) {
      return("not_attempted")
    }
    settings[["shinyOAuth.timeout"]] <- min(2, remaining)
    settings[["shinyOAuth.retry_max_tries"]] <- 1L
    tryCatch(
      with_async_options(
        settings,
        {
          response <- revoke_token(client, token, token_kind = which)
          if (isTRUE(response[["revoked"]])) {
            connection_credential_retire(manager, keys[which])
            "accepted"
          } else if (identical(response[["supported"]], FALSE)) {
            "unsupported"
          } else if (identical(response[["status"]], "missing_token")) {
            "missing"
          } else {
            "failed"
          }
        }
      ),
      error = function(...) "failed"
    )
  })
  stats::setNames(result, c("refresh", "access"))
}

# Missing credentials need no remote cleanup. All other incomplete outcomes
# take precedence over acceptance, including an exhausted batch deadline.
connection_revocation_outcome <- function(outcomes) {
  severity <- c("failed", "not_attempted", "unsupported", "accepted", "missing")
  severity[severity %in% outcomes][[1L]]
}

#' Coordinate retained connections for the current session
#'
#' Bind reads, login, refresh and credential cleanup to the same owner. End the
#' subscription when Shiny closes the session.
#'
#' @param manager Connection manager configured for the application.
#' @param session Shiny session for the connection module.
#' @param refresh_lead_seconds Lead time for proactive refreshes.
#' @return Operations for the connection module and its login hooks.
#' @keywords internal
#' @noRd
connection_manager_controller <- function(
  manager,
  session,
  refresh_lead_seconds = 60
) {
  connection_manager_check(manager)
  root <- connection_session_root(session)
  ownership <- connection_manager_session(manager, root)
  owner <- ownership[["owner"]]
  subscription <- ownership[["subscription"]]
  state <- manager[["state"]]
  store <- manager[["store"]]
  ended <- FALSE
  signal <- ownership[["signal"]]
  guard <- ownership[["guard"]]
  client_for <- ownership[["client_for"]]

  access <- connection_manager_records(manager, owner, guard, client_for)
  cleanup <- connection_manager_cleanup(manager, owner, client_for)
  renewal <- connection_manager_refresh(
    manager,
    owner,
    refresh_lead_seconds,
    access[["read"]],
    ownership[["verify_owner"]],
    ownership[["check_client_fingerprint"]],
    cleanup[["begin"]],
    signal
  )

  disconnect <- function(id, revoke = TRUE) {
    connection_manager_flag(revoke, "revoke")
    record <- access[["read"]](id, touch = TRUE)[["stored"]]
    id <- record[["id"]]
    changed <- store[["disconnect"]](owner[["id"]], id, record[["revision"]])
    if (is.null(changed)) {
      err_token("Connection changed before disconnect")
    }
    cleanup[["mark"]](revoke, id)
    signal()
    cleanup[["records"]](list(changed[["previous"]]), revoke)[[1L]]
  }

  logins <- connection_manager_logins(
    manager,
    ownership,
    access[["read"]],
    disconnect,
    cleanup
  )

  disconnect_all <- function(revoke = TRUE) {
    connection_manager_flag(revoke, "revoke")
    guard(touch = TRUE)
    cleanup[["mark"]](revoke)
    logins[["cancel_owner_pending"]]()
    previous <- store[["disconnect_owner"]](owner[["id"]])
    signal()
    cleanup[["records"]](
      previous,
      revoke,
      reason = "disconnect_all",
      batch = TRUE
    )
  }

  logout <- function(revoke = TRUE) {
    connection_manager_flag(revoke, "revoke")
    guard()
    cleanup[["mark"]](revoke)
    ownership[["deactivate"]]()
    if (manager[["retention"]] != "shiny") {
      state[["owners"]][["revoke"]](owner)
    }
    logins[["cancel_owner_pending"]]()
    previous <- store[["disconnect_owner"]](owner[["id"]])
    signal()
    cleanup[["records"]](previous, revoke, reason = "logout", batch = TRUE)
  }

  end <- function() {
    if (ended) {
      return(invisible(NULL))
    }
    ended <<- TRUE
    ownership[["deactivate"]]()
    on.exit(subscription[["release"]](), add = TRUE)
    logins[["release_queues"]]()
    if (manager[["retention"]] == "shiny") {
      cleanup[["mark"]](FALSE)
      previous <- store[["disconnect_owner"]](owner[["id"]])
      signal()
      cleanup[["records"]](
        previous,
        FALSE,
        reason = "session_end",
        batch = TRUE
      )
    }
    invisible(NULL)
  }
  root[["onSessionEnded"]](end)
  list(
    changed = subscription[["changed"]],
    guard = guard,
    read = access[["read"]],
    rows = access[["rows"]],
    records = access[["records"]],
    poll = access[["poll"]],
    hooks = logins[["hooks"]],
    resume_launch = logins[["resume_launch"]],
    refresh = renewal[["refresh"]],
    acquire = renewal[["acquire"]],
    reauthorize = logins[["reauthorize"]],
    disconnect = disconnect,
    disconnect_all = disconnect_all,
    logout = logout,
    end = end
  )
}

connection_manager_flag <- function(value, name) {
  if (!is.logical(value) || length(value) != 1L || is.na(value)) {
    err_input(paste0(name, " must be TRUE or FALSE"))
  }
}
