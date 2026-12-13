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

connection_manager_controller <- function(
  manager,
  session,
  refresh_lead_seconds = 60
) {
  connection_manager_check(manager)
  root <- connection_session_root(session)
  if (
    is.null(root) ||
      isTRUE(root[["isClosed"]]()) ||
      !identical(
        root,
        connection_session_root(shiny::getDefaultReactiveDomain())
      )
  ) {
    err_config("Create managed connections inside their owning Shiny session")
  }
  origin <- root[["request"]][["HTTP_ORIGIN"]]
  if (
    !is_valid_string(origin) ||
      !connection_manager_same_origin(origin, manager[["app_origin"]]) ||
      !identical(resource_binding_components(origin)[["path"]], "/") ||
      grepl("[?#]", origin)
  ) {
    err_config("Connection sessions require the configured application Origin")
  }
  state <- manager[["state"]]
  if (is.null(state[["id"]])) {
    err_config("Bind the manager's UI and server namespace first")
  }
  at <- as.numeric(Sys.time())
  owner <- switch(
    manager[["retention"]],
    browser = state[["owners"]][["resolve"]](connection_owner_cookie_read(
      root[["request"]],
      state[["owners"]][["cookie_name"]]
    )),
    account = state[["owners"]][["establish"]](root),
    shiny = list(
      id = random_urlsafe(32L),
      generation = random_urlsafe(32L),
      created_at = at,
      expires_at = at + manager[["retention_seconds"]]
    )
  )
  if (is.null(owner)) {
    err_config("No active local owner; return through the connection UI")
  }
  active <- TRUE
  ended <- FALSE
  store <- manager[["store"]]
  subscription <- connection_manager_subscribe(manager, owner[["id"]])
  signal <- function() connection_manager_signal(manager, owner[["id"]])
  verify_owner <- function(require_session = TRUE, touch = FALSE) {
    connection_manager_check(manager)
    if (
      require_session &&
        (!active ||
          isTRUE(root[["isClosed"]]()) ||
          !identical(
            root,
            connection_session_root(shiny::getDefaultReactiveDomain())
          ))
    ) {
      return(NULL)
    }
    switch(
      manager[["retention"]],
      browser = state[["owners"]][["validate"]](owner, touch),
      account = state[["owners"]][["validate"]](owner, root, touch),
      shiny = if (
        active &&
          !isTRUE(root[["isClosed"]]()) &&
          as.numeric(Sys.time()) < owner[["expires_at"]]
      ) {
        owner
      } else {
        NULL
      }
    )
  }
  guard <- function(touch = FALSE) {
    verified <- verify_owner(touch = touch)
    if (is.null(verified)) {
      err_token("Connection owner is unavailable")
    }
    verified
  }
  client_for <- function(id, check = TRUE) {
    if (!is_valid_string(id) || !id %in% names(manager[["clients"]])) {
      err_input("Unknown connection client")
    }
    client <- manager[["clients"]][[id]]
    if (check) {
      check_client_fingerprint(id, client)
    }
    client
  }
  check_client_fingerprint <- function(id, client) {
    fingerprint <- connection_client_fingerprint(client)
    if (!identical(fingerprint, manager[["fingerprints"]][[id]])) {
      err_token(
        "Connection client configuration changed; reconnect with a new manager"
      )
    }
    fingerprint
  }
  prune_pending <- function() {
    now <- as.numeric(Sys.time())
    for (id in ls(state[["pending"]], all.names = TRUE)) {
      if (state[["pending"]][[id]][["context"]][["expires_at"]] <= now) {
        connection_router_cancel(manager, id)
      }
    }
  }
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
  make_context <- function(
    client_name,
    verified,
    replacement = NULL,
    client = client_for(client_name, check = FALSE),
    fingerprint = check_client_fingerprint(client_name, client)
  ) {
    context <- list(
      version = 1L,
      manager = state[["id"]],
      transaction = random_urlsafe(32L),
      client = client_name,
      fingerprint = fingerprint,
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
  prepare <- function(client_name, replacement_context = NULL) {
    login_generation()
    verified <- guard(touch = TRUE)
    client <- client_for(client_name, check = FALSE)
    fingerprint <- check_client_fingerprint(client_name, client)
    prune_pending()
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
      make_context(
        client_name,
        verified,
        client = client,
        fingerprint = fingerprint
      )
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
      is.null(verify_owner()) ||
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
    if (
      !token_targets_configured(client) &&
        (!is.null(context[["requested_scopes"]]) ||
          !is.null(context[["accepted_extra_scopes"]]))
    ) {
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
    sealed <- connection_credentials_seal(
      token,
      owner[["id"]],
      id,
      client,
      manager[["keys"]][["credentials"]],
      authenticated_at,
      refresh_scope_narrowed = !is.null(context[["requested_scopes"]]) ||
        !is.null(context[["accepted_extra_scopes"]]),
      targets = targets,
      authorization_scopes = authorization_scopes,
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
      scopes = authorization_scopes %||% token@granted_scopes,
      extra_scopes = authorization_extra_scopes(client, token),
      scope_narrowed = !is.null(context[["requested_scopes"]]) ||
        !is.null(context[["accepted_extra_scopes"]]),
      target_limits = targets[["limits"]],
      expires_at = record[["expires_at"]],
      replaces_connection_id = context[["replaces_connection_id"]]
    )
    signal()
    invisible(TRUE)
  }

  access <- connection_manager_records(manager, owner, guard, client_for)
  cleanup <- connection_manager_cleanup(manager, owner, client_for)
  renewal <- connection_manager_refresh(
    manager,
    owner,
    refresh_lead_seconds,
    access[["read"]],
    verify_owner,
    check_client_fingerprint,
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
    record <- access[["read"]](id, touch = TRUE)
    id <- record[["stored"]][["id"]]
    client_name <- record[["stored"]][["client"]]
    if (identical(record[["client"]]@smart[["launch"]], "ehr")) {
      err_config("Start a fresh EHR launch to reconnect this authorization")
    }
    limits <- record[["targets"]][["limits"]] %||%
      state[["authorization_metadata"]][[id]][["target_limits"]]
    limits <- token_target_reauthorization_limits(record[["client"]], limits)
    scopes <- if (token_targets_configured(record[["client"]])) {
      token_target_authorization_scopes(record[["client"]], limits)
    } else if (!is.null(record[["token"]])) {
      record[["authorization_scopes"]]
    } else {
      state[["authorization_metadata"]][[id]][["scopes"]]
    }
    scopes <- authorization_replacement_scopes(record[["client"]], scopes)
    extra_scopes <- authorization_extra_scope_limit(
      record[["client"]],
      if (!is.null(record[["token"]])) {
        authorization_extra_scopes(record[["client"]], record[["token"]])
      } else {
        state[["authorization_metadata"]][[id]][["extra_scopes"]]
      },
      scopes
    )
    # Preserve an empty bound after narrowing, including an uncertain refresh.
    # A client that has never retained scope evidence keeps ordinary login.
    if (
      !length(extra_scopes) &&
        !isTRUE(state[["authorization_metadata"]][[id]][["scope_narrowed"]])
    ) {
      extra_scopes <- NULL
    }
    replacement <- list(
      id = id,
      scopes = scopes,
      extra_scopes = extra_scopes,
      target_limits = limits
    )
    # Serialization must succeed before ending the current authorization.
    # prepare() uses this same constructor when the module starts the login.
    context <- make_context(client_name, guard(), replacement)
    preflight_reauthorization(
      record[["client"]],
      scopes = scopes,
      target_limits = limits,
      extra_scopes = extra_scopes,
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
  disconnect_all <- function(revoke = TRUE) {
    connection_manager_flag(revoke, "revoke")
    guard(touch = TRUE)
    cleanup[["mark"]](revoke)
    cancel_owner_pending()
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
    active <<- FALSE
    if (manager[["retention"]] != "shiny") {
      state[["owners"]][["revoke"]](owner)
    }
    cancel_owner_pending()
    previous <- store[["disconnect_owner"]](owner[["id"]])
    signal()
    cleanup[["records"]](previous, revoke, reason = "logout", batch = TRUE)
  }
  end <- function() {
    if (ended) {
      return(invisible(NULL))
    }
    ended <<- TRUE
    active <<- FALSE
    on.exit(subscription[["release"]](), add = TRUE)
    for (queued in as.list(reauthorization_queue)) {
      cancel(queued)
    }
    rm(list = ls(launch_queue, all.names = TRUE), envir = launch_queue)
    rm(
      list = ls(reauthorization_queue, all.names = TRUE),
      envir = reauthorization_queue
    )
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
  root[["onSessionEnded"]](end)
  list(
    changed = subscription[["changed"]],
    guard = guard,
    read = access[["read"]],
    records = access[["records"]],
    poll = access[["poll"]],
    hooks = hooks,
    resume_launch = resume_launch,
    refresh = renewal[["refresh"]],
    acquire = renewal[["acquire"]],
    reauthorize = reauthorize,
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
