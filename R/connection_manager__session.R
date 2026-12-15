# 1 Session ownership and client registration ----------------------------------

#' Establish the connection owner for a session
#'
#' Check the application origin and bind the session to its local owner. Share
#' the same live owner and registered client checks across reads, login and
#' refresh.
#'
#' @param manager Connection manager bound to the application.
#' @param root Owning root Shiny session.
#' @return The owner, subscription, validation functions and session controls.
#' @keywords internal
#' @noRd
connection_manager_session <- function(manager, root) {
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
  list(
    owner = owner,
    subscription = subscription,
    signal = signal,
    guard = guard,
    verify_owner = verify_owner,
    client_for = client_for,
    check_client_fingerprint = check_client_fingerprint,
    deactivate = function() {
      active <<- FALSE
      invisible(NULL)
    }
  )
}
