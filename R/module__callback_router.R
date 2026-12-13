# 1 Route the callback ---------------------------------------------------------

#' Route a Shiny callback to its response handler
#'
#' Check the raw query size and registered route before parsing fields or
#' using single-use state. Only the addressed module handles a shared
#' callback.
#'
#' @param client The [OAuthClient] for this login.
#' @param session The Shiny module session.
#' @param values Reactive login state.
#' @param config Module identifiers, callback options and managed login
#'   hooks.
#' @param handlers Code, error and signed response handlers.
#' @param set_error Record an error in the module.
#' @param request_login Start login for an automatic redirect.
#' @param form_post_module_registry Modules registered for this session.
#' @return A function accepting the browser query and current location.
#' @keywords internal
#' @noRd
module_callback_router <- function(
  client,
  session,
  values,
  config,
  handlers,
  set_error,
  request_login,
  form_post_module_registry
) {
  id <- config[["id"]]
  callback_module_id <- config[["callback_module_id"]]
  auto_redirect <- config[["auto_redirect"]]
  tab_title_replacement <- config[["tab_title_replacement"]]
  tab_title_cleaning <- config[["tab_title_cleaning"]]

  form_post_module_registered <- function(module_id) {
    if (!is_valid_string(module_id)) {
      return(FALSE)
    }

    isTRUE(get0(
      module_id,
      envir = form_post_module_registry,
      inherits = FALSE,
      ifnotfound = FALSE
    ))
  }

  mark_unclaimed_form_post_query <- function(query_string) {
    raw_query <- query_string %||% ""
    last_query <- tryCatch(
      session[["userData"]][["shinyOAuth_last_unclaimed_form_post_query"]],
      error = function(...) NULL
    )
    if (identical(last_query, raw_query)) {
      return(FALSE)
    }

    session[["userData"]][[
      "shinyOAuth_last_unclaimed_form_post_query"
    ]] <- raw_query
    TRUE
  }

  # Leave another registered module's POST handle in the URL for its owner.
  should_clear_authenticated_callback_query <- function(query_string) {
    parsed <- tryCatch(
      shiny::parseQueryString(query_string %||% ""),
      error = function(...) list()
    )
    form_post_handle <- parsed[[oauth_form_post_handle_param]] %||% NULL
    if (is.null(form_post_handle)) {
      return(TRUE)
    }

    form_post_id <- parsed[[oauth_form_post_id_param]] %||% NULL
    identical(form_post_id, callback_module_id) ||
      !form_post_module_registered(form_post_id)
  }

  # Reject a query before reading state. Only the handle digest enters the audit.
  reject_callback_query <- function(
    description,
    reason,
    drop_response = FALSE,
    error_code = "invalid_callback_query",
    handle = NULL,
    target_module_id = NULL
  ) {
    phase <- if (is.null(handle)) {
      "callback_query_validation"
    } else {
      "form_post_callback_query"
    }
    clear_oauth_module_callback_query(
      session,
      tab_title_replacement,
      tab_title_cleaning,
      drop_response = drop_response
    )
    set_error(error_code, NULL, phase = phase, description = description)
    try(
      {
        context <- list(
          provider = client@provider@name %||% NA_character_,
          issuer = client@provider@issuer %||% NA_character_,
          client_id_digest = string_digest(client@client_id)
        )
        if (!is.null(handle)) {
          context[["handle_digest"]] <- string_digest(handle)
          context[["target_module_id"]] <- target_module_id
        } else {
          context <- compact_list(context)
        }
        context[["error_class"]] <- error_code
        context[["phase"]] <- phase
        context[["reason"]] <- reason
        audit_event("callback_query_rejected", context = context)
      },
      silent = TRUE
    )
    invisible(NULL)
  }

  reject_invalid_query <- function(e, drop_response) {
    clear_oauth_module_callback_query(
      session,
      tab_title_replacement,
      tab_title_cleaning,
      drop_response = drop_response
    )
    set_error(
      "invalid_callback_query",
      e,
      phase = "callback_query_validation"
    )
    try(
      audit_event(
        "callback_query_rejected",
        context = list(
          provider = client@provider@name %||% NA_character_,
          issuer = client@provider@issuer %||% NA_character_,
          client_id_digest = string_digest(client@client_id),
          error_class = paste(class(e), collapse = ", ")
        )
      ),
      silent = TRUE
    )
    FALSE
  }

  # A bridge handle addresses one registered module. Other modules leave
  # its stored response and the callback URL alone.
  handle_bridge <- function(query, query_string, drop_response) {
    form_post_handle <- query[[oauth_form_post_handle_param]]
    form_post_id <- query[[oauth_form_post_id_param]]
    if (is.null(form_post_id)) {
      return(reject_callback_query(
        "form_post callback handle is missing module id",
        reason = "missing_form_post_id",
        drop_response = drop_response,
        handle = form_post_handle
      ))
    }
    if (!identical(form_post_id, callback_module_id)) {
      if (
        !form_post_module_registered(form_post_id) &&
          mark_unclaimed_form_post_query(query_string)
      ) {
        reject_callback_query(
          "form_post callback handle references unknown module id",
          reason = "unknown_form_post_id",
          drop_response = drop_response,
          handle = form_post_handle,
          target_module_id = form_post_id
        )
      }
      return(invisible(NULL))
    }
    if (
      isTRUE(oauth_module_query_has_jarm_response(query[["response"]])) ||
        !is.null(query[["code"]]) ||
        !is.null(query[["error"]]) ||
        !is.null(query[["state"]])
    ) {
      return(reject_callback_query(
        paste(
          "form_post callback handles must not be combined with direct",
          "OAuth callback parameters"
        ),
        reason = "mixed_form_post_and_direct_callback_params",
        drop_response = !is.null(query[["response"]]),
        handle = form_post_handle
      ))
    }

    form_post_payload <- tryCatch(
      with_otel_span(
        "shinyOAuth.form_post.bridge",
        {
          oauth_form_post_store_take(
            client,
            callback_module_id,
            form_post_handle
          )
        },
        attributes = otel_client_attributes(
          client = client,
          module_id = id,
          phase = "form_post.callback_lookup",
          extra = list(
            oauth.form_post.handle_digest = string_digest(
              form_post_handle
            )
          )
        ),
        parent = NA
      ),
      error = function(e) {
        clear_oauth_module_callback_query(
          session,
          tab_title_replacement,
          tab_title_cleaning,
          drop_response = drop_response
        )
        set_error(
          oauth_module_callback_failure_error_code(e),
          e,
          phase = "form_post_callback_lookup"
        )
        try(
          audit_event(
            "callback_validation_failed",
            context = list(
              provider = client@provider@name %||% NA_character_,
              issuer = client@provider@issuer %||% NA_character_,
              client_id_digest = string_digest(client@client_id),
              state_digest = NA_character_,
              handle_digest = string_digest(form_post_handle),
              error_class = paste(class(e), collapse = ", "),
              phase = "form_post_callback_lookup"
            )
          ),
          silent = TRUE
        )
        NULL
      }
    )
    if (is.null(form_post_payload)) {
      return(invisible(NULL))
    }

    if (
      !oauth_callback_transport_matches(
        client,
        form_post_payload[["transport"]] %||% "form_post"
      )
    ) {
      reject_callback_query(
        "OAuth callback used an unexpected response transport.",
        reason = "wrong_callback_transport"
      )
      return(invisible(NULL))
    }

    form_post_state_payload <- form_post_payload[["state_payload"]]
    if (identical(form_post_payload[["type"]], "response")) {
      normalized_response <- form_post_payload[["normalized_response"]] %||%
        NULL
      if (is.list(normalized_response) && length(normalized_response) > 0L) {
        handlers[["resume_jarm"]](
          normalized_response = normalized_response,
          decrypted_payload = form_post_state_payload,
          phase = "form_post_callback_validation"
        )
        return(invisible(NULL))
      }

      handlers[["jarm"]](
        response = form_post_payload[["response"]],
        transport = form_post_payload[["transport"]] %||% "form_post",
        decrypted_payload = form_post_state_payload,
        phase = "form_post_callback_validation"
      )
      return(invisible(NULL))
    }

    # The bridge handle is single-use, but logical state belongs to the
    # initiating browser. Shared callback handlers check browser binding
    # before consuming it, including deferred and async callbacks.

    handlers[["deliver"]](
      form_post_payload,
      type = form_post_payload[["type"]],
      decrypted_payload = form_post_state_payload
    )
  }

  # The URL observer and test hook use the same session router.
  function(
    query_string,
    current_path = NULL,
    current_uri = NULL
  ) {
    limits <- oauth_callback_limits()
    configured_jarm_transport <- resolve_jarm_callback_transport(client)
    query_jarm_client <- identical(
      configured_jarm_transport[["transport"]] %||% NULL,
      "query"
    )

    # Validate raw query size before any parsing (including the
    # already-authenticated branch that checks for OAuth callback keys).
    query_size_ok <- tryCatch(
      {
        validate_untrusted_query_string(
          query_string %||% "",
          max_bytes = limits[["query"]]
        )
        TRUE
      },
      error = function(e) reject_invalid_query(e, query_jarm_client)
    )

    if (!isTRUE(query_size_ok)) {
      return(invisible(NULL))
    }

    # Route callback-looking queries before parsing any parameter values or
    # touching sealed/single-use state. Every module observes the same Shiny
    # URL, so this boundary prevents a module for one authorization server
    # from consuming a response delivered to another server's redirect URI.
    response_reserved <- query_jarm_client &&
      length(oauth_module_query_raw_values(query_string, "response")) > 0L
    callback_keys_present <- response_reserved ||
      oauth_module_query_has_callback_keys(query_string)
    if (
      callback_keys_present &&
        !module_accepts_callback_location(
          client@redirect_uri,
          current_uri,
          current_path
        )
    ) {
      return(invisible(NULL))
    }

    if (!is.null(values[["token"]])) {
      if (
        callback_keys_present &&
          should_clear_authenticated_callback_query(query_string)
      ) {
        clear_oauth_module_callback_query(
          session,
          tab_title_replacement,
          tab_title_cleaning,
          drop_response = response_reserved
        )
      }
      return(invisible(NULL))
    }

    query <- tryCatch(
      parse_module_callback_fields(
        query_string %||% "",
        query_jarm_client,
        response_reserved,
        limits
      ),
      error = identity
    )
    if (inherits(query, "error")) {
      reject_invalid_query(query, response_reserved)
      return(invisible(NULL))
    }
    route <- classify_callback_query(
      query,
      configured_jarm_transport,
      response_reserved,
      form_post = identical(
        resolve_oauth_client_response_mode(client)[["mode"]],
        "form_post"
      )
    )
    type <- route[["type"]]
    if (type == "bridge") {
      return(handle_bridge(query, query_string, response_reserved))
    }
    if (type == "reject") {
      return(reject_callback_query(
        description = route[["description"]],
        reason = route[["reason"]],
        drop_response = route[["drop_response"]],
        error_code = route[["error_code"]]
      ))
    }
    if (type == "jarm") {
      handlers[["jarm"]](
        query[["response"]],
        transport = "query",
        outer_iss = query[["iss"]]
      )
      return(invisible(NULL))
    }
    if (type %in% c("code", "error")) {
      return(handlers[["deliver"]](query, type = type))
    }

    # Otherwise, initiate authentication via automatic redirect.
    # Skip if an error has already been surfaced (e.g. access_denied,
    # consent_required) to avoid a redirect loop: clearing the URL after
    # an error re-triggers this observer but we must not re-initiate login.
    if (
      isTRUE(auto_redirect) &&
        is.null(values[["pending_callback"]]) &&
        is.null(values[["error"]])
    ) {
      request_login()
    }

    return(invisible(NULL))
  }
}
