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

  .form_post_module_registered <- function(module_id) {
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

  .mark_unclaimed_form_post_query <- function(query_string) {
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

  # Internal helper: query-based JARM reserves `response` on the configured
  # callback path, even when the value is not a compact JWT.
  .query_response_is_reserved_callback <- function(
    query_string,
    query_jarm_client = FALSE,
    current_path = NULL,
    current_uri = NULL
  ) {
    if (!isTRUE(query_jarm_client)) {
      return(FALSE)
    }

    if (!length(oauth_module_query_raw_values(query_string, "response"))) {
      return(FALSE)
    }

    .callback_route_matches(
      current_uri = current_uri,
      current_path = current_path
    )
  }

  # Internal helper: compare the browser-visible scheme, authority, and path
  # to this client's configured redirect URI. The current path-only argument
  # remains available for internal tests; live observers always pass the
  # complete browser URI.
  .callback_route_matches <- function(
    current_uri = NULL,
    current_path = NULL
  ) {
    if (!is.null(current_uri)) {
      if (!is_valid_string(current_uri)) {
        return(FALSE)
      }
      return(isTRUE(oauth_callback_route_matches(
        current_uri,
        client@redirect_uri
      )))
    }

    callback_path <- tryCatch(
      normalize_oauth_form_post_callback_path(
        httr2::url_parse(client@redirect_uri)[["path"]] %||% "/"
      ),
      error = function(...) "/"
    )
    if (!is.null(current_path)) {
      normalized_path <- tryCatch(
        normalize_oauth_form_post_callback_path(as.character(current_path)),
        error = function(...) NA_character_
      )
      return(identical(normalized_path, callback_path))
    }

    # Direct calls to the internal test hook historically supplied only the
    # query string. Treat those as the configured route. The live observer
    # above never takes this fallback because it supplies `current_uri`.
    TRUE
  }

  # Internal helper: decide whether an already-authenticated module should
  # clear callback-like query params immediately. Foreign registered
  # form_post handles must remain in the URL so the owning module can bridge
  # or reject them.
  # @param query_string Current browser query string.
  # @return `TRUE` when this module should clear the callback query now.
  .should_clear_authenticated_callback_query <- function(
    query_string,
    current_path = NULL,
    current_uri = NULL
  ) {
    configured_jarm_transport <- resolve_jarm_callback_transport(client)
    query_jarm_client <- identical(
      configured_jarm_transport[["transport"]] %||% NULL,
      "query"
    )
    response_is_callback <- .query_response_is_reserved_callback(
      query_string,
      query_jarm_client = query_jarm_client,
      current_path = current_path,
      current_uri = current_uri
    )

    if (
      !isTRUE(oauth_module_query_has_callback_keys(
        query_string,
        query_jarm_client = query_jarm_client,
        response_is_callback = response_is_callback
      ))
    ) {
      return(FALSE)
    }

    parsed <- tryCatch(
      shiny::parseQueryString(query_string %||% ""),
      error = function(...) list()
    )
    form_post_handle <- parsed[[oauth_form_post_handle_param]] %||% NULL
    if (is.null(form_post_handle)) {
      return(TRUE)
    }

    form_post_id <- parsed[[oauth_form_post_id_param]] %||% NULL
    if (identical(form_post_id, callback_module_id)) {
      return(TRUE)
    }
    if (!is_valid_string(form_post_id)) {
      return(TRUE)
    }

    !isTRUE(.form_post_module_registered(form_post_id))
  }

  # Internal helper: surface callback-query validation failures before any
  # state or token handling runs.
  .reject_callback_query <- function(
    description,
    reason = NULL,
    drop_response = FALSE,
    error_code = "invalid_callback_query"
  ) {
    clear_oauth_module_callback_query(
      session,
      tab_title_replacement,
      tab_title_cleaning,
      drop_response = drop_response
    )
    set_error(
      error_code,
      NULL,
      phase = "callback_query_validation",
      description = description
    )
    try(
      audit_event(
        "callback_query_rejected",
        context = compact_list(list(
          provider = client@provider@name %||% NA_character_,
          issuer = client@provider@issuer %||% NA_character_,
          client_id_digest = string_digest(client@client_id),
          error_class = error_code,
          phase = "callback_query_validation",
          reason = reason %||% NULL
        ))
      ),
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

  # Internal helper: process the current URL query string. Decides whether
  # to log in, handle a callback, or surface an error. Used by the
  # `url_search` observer and test hooks.
  # @param query_string Current browser query string.
  # @return No return value; updates module state, clears query params, or
  #   triggers login or callback handling.
  .process_query <- function(
    query_string,
    current_path = NULL,
    current_uri = NULL
  ) {
    # Defensive: cap untrusted callback query sizes to reduce DoS surface.
    # Apply a pre-parse guard on the raw query string so that
    # shiny::parseQueryString() doesn't have to process arbitrarily long
    # input.  This MUST run before any code path that parses the query,
    # including the "already authenticated" early-return branch.
    limits <- oauth_callback_limits()
    configured_jarm_transport <- resolve_jarm_callback_transport(client)
    jarm_client <- !is.null(configured_jarm_transport)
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
    callback_keys_present <- oauth_module_query_has_callback_keys(
      query_string,
      query_jarm_client = query_jarm_client,
      response_is_callback = isTRUE(query_jarm_client) &&
        length(oauth_module_query_raw_values(query_string, "response")) > 0L
    )
    if (
      isTRUE(callback_keys_present) &&
        !isTRUE(.callback_route_matches(
          current_uri = current_uri,
          current_path = current_path
        ))
    ) {
      return(invisible(NULL))
    }

    response_is_reserved_for_query_jarm <-
      .query_response_is_reserved_callback(
        query_string,
        query_jarm_client = query_jarm_client,
        current_path = current_path,
        current_uri = current_uri
      )

    if (!is.null(values[["token"]])) {
      if (
        isTRUE(.should_clear_authenticated_callback_query(
          query_string,
          current_path = current_path,
          current_uri = current_uri
        ))
      ) {
        clear_oauth_module_callback_query(
          session,
          tab_title_replacement,
          tab_title_cleaning,
          drop_response = response_is_reserved_for_query_jarm
        )
      }
      return(invisible(NULL))
    }

    qs <- NULL
    query_response <- NULL
    query_code <- NULL
    query_state <- NULL
    query_error <- NULL
    query_error_description <- NULL
    query_error_uri <- NULL
    query_iss <- NULL
    query_form_post_handle <- NULL
    query_form_post_id <- NULL
    ok <- tryCatch(
      {
        reject_duplicate_oauth_module_callback_query(
          query_string %||% "",
          query_jarm_client = query_jarm_client,
          response_is_callback = response_is_reserved_for_query_jarm
        )
        qs <- shiny::parseQueryString(query_string %||% "")
        query_response <- qs[["response"]]
        query_code <- qs[["code"]]
        query_state <- qs[["state"]]
        query_error <- qs[["error"]]
        query_error_description <- qs[["error_description"]]
        query_error_uri <- qs[["error_uri"]]
        query_iss <- qs[["iss"]]
        query_form_post_handle <- qs[[
          oauth_form_post_handle_param,
          exact = TRUE
        ]]
        query_form_post_id <- qs[[oauth_form_post_id_param]]

        validate_untrusted_query_param(
          "code",
          query_code,
          max_bytes = limits[["code"]]
        )
        if (!is.null(query_response)) {
          validate_untrusted_query_param(
            "response",
            query_response,
            max_bytes = limits[["query"]]
          )
        }
        validate_untrusted_query_param(
          "state",
          query_state,
          max_bytes = limits[["state"]]
        )
        validate_untrusted_query_param(
          "error",
          query_error,
          max_bytes = limits[["error"]]
        )
        validate_untrusted_query_param(
          "error_description",
          query_error_description,
          max_bytes = limits[["error_description"]],
          allow_empty = TRUE
        )
        validate_untrusted_query_param(
          "error_uri",
          query_error_uri,
          max_bytes = limits[["error_uri"]],
          allow_empty = TRUE
        )
        validate_untrusted_query_param(
          "iss",
          query_iss,
          max_bytes = limits[["iss"]]
        )
        validate_untrusted_query_param(
          oauth_form_post_handle_param,
          query_form_post_handle,
          max_bytes = limits[["form_post_handle"]]
        )
        validate_untrusted_query_param(
          oauth_form_post_id_param,
          query_form_post_id,
          max_bytes = limits[["form_post_id"]]
        )
        TRUE
      },
      error = function(e) {
        reject_invalid_query(e, response_is_reserved_for_query_jarm)
      }
    )
    if (!isTRUE(ok)) {
      return(invisible(NULL))
    }

    form_post_handle <- query_form_post_handle
    if (!is.null(form_post_handle)) {
      form_post_id <- query_form_post_id
      if (is.null(form_post_id)) {
        clear_oauth_module_callback_query(
          session,
          tab_title_replacement,
          tab_title_cleaning,
          drop_response = response_is_reserved_for_query_jarm
        )
        set_error(
          "invalid_callback_query",
          NULL,
          phase = "form_post_callback_query",
          description = "form_post callback handle is missing module id"
        )
        try(
          audit_event(
            "callback_query_rejected",
            context = list(
              provider = client@provider@name %||% NA_character_,
              issuer = client@provider@issuer %||% NA_character_,
              client_id_digest = string_digest(client@client_id),
              handle_digest = string_digest(form_post_handle),
              error_class = "invalid_callback_query",
              phase = "form_post_callback_query",
              reason = "missing_form_post_id"
            )
          ),
          silent = TRUE
        )
        return(invisible(NULL))
      }
      if (!identical(form_post_id, callback_module_id)) {
        if (
          !isTRUE(.form_post_module_registered(form_post_id)) &&
            isTRUE(.mark_unclaimed_form_post_query(query_string))
        ) {
          clear_oauth_module_callback_query(
            session,
            tab_title_replacement,
            tab_title_cleaning,
            drop_response = response_is_reserved_for_query_jarm
          )
          set_error(
            "invalid_callback_query",
            NULL,
            phase = "form_post_callback_query",
            description = "form_post callback handle references unknown module id"
          )
          try(
            audit_event(
              "callback_query_rejected",
              context = list(
                provider = client@provider@name %||% NA_character_,
                issuer = client@provider@issuer %||% NA_character_,
                client_id_digest = string_digest(client@client_id),
                handle_digest = string_digest(form_post_handle),
                target_module_id = form_post_id,
                error_class = "invalid_callback_query",
                phase = "form_post_callback_query",
                reason = "unknown_form_post_id"
              )
            ),
            silent = TRUE
          )
        }
        return(invisible(NULL))
      }
      response_param <- query_response
      code_param <- query_code
      error_param <- query_error
      state_param <- query_state
      response_param_conflicts <- isTRUE(
        oauth_module_query_has_jarm_response(response_param)
      )
      if (
        isTRUE(response_param_conflicts) ||
          !is.null(code_param) ||
          !is.null(error_param) ||
          !is.null(state_param)
      ) {
        clear_oauth_module_callback_query(
          session,
          tab_title_replacement,
          tab_title_cleaning,
          drop_response = !is.null(response_param)
        )
        set_error(
          "invalid_callback_query",
          NULL,
          phase = "form_post_callback_query",
          description = paste(
            "form_post callback handles must not be combined with direct",
            "OAuth callback parameters"
          )
        )
        try(
          audit_event(
            "callback_query_rejected",
            context = list(
              provider = client@provider@name %||% NA_character_,
              issuer = client@provider@issuer %||% NA_character_,
              client_id_digest = string_digest(client@client_id),
              handle_digest = string_digest(form_post_handle),
              error_class = "invalid_callback_query",
              phase = "form_post_callback_query",
              reason = "mixed_form_post_and_direct_callback_params"
            )
          ),
          silent = TRUE
        )
        return(invisible(NULL))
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
            drop_response = response_is_reserved_for_query_jarm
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
        .reject_callback_query(
          "OAuth callback used an unexpected response transport.",
          reason = "wrong_callback_transport"
        )
        return(invisible(NULL))
      }

      if (identical(form_post_payload[["type"]], "response")) {
        normalized_response <- form_post_payload[[
          "normalized_response",
          exact = TRUE
        ]] %||%
          NULL
        if (is.list(normalized_response) && length(normalized_response) > 0L) {
          handlers[["resume_jarm"]](
            normalized_response = normalized_response,
            decrypted_payload = form_post_payload[[
              "state_payload",
              exact = TRUE
            ]] %||%
              NULL,
            phase = "form_post_callback_validation"
          )
          return(invisible(NULL))
        }

        handlers[["jarm"]](
          response = form_post_payload[["response"]],
          transport = form_post_payload[["transport"]] %||% "form_post",
          decrypted_payload = form_post_payload[[
            "state_payload",
            exact = TRUE
          ]] %||%
            NULL,
          phase = "form_post_callback_validation"
        )
        return(invisible(NULL))
      }

      form_post_state_payload <- form_post_payload[[
        "state_payload",
        exact = TRUE
      ]] %||%
        NULL
      # The bridge handle is single-use, but logical state belongs to the
      # initiating browser. Shared callback handlers check browser binding
      # before consuming it, including deferred and async callbacks.
      form_post_state_store_values <- NULL

      if (identical(form_post_payload[["type"]], "error")) {
        clear_oauth_module_callback_query(
          session,
          tab_title_replacement,
          tab_title_cleaning
        )
        handlers[["error"]](
          error = form_post_payload[["error"]],
          error_description = form_post_payload[[
            "error_description",
            exact = TRUE
          ]],
          error_uri = form_post_payload[["error_uri"]],
          state = form_post_payload[["state"]],
          iss = form_post_payload[["iss"]] %||% NULL,
          decrypted_payload = form_post_payload[[
            "state_payload",
            exact = TRUE
          ]] %||%
            NULL,
          state_store_values = form_post_state_store_values
        )
        return(invisible(NULL))
      }

      handlers[["code"]](
        code = form_post_payload[["code"]],
        state = form_post_payload[["state"]],
        iss = form_post_payload[["iss"]] %||% NULL,
        decrypted_payload = form_post_payload[[
          "state_payload",
          exact = TRUE
        ]] %||%
          NULL,
        state_store_values = form_post_state_store_values
      )
      return(invisible(NULL))
    }

    response <- query_response
    outer_iss <- query_iss %||% NULL
    direct_callback_params_present <- !all(vapply(
      list(
        query_code,
        query_state,
        query_error,
        query_error_description,
        query_error_uri
      ),
      is.null,
      logical(1)
    ))
    configured_jarm_transport <- resolve_jarm_callback_transport(client)
    response_looks_like_jarm <-
      isTRUE(oauth_module_query_has_jarm_response(response))
    response_is_jarm <-
      isTRUE(response_is_reserved_for_query_jarm) &&
      isTRUE(response_looks_like_jarm)
    response_is_invalid_query_jarm <-
      isTRUE(response_is_reserved_for_query_jarm) &&
      !isTRUE(response_is_jarm)

    if (
      isTRUE(response_looks_like_jarm) &&
        isTRUE(jarm_client) &&
        !isTRUE(query_jarm_client)
    ) {
      .reject_callback_query(
        description = paste(
          "JARM clients configured for",
          configured_jarm_transport[["mode"]],
          "must not receive compact query response parameters; resume from",
          "the validated form_post callback handle instead."
        ),
        reason = "wrong_jarm_callback_transport",
        drop_response = TRUE
      )
      return(invisible(NULL))
    }

    if (isTRUE(response_is_jarm)) {
      if (isTRUE(direct_callback_params_present)) {
        .reject_callback_query(
          description = paste(
            "JARM response must not be combined with direct OAuth callback",
            "parameters"
          ),
          reason = "mixed_jarm_and_direct_callback_params",
          drop_response = TRUE
        )
        return(invisible(NULL))
      }

      handlers[["jarm"]](
        response,
        transport = "query",
        outer_iss = outer_iss
      )
      return(invisible(NULL))
    }

    if (isTRUE(response_is_invalid_query_jarm)) {
      .reject_callback_query(
        description = paste(
          "Query-based JARM callbacks must carry a compact JWT in the",
          "response parameter."
        ),
        reason = "invalid_query_jarm_response",
        drop_response = TRUE
      )
      return(invisible(NULL))
    }

    if (isTRUE(jarm_client) && isTRUE(direct_callback_params_present)) {
      .reject_callback_query(
        description = if (isTRUE(query_jarm_client)) {
          paste(
            "JARM clients must receive the callback in the response",
            "parameter; direct OAuth callback parameters are not accepted."
          )
        } else {
          paste(
            "JARM clients must resume from the validated form_post",
            "callback handle; direct OAuth callback parameters are not",
            "accepted."
          )
        },
        reason = "direct_callback_params_for_jarm_client"
      )
      return(invisible(NULL))
    }

    if (
      isTRUE(direct_callback_params_present) &&
        identical(
          resolve_oauth_client_response_mode(client)[["mode"]],
          "form_post"
        )
    ) {
      .reject_callback_query(
        description = paste(
          "form_post clients must resume from the validated callback handle;",
          "direct OAuth query parameters are not accepted."
        ),
        reason = "wrong_callback_transport"
      )
      return(invisible(NULL))
    }

    # Validate the complete direct response shape before error handling or
    # code exchange can validate and consume the single-use state entry.
    if (isTRUE(direct_callback_params_present)) {
      shape_error <- tryCatch(
        {
          validate_oauth_callback_shape(
            code = query_code,
            state = query_state,
            error = query_error,
            context = "OAuth query callback"
          )
          NULL
        },
        error = identity
      )
      if (!is.null(shape_error)) {
        has_exactly_one_response <- xor(
          !is.null(query_code),
          !is.null(query_error)
        )
        missing_state <- !is_valid_string(query_state)
        missing_response_state <- isTRUE(has_exactly_one_response) &&
          isTRUE(missing_state)
        .reject_callback_query(
          description = conditionMessage(shape_error),
          reason = if (missing_response_state) {
            "missing_direct_callback_state"
          } else {
            "invalid_direct_callback_shape"
          },
          error_code = if (missing_response_state) {
            "invalid_state"
          } else {
            "invalid_callback_query"
          }
        )
        return(invisible(NULL))
      }
    }

    # If provider returned an OAuth error response, surface it and abort.
    # Per RFC 6749 section 4.1.2.1 the authorization server may include
    # error and error_description parameters instead of a code.
    if (!is.null(query_error)) {
      # Clear sensitive callback params even on failure paths to reduce
      # leak risk via referrers, browser history, or logs.
      clear_oauth_module_callback_query(
        session,
        tab_title_replacement,
        tab_title_cleaning
      )
      handlers[["error"]](
        error = query_error,
        error_description = query_error_description,
        error_uri = query_error_uri,
        state = query_state,
        iss = query_iss %||% NULL
      )
      return(invisible(NULL))
    }

    # If we're on the callback step, handle immediately and stop here
    if (!is.null(query_code)) {
      handlers[["code"]](
        code = query_code,
        state = query_state,
        iss = query_iss %||% NULL
      )
      return(invisible(NULL))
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

  .process_query
}
