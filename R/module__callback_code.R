# 1 Code exchange and login completion -----------------------------------------

#' Complete a code callback in the owning session
#'
#' Defer handling until the browser binding arrives. Consume state on the
#' main process before dispatch and apply the result only to its owning
#' login.
#'
#' @param client The [OAuthClient] for this login.
#' @param session The Shiny module session.
#' @param values Reactive login state.
#' @param config Module identifiers, callback options and managed login
#'   hooks.
#' @param browser Browser binding controller.
#' @param operations Current authorization operations.
#' @param hooks Module functions that own login, error and credential
#'   transitions.
#' @param enforce_issuer Check the callback issuer and record a module error
#'   on failure.
#' @return The authorization code handler.
#' @keywords internal
#' @noRd
module_code_callback <- function(
  client,
  session,
  values,
  config,
  browser,
  operations,
  hooks,
  enforce_issuer
) {
  id <- config[["id"]]
  async <- config[["async"]]
  .managed <- config[["managed"]]
  tab_title_replacement <- config[["tab_title_replacement"]]
  tab_title_cleaning <- config[["tab_title_cleaning"]]

  # Internal helper: handle an authorization-code callback from the
  # provider. Used by `.process_query()` directly and by pending-callback
  # resume logic.
  # @param code Authorization code from the callback.
  # @param state Encrypted callback state value.
  # @param iss Optional callback issuer.
  # @param callback_validated Whether the callback transport and outer
  #   callback shape were already validated on an internal path such as JARM.
  # @return No return value; completes or defers callback handling and
  #   updates module state.
  .handle_callback <- function(
    code,
    state,
    iss = NULL,
    decrypted_payload = NULL,
    state_store_values = NULL,
    drop_response = FALSE,
    callback_validated = FALSE
  ) {
    callback_parent <- NULL
    managed_cleanup <- NULL
    cleanup_deferred <- FALSE
    on.exit(
      if (!cleanup_deferred && !is.null(managed_cleanup)) {
        managed_cleanup[["finish"]]()
      },
      add = TRUE
    )
    callback_hint <- otel_callback_parent_hint(client, state)
    # Always clear callback params once we've parsed them (success or failure)
    on.exit(
      {
        try(
          clear_oauth_module_callback_query(
            session,
            tab_title_replacement,
            tab_title_cleaning,
            drop_response = drop_response
          ),
          silent = TRUE
        )
      },
      add = TRUE
    )

    if (!isTRUE(enforce_issuer(iss))) {
      return(invisible(NULL))
    }

    # If browser token isn't here yet, defer (set as pending) and wait for browser token
    if (!is_valid_string(values[["browser_token"]])) {
      browser[["defer"]](list(
        type = "code",
        code = code,
        state = state,
        iss = iss,
        decrypted_payload = decrypted_payload,
        state_store_values = state_store_values,
        drop_response = drop_response,
        callback_validated = callback_validated
      ))
      return(invisible(NULL))
    }

    binding <- values[["browser_token"]]
    generation <- browser[["ack"]][["generation"]]
    consumed <- FALSE
    on_state_validated <- function(payload) {
      if (hooks[["can_apply"]](login_operation, "login")) {
        consumed <<- TRUE
        hooks[["retain_policy"]](payload)
      }
    }
    clear_failed_binding <- function() {
      # An exchange error ends this transaction only. A later login may
      # already be waiting for its own browser acknowledgment.
      if (
        consumed &&
          identical(browser[["ack"]][["generation"]], generation) &&
          identical(values[["browser_token"]], binding)
      ) {
        browser[["clear"]]()
      }
    }
    login_operation <- hooks[["begin"]](
      "login",
      source_token = values[["token"]],
      new_epoch = TRUE
    )

    # Sync, local fallback and worker results share the same ownership check.
    complete_login <- function(tok, shiny_session = NULL) {
      if (!isTRUE(hooks[["can_apply"]](login_operation, "login"))) {
        hooks[["finish"]](login_operation, "login")
        hooks[["discard"]](
          tok,
          shiny_session = shiny_session,
          cleanup = managed_cleanup,
          operation_epoch = login_operation[["epoch"]]
        )
      } else {
        hooks[["accept"]](
          tok,
          managed_context,
          callback_target_limits,
          callback_scope_narrowed,
          callback_requested_scopes,
          operation_epoch = login_operation[["epoch"]],
          shiny_session = shiny_session
        )
        values[["error"]] <- NULL
        values[["error_description"]] <- NULL
        values[["error_uri"]] <- NULL
        values[["token_stale"]] <- FALSE
        browser[["clear"]]()
        # Immediately re-issue a fresh browser token so that
        # subsequent manual logins can redirect on the first click.
        browser[["set"]]()
        # A successful login completes any prior reauth cycle
        values[["reauth_triggered"]] <- FALSE
        operations[["force_oidc_reauth"]] <- FALSE
        hooks[["finish"]](login_operation, "login")
      }
      if (!is.null(callback_parent)) {
        otel_end_async_parent(callback_parent, status = "ok")
      }
      invisible(NULL)
    }

    fail_login <- function(e, worker = FALSE) {
      failure_phase <- tryCatch(e[["phase"]], error = function(...) NULL) %||%
        if (worker) "async_token_exchange" else "sync_token_exchange"
      if (!is.null(callback_parent)) {
        otel_end_async_parent(callback_parent, status = "error", error = e)
      }
      if (!isTRUE(hooks[["can_apply"]](login_operation, "login"))) {
        hooks[["finish"]](login_operation, "login")
        return(invisible(NULL))
      }
      clear_failed_binding()
      hooks[["set_error"]](
        oauth_module_callback_failure_error_code(e),
        e,
        phase = failure_phase
      )
      try(
        {
          context <- list(
            provider = client@provider@name %||% NA_character_,
            issuer = client@provider@issuer %||% NA_character_,
            client_id_digest = string_digest(client@client_id),
            phase = failure_phase,
            error_class = paste(class(e), collapse = ", ")
          )
          if (worker) {
            context[["mirai_error_type"]] <- classify_mirai_error(e) %||%
              NA_character_
          }
          audit_event(
            "login_failed",
            context = context,
            shiny_session = if (worker) captured_shiny_session else NULL
          )
        },
        silent = TRUE
      )
      hooks[["finish"]](login_operation, "login")
      if (isTRUE(getOption("shinyOAuth.debug", FALSE))) {
        rlang::abort(message = conditionMessage(e), parent = e)
      }
    }

    tryCatch(
      {
        managed_context <- oauth_module_managed_context(
          .managed,
          client,
          state,
          values[["browser_token"]],
          decrypted_payload,
          state_store_values
        )
        if (!is.null(.managed[["begin_cleanup"]])) {
          managed_cleanup <- .managed[["begin_cleanup"]](managed_context[[
            "data"
          ]])
          managed_context[["cleanup"]] <- managed_cleanup
        }
        # A browser redirect creates a fresh Shiny session. Keep the sealed
        # permission policy with this callback, rather than relying on the session
        # that started reauthorization. Retain retry policy after state validation;
        # install credentials only after token validation and ownership checks.
        callback_target_limits <- NULL
        callback_scope_narrowed <- FALSE
        callback_requested_scopes <- NULL
        if (is.null(.managed)) {
          policy_payload <- if (is.null(decrypted_payload)) {
            state_payload_decrypt_validate(
              client,
              state,
              audit_success = FALSE
            )
          } else {
            state_payload_revalidate(
              client,
              decrypted_payload,
              audit_success = FALSE
            )
          }
          callback_scope_narrowed <- !is.null(policy_payload[[
            "configured_scopes"
          ]]) ||
            !is.null(policy_payload[["accepted_extra_scopes"]])
          callback_requested_scopes <- policy_payload[["scopes"]]
          if (!is.null(policy_payload[["target_limits"]])) {
            callback_target_limits <- validate_token_target_limits(
              client,
              connection_data_decode(policy_payload[["target_limits"]])
            )
          }
        }
        with_trace_id(
          callback_hint[["trace_id"]] %||% NULL,
          {
            async_fallback <- FALSE
            res <- if (isTRUE(async)) {
              # Use mirai to move work off the main thread. To avoid
              # cross-process cache visibility issues with client@state_store,
              # pre-decrypt the payload and prefetch+remove the state_store entry on the
              # main thread, and pass these to handle_callback.

              # Capture Shiny session context on the main thread for audit events
              # emitted from the async worker (which lacks reactive domain access)
              captured_shiny_session <- capture_shiny_session_context()
              parent_shiny_session <- normalize_shiny_session_context(
                captured_shiny_session
              )
              callback_parent <- otel_start_async_parent(
                "shinyOAuth.callback",
                attributes = otel_client_attributes(
                  client = client,
                  module_id = id,
                  shiny_session = parent_shiny_session,
                  async = TRUE,
                  phase = "callback",
                  extra = list(
                    oauth.introspect = isTRUE(client@introspect),
                    oauth.introspect_elements_count = otel_count_items(
                      client@introspect_elements %||% character(0)
                    ),
                    oauth.userinfo.required = isTRUE(
                      client@provider@userinfo_required
                    ),
                    oauth.userinfo.id_token_match_required = isTRUE(
                      client@provider@userinfo_id_token_match
                    ),
                    oauth.id_token.validation_enabled = isTRUE(
                      client@provider@id_token_validation
                    )
                  )
                ),
                parent = callback_hint[["parent"]] %||% NA
              )

              otel_with_active_span(
                callback_parent[["span"]],
                {
                  # Capture shinyOAuth.* options for propagation to the async worker.
                  # This ensures audit hooks, HTTP settings, and other options are
                  # available in the worker process.
                  captured_async_options <- capture_async_options()

                  pre_payload <- decrypted_payload
                  if (is.null(pre_payload)) {
                    pre_payload <- tryCatch(
                      with_otel_span(
                        "shinyOAuth.callback.validate",
                        {
                          payload <- state_payload_decrypt_validate(
                            client,
                            state,
                            shiny_session = captured_shiny_session,
                            audit_success = FALSE
                          )
                          if (
                            !is_valid_string(
                              callback_hint[["trace_id"]] %||%
                                NA_character_
                            )
                          ) {
                            otel_set_span_attributes(
                              attributes = list(
                                shinyoauth.trace_id = payload[[
                                  "trace_id",
                                  exact = TRUE
                                ]] %||%
                                  NULL
                              )
                            )
                          }
                          payload
                        },
                        attributes = otel_client_attributes(
                          client = client,
                          module_id = id,
                          shiny_session = captured_shiny_session,
                          async = TRUE,
                          phase = "callback.state_payload"
                        )
                      ),
                      error = function(e) {
                        hooks[["set_error"]](
                          oauth_module_callback_failure_error_code(e),
                          e,
                          phase = "async_payload_validation"
                        )
                        rethrow_with_context(
                          e,
                          phase = "async_payload_validation"
                        )
                      }
                    )
                  }

                  captured_trace_id <- pre_payload[[
                    "trace_id",
                    exact = TRUE
                  ]] %||%
                    resolve_trace_id()

                  with_trace_id(
                    captured_trace_id,
                    {
                      if (
                        !is_valid_string(
                          callback_hint[["trace_id"]] %||%
                            NA_character_
                        )
                      ) {
                        otel_set_span_attributes(
                          span = callback_parent[["span"]],
                          attributes = list(
                            shinyoauth.trace_id = captured_trace_id
                          )
                        )
                      }

                      # Capture the browser token value on the main thread to avoid
                      # touching reactive values inside the worker.
                      captured_browser_token <- tryCatch(
                        shiny::isolate(values[["browser_token"]]),
                        error = function(...) values[["browser_token"]]
                      )

                      pre_state <- state_store_values
                      if (is.null(pre_state)) {
                        pre_state <- tryCatch(
                          with_otel_span(
                            "shinyOAuth.callback.validate",
                            {
                              state_store_get(
                                client,
                                pre_payload[["state"]],
                                shiny_session = captured_shiny_session
                              )
                            },
                            attributes = otel_client_attributes(
                              client = client,
                              module_id = id,
                              shiny_session = captured_shiny_session,
                              async = TRUE,
                              phase = "callback.state_store_lookup"
                            )
                          ),
                          error = function(e) {
                            hooks[["set_error"]](
                              oauth_module_callback_failure_error_code(e),
                              e,
                              phase = "async_state_store_lookup"
                            )
                            rethrow_with_context(
                              e,
                              phase = "async_state_store_lookup"
                            )
                          }
                        )

                        tryCatch(
                          with_otel_span(
                            "shinyOAuth.callback.validate",
                            {
                              tryCatch(
                                validate_browser_token(
                                  captured_browser_token
                                ),
                                error = function(e) {
                                  err_invalid_state(
                                    "Invalid browser token",
                                    context = list(
                                      original_error_class = paste(
                                        class(e),
                                        collapse = ", "
                                      )
                                    )
                                  )
                                }
                              )
                              if (
                                !constant_time_compare(
                                  pre_state[["browser_token"]],
                                  captured_browser_token
                                )
                              ) {
                                err_invalid_state("Browser token mismatch")
                              }
                            },
                            attributes = otel_client_attributes(
                              client = client,
                              module_id = id,
                              shiny_session = captured_shiny_session,
                              async = TRUE,
                              phase = "callback.browser_token_validation"
                            )
                          ),
                          error = function(e) {
                            try(
                              audit_event(
                                "callback_validation_failed",
                                context = list(
                                  provider = client@provider@name %||%
                                    NA_character_,
                                  issuer = client@provider@issuer %||%
                                    NA_character_,
                                  client_id_digest = string_digest(
                                    client@client_id
                                  ),
                                  state_digest = string_digest(
                                    pre_payload[["state"]] %||%
                                      NA_character_
                                  ),
                                  browser_token_digest = string_digest(
                                    captured_browser_token %||%
                                      NA_character_
                                  ),
                                  error_class = paste(
                                    class(e),
                                    collapse = ", "
                                  ),
                                  phase = "browser_token_validation"
                                ),
                                shiny_session = captured_shiny_session
                              ),
                              silent = TRUE
                            )
                            hooks[["set_error"]](
                              oauth_module_callback_failure_error_code(e),
                              e,
                              phase = "browser_token_validation"
                            )
                            rethrow_with_context(
                              e,
                              phase = "browser_token_validation"
                            )
                          }
                        )

                        pre_state <- tryCatch(
                          with_otel_span(
                            "shinyOAuth.callback.validate",
                            {
                              state_store_consume_checked(
                                client,
                                pre_payload[["state"]],
                                expected_record = pre_state,
                                shiny_session = captured_shiny_session,
                                .transaction_context = managed_context[[
                                  "json"
                                ]],
                                .transaction_context_digest = pre_payload[[
                                  "transaction_context_digest"
                                ]],
                                .state_payload = pre_payload
                              )
                            },
                            attributes = otel_client_attributes(
                              client = client,
                              module_id = id,
                              shiny_session = captured_shiny_session,
                              async = TRUE,
                              phase = "callback.state_store_consume"
                            )
                          ),
                          error = function(e) {
                            hooks[["set_error"]](
                              oauth_module_callback_failure_error_code(e),
                              e,
                              phase = "async_state_store_lookup"
                            )
                            rethrow_with_context(
                              e,
                              phase = "async_state_store_lookup"
                            )
                          }
                        )
                      }
                      on_state_validated(pre_payload)
                      # Build a serialization-safe client for the worker.
                      # The state_store is already consumed on the main thread, so
                      # prepare_client_for_worker() replaces it with a lightweight
                      # serializable dummy and checks worker safety/serialization.
                      client_for_worker <- prepare_client_for_worker(client)
                      async_fallback <- is.null(client_for_worker)

                      if (async_fallback) {
                        warn_async_worker_fallback()
                        # Fall back to synchronous execution using pre-computed values
                        # (state_store was already consumed above, so we must use
                        # handle_callback_internal with the pre-fetched data)
                        handle_callback_internal(
                          oauth_client = client,
                          code = code,
                          payload = state,
                          browser_token = captured_browser_token,
                          decrypted_payload = pre_payload,
                          state_store_values = pre_state,
                          shiny_session = captured_shiny_session,
                          .transaction_context = managed_context[["json"]]
                        )
                      } else {
                        # Use namespace-qualified calls to avoid passing function closures to mirai
                        # (functions carry their enclosing environments, causing serialization overhead)
                        async_dispatch(
                          expr = quote({
                            .ns <- asNamespace("shinyOAuth")
                            if (!is.null(dpop_state)) {
                              attr(
                                client_for_worker,
                                "shinyOAuth.dpop_nonce"
                              ) <- dpop_state
                            }
                            # Restore shinyOAuth.* options in the async worker
                            .ns[["with_trace_id"]](captured_trace_id, {
                              .ns[["with_async_options"]](
                                captured_async_options,
                                {
                                  # Set async context so errors include session info with is_async = TRUE
                                  .ns[["with_async_session_context"]](
                                    captured_shiny_session,
                                    {
                                      .ns[["handle_callback_internal"]](
                                        oauth_client = client_for_worker,
                                        code = code,
                                        payload = state,
                                        browser_token = captured_browser_token,
                                        decrypted_payload = pre_payload,
                                        state_store_values = pre_state,
                                        shiny_session = captured_shiny_session,
                                        .transaction_context = captured_managed_context
                                      )
                                    }
                                  )
                                }
                              )
                            })
                          }),
                          args = list(
                            captured_trace_id = captured_trace_id,
                            captured_async_options = captured_async_options,
                            captured_shiny_session = captured_shiny_session,
                            client_for_worker = client_for_worker,
                            dpop_state = dpop_worker_nonce(client),
                            code = code,
                            state = state,
                            captured_browser_token = captured_browser_token,
                            captured_managed_context = managed_context[[
                              "json"
                            ]],
                            pre_payload = pre_payload,
                            pre_state = pre_state
                          ),
                          otel_context = list(
                            headers = callback_parent[["headers"]],
                            worker_span_name = "shinyOAuth.callback.worker",
                            shiny_session = captured_shiny_session,
                            attributes = otel_client_attributes(
                              client = client,
                              module_id = id,
                              shiny_session = captured_shiny_session,
                              async = TRUE,
                              phase = "callback.worker"
                            )
                          )
                        )
                      }
                    }
                  )
                }
              )
            } else {
              if (
                !is.null(.managed) ||
                  callback_scope_narrowed ||
                  isTRUE(callback_validated) ||
                  identical(
                    client@authorization_server_mode,
                    "multi_redirect_uri"
                  ) ||
                  !is.null(decrypted_payload) ||
                  !is.null(state_store_values)
              ) {
                handle_callback_internal(
                  oauth_client = client,
                  code = code,
                  payload = state,
                  browser_token = values[["browser_token"]],
                  decrypted_payload = decrypted_payload,
                  state_store_values = state_store_values,
                  .transaction_context = managed_context[["json"]],
                  .on_state_validated = on_state_validated
                )
              } else {
                handle_direct_callback(
                  oauth_client = client,
                  code = code,
                  payload = state,
                  browser_token = binding,
                  iss = iss,
                  on_state_validated = on_state_validated
                )
              }
            }

            # Handle async/sync
            if (isTRUE(async) && !isTRUE(async_fallback)) {
              # Mark that we exercised the async pathway (testing aid)
              values[["last_login_async_used"]] <- TRUE

              res |>
                promises::then(function(raw) {
                  # Retain credentials before replay: strict warning policy
                  # can reject an otherwise successful worker result.
                  tok <- if (
                    is.list(raw) && isTRUE(raw[[".shinyOAuth_async_wrapped"]])
                  ) {
                    raw[["value"]]
                  } else {
                    raw
                  }
                  tok <- tryCatch(
                    replay_async_conditions(raw),
                    error = function(e) {
                      hooks[["discard"]](
                        tok,
                        shiny_session = captured_shiny_session,
                        cleanup = managed_cleanup,
                        operation_epoch = login_operation[["epoch"]]
                      )
                      stop(e)
                    }
                  )
                  complete_login(tok, captured_shiny_session)
                }) |>
                promises::catch(function(e) fail_login(e, worker = TRUE)) |>
                promises::finally(function() {
                  if (!is.null(managed_cleanup)) managed_cleanup[["finish"]]()
                })
              cleanup_deferred <- TRUE
            } else {
              complete_login(res)
            }
          }
        )
      },
      error = fail_login
    )

    invisible(NULL)
  }

  .handle_callback
}
