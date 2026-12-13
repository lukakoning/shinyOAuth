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
create_code_handler <- function(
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

  # The returned function belongs to this session. Both fresh and resumed
  # callbacks arrive here after routing.
  function(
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

    callback <- list(
      type = "code",
      code = code,
      state = state,
      iss = iss,
      decrypted_payload = decrypted_payload,
      state_store_values = state_store_values,
      drop_response = drop_response,
      callback_validated = callback_validated
    )
    binding <- values[["browser_token"]]
    if (!is_valid_string(binding)) {
      browser[["defer"]](callback)
      return(invisible(NULL))
    }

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
            res <- if (isTRUE(async)) {
              captured_shiny_session <- capture_shiny_session_context()
              callback_parent <- start_worker_callback_span(
                client,
                id,
                captured_shiny_session,
                callback_hint
              )
              otel_with_active_span(
                callback_parent[["span"]],
                dispatch_module_callback(
                  client,
                  id,
                  callback,
                  browser_token = tryCatch(
                    shiny::isolate(values[["browser_token"]]),
                    error = function(...) values[["browser_token"]]
                  ),
                  transaction_context = managed_context[["json"]],
                  shiny_session = captured_shiny_session,
                  parent = callback_parent,
                  trace_seeded = is_valid_string(
                    callback_hint[["trace_id"]] %||% NA_character_
                  ),
                  set_error = hooks[["set_error"]],
                  on_state_validated = on_state_validated
                )
              )
            } else {
              # The module already checked the issuer before deferring or
              # consuming the callback. A plain query also uses the public
              # transport checks and trace context.
              direct <- is.null(.managed) &&
                !callback_scope_narrowed &&
                !isTRUE(callback_validated) &&
                !identical(
                  client@authorization_server_mode,
                  "multi_redirect_uri"
                ) &&
                is.null(decrypted_payload) &&
                is.null(state_store_values)
              direct_hint <- if (direct) {
                validate_direct_callback(client, code, state, binding, iss)
                callback_hint
              }
              with_callback_trace(client, direct_hint, NULL, {
                complete_authorization(
                  oauth_client = client,
                  code = code,
                  payload = state,
                  browser_token = if (direct) {
                    binding
                  } else {
                    values[["browser_token"]]
                  },
                  decrypted_payload = decrypted_payload,
                  state_store_values = state_store_values,
                  trace_id_seeded = is_valid_string(
                    direct_hint[["trace_id"]] %||% NA_character_
                  ),
                  .transaction_context = managed_context[["json"]],
                  .on_state_validated = on_state_validated
                )
              })
            }

            # A local fallback returns a token immediately.
            if (isTRUE(async) && promises::is.promise(res)) {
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
}
