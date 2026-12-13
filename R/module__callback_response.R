# 1 Signed and error responses -------------------------------------------------

#' Handle signed responses and authorization errors
#'
#' Verify signed responses and route normalized results to the same code and
#' error handlers used by direct and deferred callbacks.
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
#' @return Functions for code, error, signed and previously verified
#'   responses.
#' @keywords internal
#' @noRd
module_callback_handlers <- function(
  client,
  session,
  values,
  config,
  browser,
  operations,
  hooks
) {
  async <- config[["async"]]
  .managed <- config[["managed"]]
  tab_title_replacement <- config[["tab_title_replacement"]]
  tab_title_cleaning <- config[["tab_title_cleaning"]]

  # Internal helper: run callback issuer enforcement and convert failures
  # into module error state. Used by `.handle_callback()` and
  # `.handle_error_response()`.
  # @param iss Optional issuer returned on the callback.
  # @return `TRUE` when issuer validation succeeds, otherwise `FALSE` after
  #   recording module error state.
  .enforce_callback_issuer_or_set_error <- function(iss = NULL) {
    tryCatch(
      {
        enforce_callback_issuer(
          oauth_client = client,
          iss = iss
        )
        TRUE
      },
      error = function(e) {
        error_context <- tryCatch(e[["context"]], error = function(...) {
          NULL
        })
        callback_error <- error_context[["callback_error"]] %||%
          "callback_iss_validation_error"
        expected_issuer <- client@provider@issuer %||% NA_character_

        hooks[["set_error"]](
          callback_error,
          e,
          phase = "callback_iss_validation"
        )

        audit_name <- switch(
          callback_error,
          issuer_missing = "callback_iss_missing",
          issuer_mismatch = "callback_iss_mismatch",
          "callback_iss_validation_failed"
        )
        try(
          audit_event(
            audit_name,
            context = compact_list(list(
              provider = client@provider@name %||% NA_character_,
              expected_issuer = expected_issuer,
              callback_issuer = iss %||% NULL,
              expected_issuer_digest = string_digest(expected_issuer),
              callback_issuer_digest = string_digest(iss),
              client_id_digest = string_digest(client@client_id),
              error_class = paste(class(e), collapse = ", ")
            ))
          ),
          silent = TRUE
        )
        FALSE
      }
    )
  }

  .handle_callback <- module_code_callback(
    client,
    session,
    values,
    config,
    browser,
    operations,
    hooks,
    enforce_issuer = .enforce_callback_issuer_or_set_error
  )

  # Internal helper: recheck a cached normalized JARM response before it is
  # resumed from the POST bridge or a pending callback wait.
  .resume_cached_jarm_response <- function(
    normalized_response,
    decrypted_payload = NULL,
    phase = "callback_response_validation",
    drop_response = FALSE
  ) {
    normalized <- tryCatch(
      revalidate_cached_jarm_response(client, normalized_response),
      error = function(e) {
        clear_oauth_module_callback_query(
          session,
          tab_title_replacement,
          tab_title_cleaning,
          drop_response = drop_response
        )
        hooks[["set_error"]](
          oauth_module_callback_failure_error_code(e),
          e,
          phase = phase
        )
        try(
          audit_event(
            "callback_validation_failed",
            context = list(
              provider = client@provider@name %||% NA_character_,
              issuer = client@provider@issuer %||% NA_character_,
              client_id_digest = string_digest(client@client_id),
              state_digest = NA_character_,
              error_class = paste(class(e), collapse = ", "),
              phase = phase
            )
          ),
          silent = TRUE
        )
        NULL
      }
    )
    if (is.null(normalized)) {
      return(invisible(NULL))
    }

    if (!is_valid_string(values[["browser_token"]])) {
      clear_oauth_module_callback_query(
        session,
        tab_title_replacement,
        tab_title_cleaning,
        drop_response = drop_response
      )
      browser[["defer"]](list(
        type = "jarm",
        normalized_response = normalized,
        decrypted_payload = decrypted_payload,
        drop_response = drop_response
      ))
      return(invisible(NULL))
    }

    if (identical(normalized[["type"]], "error")) {
      clear_oauth_module_callback_query(
        session,
        tab_title_replacement,
        tab_title_cleaning,
        drop_response = drop_response
      )
      .handle_error_response(
        error = normalized[["error"]],
        error_description = normalized[["error_description"]],
        error_uri = normalized[["error_uri"]],
        state = normalized[["state"]],
        iss = normalized[["iss"]] %||% NULL,
        decrypted_payload = decrypted_payload
      )
      return(invisible(NULL))
    }

    .handle_callback(
      code = normalized[["code"]],
      state = normalized[["state"]],
      iss = normalized[["iss"]] %||% NULL,
      decrypted_payload = decrypted_payload,
      drop_response = drop_response,
      callback_validated = TRUE
    )
    invisible(NULL)
  }

  # Internal helper: validate one JARM callback response and dispatch the
  # normalized result into the existing error or code callback path.
  # @param response Raw compact JARM JWT from the callback transport.
  # @param phase Phase label used for module error reporting and auditing.
  # @return No return value; updates module state or delegates to existing
  #   callback handlers.
  .handle_jarm_response <- function(
    response,
    transport = c("query", "form_post"),
    outer_iss = NULL,
    decrypted_payload = NULL,
    phase = "callback_response_validation",
    drop_response = FALSE
  ) {
    transport <- match.arg(transport)
    drop_response <- isTRUE(drop_response) || identical(transport, "query")

    authenticated_state_payload <- decrypted_payload
    authenticate_jarm_state <- function(state) {
      authenticated_state_payload <<- if (is.null(decrypted_payload)) {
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
      authenticated_state_payload
    }

    operation <- NULL
    jarm_browser_generation <- browser[["ack"]][["generation"]]
    fail <- function(e) {
      clear_oauth_module_callback_query(
        session,
        tab_title_replacement,
        tab_title_cleaning,
        drop_response = drop_response
      )
      hooks[["set_error"]](
        oauth_module_callback_failure_error_code(e),
        e,
        phase = phase
      )
      try(
        audit_event(
          "callback_validation_failed",
          context = list(
            provider = client@provider@name %||% NA_character_,
            issuer = client@provider@issuer %||% NA_character_,
            client_id_digest = string_digest(client@client_id),
            state_digest = NA_character_,
            error_class = paste(class(e), collapse = ", "),
            phase = phase
          )
        ),
        silent = TRUE
      )
      NULL
    }
    report_failure <- function(e) {
      if (
        (is.null(operation) ||
          hooks[["can_apply"]](operation, "jarm")) &&
          identical(jarm_browser_generation, browser[["ack"]][["generation"]])
      ) {
        fail(e)
      }
      if (!is.null(operation)) {
        hooks[["finish"]](operation, "jarm")
      }
      invisible(NULL)
    }
    normalized <- tryCatch(
      validate_jarm_response(
        client,
        response,
        transport = transport,
        outer_iss = outer_iss,
        authenticate_state = authenticate_jarm_state,
        .defer_signature = isTRUE(async)
      ),
      error = report_failure
    )
    if (is.null(normalized)) {
      return(invisible(NULL))
    }
    if (isTRUE(async)) {
      # Local shape/issuer/state checks have passed. Only signature/key work
      # crosses the worker boundary; logical state remains browser-bound.
      operation <- hooks[["begin"]](
        "jarm",
        source_token = values[["token"]],
        new_epoch = TRUE
      )
      return(tryCatch(
        {
          worker <- prepare_client_for_worker(client)
          dispatch <- async_dispatch
          if (is.null(worker)) {
            warn_async_worker_fallback()
            worker <- client
            dispatch <- dispatch_in_current_process
          }
          dispatch(
            quote({
              .ns <- asNamespace("shinyOAuth")
              .ns[["with_async_options"]](captured_options, {
                .ns[["with_async_session_context"]](captured_session, {
                  .ns[["verify_jarm_signature"]](
                    worker,
                    preflight[["jwt_str"]],
                    preflight[["alg"]],
                    preflight[["kid"]]
                  )
                  .ns[["validate_jarm_claims"]](
                    worker,
                    preflight[["claims"]],
                    prechecked = preflight[["prechecked"]]
                  )
                })
              })
            }),
            args = list(
              worker = worker,
              preflight = normalized,
              captured_options = capture_async_options(),
              captured_session = capture_shiny_session_context()
            )
          ) |>
            promises::then(function(raw) {
              if (
                !hooks[["can_apply"]](operation, "jarm") ||
                  !identical(
                    jarm_browser_generation,
                    browser[["ack"]][["generation"]]
                  )
              ) {
                hooks[["finish"]](operation, "jarm")
                return(invisible(NULL))
              }
              result <- replay_async_conditions(raw)
              hooks[["finish"]](operation, "jarm")
              .resume_cached_jarm_response(
                result,
                authenticated_state_payload,
                phase = phase,
                drop_response = drop_response
              )
            }) |>
            promises::catch(report_failure)
        },
        error = report_failure
      ))
    }
    .resume_cached_jarm_response(
      normalized,
      authenticated_state_payload,
      phase = phase,
      drop_response = drop_response
    )
    invisible(NULL)
  }

  # Internal helper: handle a provider-supplied error callback after state
  # validation. Used by `.process_query()` for `?error=...` callback URLs.
  # @param error Provider-supplied OAuth error code.
  # @param error_description Optional provider-supplied description.
  # @param error_uri Optional provider-supplied documentation URL.
  # @param state Callback state value.
  # @param iss Optional callback issuer.
  # @return No return value; either records module error state or stages
  #   pending callback work.
  .handle_error_response <- function(
    error,
    error_description,
    error_uri,
    state,
    iss = NULL,
    decrypted_payload = NULL,
    state_store_values = NULL
  ) {
    if (!isTRUE(.enforce_callback_issuer_or_set_error(iss))) {
      return(invisible(NULL))
    }

    # Mirror the code-callback path: wait for the browser token before
    # consuming state or surfacing provider-controlled error text.
    if (!is_valid_string(values[["browser_token"]])) {
      browser[["defer"]](list(
        type = "error",
        error = error,
        error_description = error_description,
        error_uri = error_uri,
        state = state,
        iss = iss,
        decrypted_payload = decrypted_payload,
        state_store_values = state_store_values
      ))
      return(invisible(NULL))
    }

    # Security: treat provider error callbacks as valid only when state is
    # present and can be successfully validated/consumed.
    state_ok <- tryCatch(
      {
        if (!is_valid_string(state)) {
          err_invalid_state("Callback missing state payload")
        }
        # strict = TRUE makes validation failures propagate so we can reject
        # the callback instead of surfacing an unbound provider error.
        state_was_preconsumed <- !is.null(decrypted_payload) &&
          !is.null(state_store_values)
        consumed_state <- if (
          !is.null(decrypted_payload) && !is.null(state_store_values)
        ) {
          cached_payload <- state_payload_revalidate(
            client,
            decrypted_payload,
            audit_success = FALSE
          )
          with_trace_id(
            cached_payload[["trace_id"]] %||% NULL,
            try(
              audit_event(
                "error_state_consumed",
                context = list(
                  provider = client@provider@name %||% NA_character_,
                  issuer = client@provider@issuer %||% NA_character_,
                  client_id_digest = string_digest(client@client_id),
                  state_digest = string_digest(cached_payload[[
                    "state",
                    exact = TRUE
                  ]])
                )
              ),
              silent = TRUE
            )
          )
          list(
            payload = cached_payload,
            state_store_values = state_store_values
          )
        } else {
          .consume_error_state(
            state,
            strict = TRUE,
            decrypted_payload = decrypted_payload,
            consume = FALSE
          )
        }
        .validate_error_response_browser_token(consumed_state)
        managed_context <- oauth_module_managed_context(
          .managed,
          client,
          state,
          values[["browser_token"]],
          consumed_state[["payload"]],
          consumed_state[["state_store_values"]]
        )
        if (!isTRUE(state_was_preconsumed)) {
          consumed_state <- .consume_error_state(
            state,
            strict = TRUE,
            decrypted_payload = consumed_state[["payload"]],
            consume = TRUE,
            managed_context = managed_context,
            expected_record = consumed_state[["state_store_values"]]
          )
        }
        if (!is.null(.managed)) {
          .managed[["cancel"]](managed_context[["data"]])
        }
        hooks[["retain_policy"]](consumed_state[["payload"]])
        TRUE
      },
      error = function(e) {
        hooks[["set_error"]](
          "invalid_state",
          e,
          phase = "error_response_state_validation"
        )
        FALSE
      }
    )

    if (!isTRUE(state_ok)) {
      return(invisible(NULL))
    }

    # The verified transaction has finished. Retire only its binding so retries
    # do not retain a new marker cookie for every completed error response.
    browser[["clear"]]()

    # State validated and consumed: now surface provider error.
    # Keep the raw value in deferred state so replay/resume paths preserve
    # provider error context, but sanitize before surfacing it to callers.
    error_uri <- sanitize_callback_error_uri(error_uri, client@provider)
    values[["error"]] <- error
    values[["error_description"]] <- if (allow_expose_error_body()) {
      sanitize_diagnostic_text(error_description)
    } else {
      NULL
    }
    values[["error_uri"]] <- error_uri %||% NULL
    invisible(NULL)
  }

  # Internal helper: decrypt, validate, and consume state for an error
  # callback. Used by `.handle_error_response()` so provider error text is
  # only trusted after state binding succeeds.
  # @param state Encrypted callback state payload.
  # @param strict Whether failures should be rethrown instead of converted to
  #   `FALSE`.
  # @param decrypted_payload Optional pre-decrypted state payload.
  # @param consume Whether to consume the state-store entry. Use `FALSE` for
  #   the pre-browser-token lookup and `TRUE` after browser binding succeeds.
  # @return Consumed state bundle on success, otherwise `FALSE` when
  #   `strict` is `FALSE`.
  .consume_error_state <- function(
    state,
    strict = FALSE,
    decrypted_payload = NULL,
    consume = TRUE,
    managed_context = NULL,
    expected_record = NULL
  ) {
    payload <- NULL
    state_store_values <- NULL
    consumed <- tryCatch(
      {
        # Decrypt and validate the state payload
        payload <- if (is.null(decrypted_payload)) {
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
        with_trace_id(
          payload[["trace_id"]] %||% NULL,
          {
            if (isTRUE(consume)) {
              # Consume the state store entry (single-use enforcement)
              state_store_values <- if (
                is.null(.managed) &&
                  !identical(client@state_transport, "reference")
              ) {
                state_store_get_remove(client, payload[["state"]])
              } else {
                state_store_consume_checked(
                  client,
                  payload[["state"]],
                  expected_record = expected_record %||%
                    state_store_get(
                      client,
                      payload[["state"]]
                    ),
                  .transaction_context = managed_context[["json"]],
                  .transaction_context_digest = payload[[
                    "transaction_context_digest"
                  ]],
                  .state_payload = payload
                )
              }

              # Audit success using the logical state digest for correlation.
              try(
                audit_event(
                  "error_state_consumed",
                  context = list(
                    provider = client@provider@name %||% NA_character_,
                    issuer = client@provider@issuer %||% NA_character_,
                    client_id_digest = string_digest(client@client_id),
                    state_digest = string_digest(payload[[
                      "state",
                      exact = TRUE
                    ]])
                  )
                ),
                silent = TRUE
              )
            } else {
              state_store_values <- state_store_get(
                client,
                payload[["state"]]
              )
              state_reference_verify_record(
                client,
                payload,
                state_store_values
              )
            }
          }
        )

        list(
          payload = payload,
          state_store_values = state_store_values
        )
      },
      error = function(e) {
        event_trace_id <- if (!is.null(payload)) {
          payload[["trace_id"]] %||% NULL
        } else {
          tryCatch(
            e[["trace_id"]],
            error = function(...) NULL
          )
        }
        state_digest <- if (
          !is.null(payload) &&
            is_valid_string(payload[["state"]])
        ) {
          string_digest(payload[["state"]])
        } else {
          string_digest(state %||% NA_character_)
        }

        # State consumption failed; always emit audit.
        try(
          with_trace_id(
            event_trace_id,
            audit_event(
              "error_state_consumption_failed",
              context = list(
                provider = client@provider@name %||% NA_character_,
                issuer = client@provider@issuer %||% NA_character_,
                client_id_digest = string_digest(client@client_id),
                state_digest = state_digest,
                error_class = paste(class(e), collapse = ", "),
                error_message = conditionMessage(e)
              )
            )
          ),
          silent = TRUE
        )

        if (isTRUE(strict)) {
          rlang::abort(message = conditionMessage(e), parent = e)
        }

        FALSE
      }
    )

    invisible(consumed)
  }

  # Internal helper: validate that the browser token for an error callback
  # matches stored state. Used by `.handle_error_response()` after state has
  # been consumed.
  # @param consumed_state State payload or store bundle returned by
  #   `.consume_error_state()`.
  # @return `TRUE` when browser-token validation succeeds; otherwise this
  #   helper signals invalid state.
  .validate_error_response_browser_token <- function(consumed_state) {
    payload <- consumed_state[["payload"]]
    state_store_values <- consumed_state[["state_store_values"]]
    state_reference_verify_record(client, payload, state_store_values)

    validated <- tryCatch(
      {
        with_trace_id(
          payload[["trace_id"]] %||% NULL,
          {
            tryCatch(
              validate_browser_token(values[["browser_token"]]),
              error = function(e) {
                err_invalid_state(
                  "Invalid browser token",
                  context = list(
                    original_error_class = paste(class(e), collapse = ", ")
                  )
                )
              }
            )

            if (
              !constant_time_compare(
                state_store_values[["browser_token"]],
                values[["browser_token"]]
              )
            ) {
              err_invalid_state("Browser token mismatch")
            }

            TRUE
          }
        )
      },
      error = function(e) {
        try(
          with_trace_id(
            payload[["trace_id"]] %||% NULL,
            audit_event(
              "callback_validation_failed",
              context = list(
                provider = client@provider@name %||% NA_character_,
                issuer = client@provider@issuer %||% NA_character_,
                client_id_digest = string_digest(client@client_id),
                state_digest = string_digest(
                  payload[["state"]] %||% NA_character_
                ),
                browser_token_digest = string_digest(
                  values[["browser_token"]] %||% NA_character_
                ),
                error_class = paste(class(e), collapse = ", "),
                phase = "browser_token_validation"
              )
            )
          ),
          silent = TRUE
        )
        rethrow_with_context(e)
      }
    )

    invisible(validated)
  }

  list(
    code = .handle_callback,
    error = .handle_error_response,
    jarm = .handle_jarm_response,
    resume_jarm = .resume_cached_jarm_response
  )
}
