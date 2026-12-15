# 1 Browser binding ------------------------------------------------------------

#' Bind a Shiny login to the browser
#'
#' Install the input observers once per session. A pending callback is
#' attached to both the authorization epoch and the current browser
#' generation.
#'
#' @param session The Shiny module session.
#' @param input The module inputs.
#' @param client The [OAuthClient] for this login.
#' @param id The module ID.
#' @param values Reactive login state.
#' @param auth_operations Current authorization operations.
#' @param cookie Browser cookie path and SameSite policy.
#' @param set_error Record an error in the module.
#' @return Binding operations and the current acknowledgment state.
#' @keywords internal
#' @noRd
module_browser_controller <- function(
  session,
  input,
  client,
  id,
  values,
  auth_operations,
  cookie,
  set_error
) {
  # Manage a first-party cookie marker plus an origin-scoped binding record.
  # Only the binding token is mirrored into input[["shinyOAuth_sid"]]; the marker
  # alone cannot restore the binding on another origin.
  shiny::observeEvent(
    TRUE,
    {
      set_browser_token()
    },
    once = TRUE
  )

  # Mirror input to values[["browser_token"]] with validation and auto-repair
  shiny::observeEvent(
    input[["shinyOAuth_sid"]],
    {
      if (!isTRUE(browser_ack[["accept_input"]])) {
        return(invisible(NULL))
      }
      tok <- input[["shinyOAuth_sid"]]
      # In test/interactive mode when skip_browser_token is enabled, keep the
      # synthetic sentinel and do not clobber it on initial NULL input.
      if (isTRUE(allow_skip_browser_token()) && !is_valid_string(tok)) {
        return(invisible(NULL))
      }
      # Validate incoming token; if invalid, request regeneration and audit
      is_valid <- FALSE
      if (!is.null(tok)) {
        is_valid <- tryCatch(
          {
            validate_browser_token(tok)
            TRUE
          },
          error = function(e) FALSE
        )
      }
      if (is_valid) {
        values[["browser_token"]] <- tok
      } else {
        # Do not accept invalid tokens; attempt regeneration via JS and audit once
        values[["browser_token"]] <- NULL
        # Emit an audit trail entry for visibility (no sensitive values)
        len <- tryCatch(
          if (is.character(tok) && length(tok) == 1L) {
            nchar(tok, type = "bytes")
          } else {
            NA_integer_
          },
          error = function(...) NA_integer_
        )
        try(
          audit_event(
            "invalid_browser_token",
            context = list(
              provider = client@provider@name %||% NA_character_,
              issuer = client@provider@issuer %||% NA_character_,
              client_id_digest = string_digest(client@client_id),
              reason = "validation_failed",
              length = len
            )
          ),
          silent = TRUE
        )
        # Ask browser to (re)issue a proper cookie
        set_browser_token()
      }
    },
    ignoreInit = FALSE
  )

  # Observe cookie/WebCrypto errors reported by the injected JS. If cookies
  # are blocked or WebCrypto is unavailable, authentication can't proceed.
  shiny::observeEvent(
    input[["shinyOAuth_cookie_error"]],
    {
      reason <- input[["shinyOAuth_cookie_error"]]
      if (
        !is.character(reason) ||
          length(reason) != 1L ||
          is.na(reason) ||
          !reason %in%
            c(
              "webcrypto_unavailable",
              "samesite_none_requires_https",
              "cookie_unavailable",
              "storage_unavailable"
            )
      ) {
        reason <- "unknown"
      }

      # Surface a stable machine code and a concise description (do not show
      # description directly to end users; app authors can decide how to render).
      values[["error"]] <- "browser_cookie_error"
      values[["error_description"]] <- sprintf(
        "Browser cookie/storage/WebCrypto error: %s. Cookies, session storage, and Web Crypto must be available; authentication cannot proceed.",
        reason %||% "unknown"
      )

      # Stop any pending login loop to avoid repeated redirects while the
      # browser cannot store/read the cookie.
      values[["pending_login"]] <- FALSE
      if (!is.null(browser_ack[["reject"]])) {
        browser_ack[["reject"]](simpleError("Browser cookie unavailable"))
        browser_ack[["reject"]] <- NULL
        browser_ack[["resolve"]] <- NULL
      }

      # Emit an audit event with safe context
      proto <- tryCatch(
        session[["clientData"]][["url_protocol"]] %||% NA_character_,
        error = function(...) NA_character_
      )
      try(
        audit_event(
          "browser_cookie_error",
          context = list(
            provider = client@provider@name %||% NA_character_,
            issuer = client@provider@issuer %||% NA_character_,
            client_id_digest = string_digest(client@client_id),
            reason = reason %||% NA_character_,
            url_protocol = proto
          )
        ),
        silent = TRUE
      )
    },
    ignoreInit = TRUE,
    once = TRUE
  )

  # Internal helper: compute browser-token cookie settings and ask the
  # browser to set the token. Used on first load, before login, and after
  # logout.
  # @return No return value; computes cookie settings and asks the browser to
  #   set the token.
  set_browser_token <- function(request_id = NULL, token = NULL) {
    browser_ack[["accept_input"]] <- TRUE
    # Max age (sec); defaults to 300s (5 min) if state_store TTL is unavailable
    max_age_sec <- client_state_store_max_age(client)
    instance <- build_oauth_module_browser_token_instance(
      session,
      id,
      client@redirect_uri
    )

    send_oauth_module_set_browser_token(
      session = session,
      instance = instance,
      max_age_ms = max_age_sec * 1000,
      same_site = cookie[["same_site"]],
      path = cookie[["path"]],
      request_id = request_id,
      token = token
    )
  }

  # Select the binding on the server for every new login. A request identifier
  # alone does not prevent a client from adopting a disclosed browser token.
  # The acknowledgment confirms delivery; it is not cookie-possession proof.
  browser_ack <- new.env(parent = emptyenv())
  browser_ack[["generation"]] <- 0L
  browser_ack[["accept_input"]] <- TRUE

  # Deferred responses belong to the authentication lifecycle and browser
  # binding that received them, including already-validated JARM responses.
  defer_callback <- function(callback) {
    callback[["auth_epoch"]] <- auth_operations[["epoch"]]
    callback[["browser_generation"]] <- browser_ack[["generation"]]
    values[["pending_callback"]] <- callback
    invisible(NULL)
  }

  # A browser token can resume only a callback queued for this login and
  # binding. Remove it before delivery so a second input cannot replay it.
  take_pending_callback <- function() {
    callback <- values[["pending_callback"]]
    if (is.null(callback)) {
      return(NULL)
    }
    current <- isTRUE(auth_operations[["session_active"]]) &&
      identical(callback[["auth_epoch"]], auth_operations[["epoch"]]) &&
      identical(callback[["browser_generation"]], browser_ack[["generation"]])
    if (current && !is_valid_string(values[["browser_token"]])) {
      return(NULL)
    }
    values[["pending_callback"]] <- NULL
    if (current) callback
  }

  with_fresh_browser_token <- function(body) {
    values[["pending_callback"]] <- NULL
    browser_ack[["generation"]] <- browser_ack[["generation"]] + 1L
    if (isTRUE(allow_skip_browser_token())) {
      return(body())
    }
    if (!is.null(browser_ack[["reject"]])) {
      browser_ack[["reject"]](simpleError(
        "Browser cookie request superseded"
      ))
    }
    request_id <- random_urlsafe(32)
    token <- paste(format(openssl::rand_bytes(64)), collapse = "")
    epoch <- auth_operations[["epoch"]]
    generation <- browser_ack[["generation"]]
    promise <- promises::promise(function(resolve, reject) {
      browser_ack[["id"]] <- request_id
      browser_ack[["token"]] <- token
      browser_ack[["resolve"]] <- resolve
      browser_ack[["reject"]] <- reject
      set_browser_token(request_id, token)
      later::later(
        function() {
          if (
            identical(browser_ack[["id"]], request_id) &&
              !is.null(browser_ack[["reject"]])
          ) {
            browser_ack[["reject"]](simpleError(
              "Browser cookie acknowledgment timed out"
            ))
            browser_ack[["resolve"]] <- NULL
            browser_ack[["reject"]] <- NULL
          }
        },
        delay = 10
      )
    })
    promises::then(promise, function(token) {
      if (
        !isTRUE(auth_operations[["session_active"]]) ||
          !identical(epoch, auth_operations[["epoch"]]) ||
          !identical(generation, browser_ack[["generation"]]) ||
          !identical(browser_ack[["id"]], request_id)
      ) {
        return(NA_character_)
      }
      values[["browser_token"]] <- token
      values[["pending_login"]] <- FALSE
      body()
    }) |>
      promises::catch(function(e) {
        if (
          identical(browser_ack[["id"]], request_id) &&
            identical(epoch, auth_operations[["epoch"]]) &&
            isTRUE(auth_operations[["session_active"]])
        ) {
          values[["pending_login"]] <- FALSE
          set_error("browser_cookie_error", e, phase = "browser_cookie_ack")
        }
        NA_character_
      })
  }
  shiny::observeEvent(
    input[["shinyOAuth_cookie_ack"]],
    {
      ack <- input[["shinyOAuth_cookie_ack"]]
      if (
        is.list(ack) &&
          identical(ack[["requestId"]], browser_ack[["id"]]) &&
          !is.null(browser_ack[["resolve"]])
      ) {
        valid <- tryCatch(
          {
            validate_browser_token(input[["shinyOAuth_sid"]])
            constant_time_compare(
              input[["shinyOAuth_sid"]],
              browser_ack[["token"]]
            )
          },
          error = function(e) FALSE
        )
        if (valid) {
          browser_ack[["resolve"]](browser_ack[["token"]])
          browser_ack[["resolve"]] <- NULL
          browser_ack[["reject"]] <- NULL
        }
      }
    },
    ignoreInit = TRUE
  )

  # Internal helper: clear the browser token cookie and reset matching
  # server-side state. Used after successful login, during logout, and when
  # the session binding must be reset.
  # @return No return value; clears the browser cookie and resets related
  #   module state.
  clear_browser_token <- function() {
    # Invalidate both pending acknowledgments and already-queued promise
    # continuations before clearing the browser or reactive state.
    values[["pending_callback"]] <- NULL
    reject <- browser_ack[["reject"]]
    browser_ack[["generation"]] <- browser_ack[["generation"]] + 1L
    browser_ack[["accept_input"]] <- FALSE
    browser_ack[["id"]] <- NULL
    browser_ack[["token"]] <- NULL
    browser_ack[["resolve"]] <- NULL
    browser_ack[["reject"]] <- NULL
    if (!is.null(reject)) {
      reject(simpleError("Browser binding cleared"))
    }
    instance <- build_oauth_module_browser_token_instance(
      session,
      id,
      client@redirect_uri
    )

    send_oauth_module_clear_browser_token(
      session = session,
      instance = instance,
      same_site = cookie[["same_site"]],
      path = cookie[["path"]],
      token = values[["browser_token"]]
    )
    values[["browser_token"]] <- NULL
    # Reset redirect guard after a successful round-trip so future
    # logins/reauths that need to reissue the cookie won't stall.
    values[["auto_redirected"]] <- FALSE
    # Clear any pending login request; a fresh request will be set if needed
    values[["pending_login"]] <- FALSE
  }

  list(
    ack = browser_ack,
    set = set_browser_token,
    clear = clear_browser_token,
    defer = defer_callback,
    take_pending = take_pending_callback,
    with_fresh_token = with_fresh_browser_token,
    has_token = function() is_valid_string(values[["browser_token"]])
  )
}


# 2 Browser client helpers -----------------------------------------------------

## 2.1 Browser-token message helpers -------------------------------------------

# Exclude private inputs in module scope. Shiny's module onBookmark callbacks
# receive a separate save-state object, so the defense-in-depth hook must update
# the root save state's exclusions, which both URL and disk serializers use.
exclude_oauth_module_bookmarks <- function(session) {
  private_inputs <- c(
    "shinyOAuth_sid",
    "shinyOAuth_cookie_ack",
    "shinyOAuth_cookie_error"
  )
  shiny::setBookmarkExclude(
    union(session[["getBookmarkExclude"]](), private_inputs),
    session = session
  )
  private_names <- session[["ns"]](private_inputs)
  shiny::onBookmark(
    function(state) {
      state[["exclude"]] <- union(state[["exclude"]], private_names)
    },
    session = session[["rootScope"]]()
  )
  invisible(NULL)
}

# Helpers in this section send messages to handlers defined in
# `inst/www/shinyOAuth.js`, which applications load with `use_shinyOAuth()`.

#' Build a browser-token cookie instance name
#'
#' Used by [oauth_module_server()] when asking the browser to set or clear the
#' first-party browser-token cookie. The returned suffix is derived from the
#' Shiny namespace and includes a short hash so sanitized namespace collisions
#' remain unlikely.
#'
#' @param session Shiny session object for the module instance.
#' @param id Module id used as a fallback when the session namespace cannot be
#'   read.
#' @param redirect_uri Application callback URI, used to distinguish applications
#'   sharing an origin and module namespace.
#' @return A single safe instance string containing only letters, numbers,
#'   underscores, and hyphens.
#' @keywords internal
#' @noRd
build_oauth_module_browser_token_instance <- function(
  session,
  id,
  redirect_uri = NULL
) {
  ns_prefix <- tryCatch(session[["ns"]](""), error = function(...) id %||% "")
  instance <- sub("-$", "", ns_prefix)
  route <- oauth_callback_route(redirect_uri)
  identity <- if (is.null(route)) {
    ns_prefix
  } else {
    paste(
      ns_prefix,
      jsonlite::toJSON(route, auto_unbox = TRUE),
      sep = "\n"
    )
  }
  ns_hash <- substr(as.character(openssl::sha256(identity)), 1, 16)
  instance <- gsub("[^A-Za-z0-9_\\-]", "-", instance)
  paste0(instance, "-", ns_hash)
}

#' Ask the browser to set the browser-token cookie
#'
#' Used by [oauth_module_server()] after the server resolves cookie lifetime,
#' path, and SameSite policy for the current module instance.
#'
#' @param session Shiny session object for the module instance.
#' @param instance Browser-token cookie instance suffix.
#' @param max_age_ms Cookie lifetime in milliseconds.
#' @param request_id Optional identifier for a fresh cookie acknowledgment.
#' @param token Optional server-selected binding for a new authorization request.
#' @param same_site SameSite policy string.
#' @param path Cookie path, or `NULL` to let the JavaScript handler use its
#'   default.
#' @return Invisibly returns `NULL`.
#'
#' @keywords internal
#' @noRd
send_oauth_module_set_browser_token <- function(
  session,
  instance,
  max_age_ms,
  same_site,
  path,
  request_id = NULL,
  token = NULL
) {
  session[["sendCustomMessage"]](
    type = "shinyOAuth:setBrowserToken",
    message = list(
      instance = instance,
      maxAgeMs = max_age_ms,
      sameSite = same_site,
      path = path,
      inputId = session[["ns"]]("shinyOAuth_sid"),
      requestId = request_id,
      token = token,
      ackInputId = session[["ns"]]("shinyOAuth_cookie_ack"),
      errorInputId = session[["ns"]]("shinyOAuth_cookie_error")
    )
  )

  invisible(NULL)
}

#' Ask the browser to clear the browser-token cookie
#'
#' Used by [oauth_module_server()] when logout, successful callback handling,
#' or browser-token repair needs to reset the session binding.
#'
#' @param token Optional binding to clear; a stale clear cannot remove a newer
#'   transaction's binding.
#' @param session Shiny session object for the module instance.
#' @param instance Browser-token cookie instance suffix.
#' @param same_site SameSite policy string.
#' @param path Cookie path, or `NULL` to let the JavaScript handler use its
#'   default.
#' @return Invisibly returns `NULL`.
#'
#' @keywords internal
#' @noRd
send_oauth_module_clear_browser_token <- function(
  session,
  instance,
  same_site,
  path,
  token = NULL
) {
  session[["sendCustomMessage"]](
    type = "shinyOAuth:clearBrowserToken",
    message = list(
      instance = instance,
      sameSite = same_site,
      path = path,
      token = token,
      # Let the client also clear the mirrored Shiny input so a subsequent
      # cookie reissue will always propagate a changed value back to the server.
      inputId = session[["ns"]]("shinyOAuth_sid")
    )
  )

  invisible(NULL)
}

## 2.2 Browser navigation helpers ----------------------------------------------

#' Ask the browser to redirect
#'
#' Used by [oauth_module_server()] after an authorization URL has been built
#' and the module is ready to send the user to the provider.
#'
#' @param session Shiny session object for the module instance.
#' @param url Absolute URL to open in the browser.
#' @return Invisibly returns `NULL`.
#'
#' @keywords internal
#' @noRd
send_oauth_module_redirect <- function(session, url) {
  if (is.list(url) && identical(url[["method"]], "POST")) {
    session[["sendCustomMessage"]](
      type = "shinyOAuth:authorizePost",
      message = url
    )
    return(invisible(NULL))
  }
  session[["sendCustomMessage"]](
    type = "shinyOAuth:redirect",
    message = list(url = url)
  )

  invisible(NULL)
}

#' Clear OAuth callback parameters in the browser
#'
#' Used by [oauth_module_server()] after callback handling, provider error
#' handling, and callback-query validation failures. It removes OAuth callback
#' parameters from the address bar and optionally restores the tab title.
#'
#' @param session Shiny session object for the module instance.
#' @param title_replacement Optional title to restore.
#' @param clean_title Whether the browser should normalize the title text.
#' @param drop_response Whether the browser should always remove the
#'   `response` query parameter.
#' @return Invisibly returns `NULL`.
#'
#' @keywords internal
#' @noRd
clear_oauth_module_callback_query <- function(
  session,
  title_replacement,
  clean_title,
  drop_response = FALSE
) {
  session[["sendCustomMessage"]](
    type = "shinyOAuth:clearQueryAndFixTitle",
    message = list(
      titleReplacement = if (!is.null(title_replacement)) {
        title_replacement
      } else {
        NULL
      },
      cleanTitle = isTRUE(clean_title),
      dropResponse = isTRUE(drop_response)
    )
  )

  invisible(NULL)
}
