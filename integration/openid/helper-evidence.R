openid_count <- function(value, minimum = 0L) {
  is.numeric(value) &&
    length(value) == 1L &&
    is.finite(value) &&
    value == floor(value) &&
    value >= minimum
}

openid_pre_login_state_clear <- function(state) {
  is.list(state) &&
    identical(state[["login_pending"]], FALSE) &&
    identical(state[["callback_pending"]], FALSE) &&
    identical(state[["state_records"]], 0L)
}

openid_app_matches <- function(app, expectation, case_id, package_version) {
  if (
    !is.list(app) ||
      !identical(app[["run_id"]], case_id) ||
      !identical(app[["package_version"]], package_version)
  ) {
    return(FALSE)
  }
  if (expectation[["outcome"]] %in% c("discovered", "discovery_rejected")) {
    rejected <- identical(expectation[["outcome"]], "discovery_rejected")
    no_identity <- all(vapply(
      app[c(
        "authenticated",
        "has_token",
        "id_token_validated",
        "userinfo_present"
      )],
      identical,
      logical(1),
      FALSE
    )) &&
      all(
        c(
          "authenticated",
          "has_token",
          "id_token_validated",
          "userinfo_present"
        ) %in%
          names(app)
      )
    no_exchanges <- all(vapply(
      c("audit_token_exchange", "audit_userinfo", "audit_login_success"),
      function(name) {
        count <- app[["operations"]][[name]]
        openid_count(count) && count == 0L
      },
      logical(1)
    ))
    if (rejected) {
      return(
        no_identity &&
          no_exchanges &&
          identical(app[["ready"]], FALSE) &&
          identical(app[["discovery_issuer_exact"]], FALSE) &&
          identical(app[["error_code"]], "discovery_setup_error") &&
          "shinyOAuth_config_error" %in% unlist(app[["error_classes"]]) &&
          "iss" %in% unlist(app[["claims"]]) &&
          "discovery_issuer_mismatch" %in% unlist(app[["reasons"]])
      )
    }
    return(
      no_identity &&
        no_exchanges &&
        isTRUE(app[["ready"]]) &&
        isTRUE(app[["discovery_issuer_exact"]]) &&
        is.null(app[["error_code"]]) &&
        !length(app[["error_classes"]]) &&
        (!isTRUE(expectation[["preload_jwks"]]) ||
          isTRUE(app[["prefetch_completed"]]))
    )
  }
  if (!isTRUE(app[["ready"]])) {
    return(FALSE)
  }
  if (identical(expectation[["outcome"]], "authorized")) {
    return(
      isTRUE(app[["oauth_only_configured"]]) &&
        isTRUE(app[["authenticated"]]) &&
        isTRUE(app[["has_token"]]) &&
        all(vapply(
          c("id_token_present", "id_token_validated", "userinfo_present"),
          function(name) identical(app[[name]], FALSE),
          logical(1)
        )) &&
        is.null(app[["error_code"]]) &&
        !length(app[["error_classes"]]) &&
        openid_count(app[["operations"]][["audit_token_exchange"]], 1L) &&
        openid_count(app[["operations"]][["audit_login_success"]], 1L) &&
        identical(app[["operations"]][["audit_userinfo"]], 0L)
    )
  }
  if (identical(expectation[["outcome"]], "callback_rejected")) {
    return(
      all(vapply(
        c(
          "authenticated",
          "has_token",
          "id_token_validated",
          "userinfo_present"
        ),
        function(name) identical(app[[name]], FALSE),
        logical(1)
      )) &&
        identical(app[["error_code"]], expectation[["error_code"]]) &&
        (if (!is.null(expectation[["jarm_error"]])) {
          identical(app[["jarm_error"]], expectation[["jarm_error"]])
        } else {
          expectation[["callback_label"]] %in%
            unlist(app[["callback_rejections"]])
        }) &&
        all(vapply(
          c(
            "audit_token_exchange",
            "audit_userinfo",
            "audit_login_success",
            "audit_callback_validation_success"
          ),
          function(name) {
            openid_count(app[["operations"]][[name]]) &&
              app[["operations"]][[name]] == 0L
          },
          logical(1)
        ))
    )
  }
  if (identical(expectation[["outcome"]], "authorization_error")) {
    return(
      identical(expectation[["error_code"]], "login_required") &&
        identical(app[["error_code"]], "login_required") &&
        !length(app[["error_classes"]]) &&
        all(vapply(
          c(
            "authenticated",
            "has_token",
            "id_token_present",
            "id_token_validated",
            "userinfo_present"
          ),
          function(name) {
            identical(app[[name]], FALSE)
          },
          logical(1)
        )) &&
        identical(app[["pending_state_count"]], 0L) &&
        identical(
          app[["operations"]][["audit_callback_validation_success"]],
          0L
        ) &&
        identical(app[["operations"]][["audit_error_state_consumed"]], 1L) &&
        isTRUE(app[["authorization_error_sanitized"]]) &&
        all(vapply(
          c("audit_token_exchange", "audit_userinfo", "audit_login_success"),
          function(name) {
            identical(app[["operations"]][[name]], 0L)
          },
          logical(1)
        ))
    )
  }
  if (identical(expectation[["outcome"]], "authenticated")) {
    return(
      isTRUE(app[["authenticated"]]) &&
        isTRUE(app[["has_token"]]) &&
        isTRUE(app[["id_token_validated"]]) &&
        isTRUE(app[["userinfo_present"]]) &&
        all(
          unlist(expectation[["userinfo_claims"]]) %in%
            unlist(app[["userinfo_claims"]])
        ) &&
        is.null(app[["error_code"]]) &&
        !length(app[["error_classes"]]) &&
        openid_count(app[["operations"]][["audit_token_exchange"]], 1L) &&
        openid_count(app[["operations"]][["audit_userinfo"]], 1L)
    )
  }
  expected_class <- expectation[["error_class"]]
  if (is.null(expected_class)) {
    expected_class <- "shinyOAuth_id_token_error"
  }
  category <- if (!is.null(expectation[["claims_any"]])) {
    any(unlist(expectation[["claims_any"]]) %in% unlist(app[["claims"]]))
  } else if (!is.null(expectation[["claim"]])) {
    expectation[["claim"]] %in% unlist(app[["claims"]])
  } else if (!is.null(expectation[["reason"]])) {
    expectation[["reason"]] %in% unlist(app[["reasons"]])
  } else {
    identical(expected_class, "shinyOAuth_userinfo_mismatch")
  }
  userinfo_count <- app[["operations"]][["audit_userinfo"]]
  operations_match <- if (
    identical(expected_class, "shinyOAuth_userinfo_mismatch")
  ) {
    # Subject validation can fail before the UserInfo completion audit. Its
    # typed error and the suite verdict establish that exchange; token
    # exchange completion establishes the preceding validated ID token.
    openid_count(app[["operations"]][["audit_token_exchange"]], 1L)
  } else {
    openid_count(userinfo_count) && userinfo_count == 0L
  }
  identical(expectation[["outcome"]], "rejected") &&
    identical(app[["authenticated"]], FALSE) &&
    identical(app[["has_token"]], FALSE) &&
    identical(app[["id_token_validated"]], FALSE) &&
    identical(app[["userinfo_present"]], FALSE) &&
    identical(app[["error_code"]], "token_exchange_error") &&
    expected_class %in% unlist(app[["error_classes"]]) &&
    isTRUE(category) &&
    isTRUE(operations_match) &&
    openid_count(app[["operations"]][["audit_login_success"]]) &&
    app[["operations"]][["audit_login_success"]] == 0L
}

openid_refresh_matches <- function(
  result,
  expectation,
  case_id,
  package_version
) {
  before <- result[["before_refresh"]]
  after <- result[["app"]]
  initial <- result[["initial"]]
  positive <- identical(expectation[["outcome"]], "refreshed")
  if (
    !expectation[["outcome"]] %in% c("refreshed", "refresh_rejected") ||
      !openid_app_matches(
        before,
        list(outcome = "authenticated"),
        case_id,
        package_version
      ) ||
      !isTRUE(before[["has_refresh_token"]]) ||
      !is.null(before[["refresh"]]) ||
      !identical(result[["steps"]], list(before)) ||
      length(result[["between_logins"]]) != 0L ||
      !identical(after[["run_id"]], case_id) ||
      !identical(after[["package_version"]], package_version) ||
      !isTRUE(after[["ready"]]) ||
      !identical(after[["session_number"]], before[["session_number"]]) ||
      !openid_count(
        before[["session_number"]],
        initial[["session_number"]] + 1L
      ) ||
      !identical(initial[["authenticated"]], FALSE) ||
      !identical(initial[["has_token"]], FALSE)
  ) {
    return(FALSE)
  }
  for (name in c("app_instance", "cache_instance")) {
    if (
      !openid_string(initial[[name]]) ||
        !identical(initial[[name]], before[[name]]) ||
        !identical(initial[[name]], after[[name]])
    ) {
      return(FALSE)
    }
  }
  count_is <- function(app, name, expected) {
    value <- app[["operations"]][[name]]
    openid_count(value) && value == expected
  }
  for (name in c(
    "audit_token_exchange",
    "audit_userinfo",
    "audit_login_success",
    "audit_callback_validation_success"
  )) {
    if (
      !count_is(initial, name, 0L) ||
        !count_is(before, name, 1L) ||
        !count_is(
          after,
          name,
          if (name == "audit_userinfo" && positive) 2L else 1L
        )
    ) {
      return(FALSE)
    }
  }
  for (name in c("audit_token_refresh", "audit_session_cleared")) {
    if (
      !count_is(initial, name, 0L) ||
        !count_is(before, name, 0L) ||
        !count_is(
          after,
          name,
          if ((name == "audit_token_refresh") == positive) 1L else 0L
        )
    ) {
      return(FALSE)
    }
  }
  refresh <- after[["refresh"]]
  if (
    !openid_count(refresh[["attempts"]]) ||
      refresh[["attempts"]] != 1L ||
      !isTRUE(refresh[["done"]]) ||
      !identical(refresh[["result"]], if (positive) "succeeded" else "rejected")
  ) {
    return(FALSE)
  }
  for (name in c(
    "connection_same",
    "connection_present",
    "old_connection_usable",
    "access_changed",
    "original_id_token_retained",
    "issuer_unchanged",
    "subject_unchanged"
  )) {
    if (!identical(refresh[[name]], positive)) return(FALSE)
  }
  export_blocked <- !positive || isTRUE(expectation[["export_blocked"]])
  if (
    !identical(refresh[["exported_current"]], !export_blocked) ||
      !identical(refresh[["export_blocked"]], export_blocked) ||
      !identical(refresh[["refresh_error_is_access_error"]], !positive)
  ) {
    return(FALSE)
  }
  if (positive) {
    return(
      isTRUE(after[["has_refresh_token"]]) &&
        openid_app_matches(
          after,
          list(outcome = "authenticated"),
          case_id,
          package_version
        )
    )
  }
  flags <- c(
    "authenticated",
    "has_token",
    "has_refresh_token",
    "id_token_validated",
    "userinfo_present"
  )
  all(vapply(
    flags,
    function(name) identical(after[[name]], FALSE),
    logical(1)
  )) &&
    identical(after[["error_code"]], "token_refresh_error") &&
    "shinyOAuth_id_token_error" %in% unlist(after[["error_classes"]]) &&
    expectation[["claim"]] %in% unlist(after[["claims"]])
}

openid_case_app_matches <- function(
  result,
  expectation,
  case_id,
  package_version
) {
  if (identical(expectation[["action"]], "refresh")) {
    return(openid_refresh_matches(
      result,
      expectation,
      case_id,
      package_version
    ))
  }
  openid_app_matches(result[["app"]], expectation, case_id, package_version)
}

openid_rotation_matches <- function(
  result,
  expectation,
  case_id,
  package_version
) {
  if (!isTRUE(expectation[["rotation_required"]])) {
    return(TRUE)
  }
  initial <- result[["initial"]]
  if (
    !identical(initial[["run_id"]], case_id) ||
      !identical(initial[["package_version"]], package_version) ||
      !isTRUE(initial[["ready"]]) ||
      !isTRUE(initial[["discovery_issuer_exact"]]) ||
      !identical(initial[["authenticated"]], FALSE) ||
      !identical(initial[["has_token"]], FALSE)
  ) {
    return(FALSE)
  }
  steps <- result[["steps"]]
  logins <- expectation[["logins"]]
  if (is.null(logins)) {
    logins <- 1L
  }
  if (length(steps) != logins || !identical(result[["app"]], steps[[logins]])) {
    return(FALSE)
  }
  for (name in c("app_instance", "cache_instance")) {
    if (
      !openid_string(initial[[name]]) ||
        !all(vapply(
          steps,
          function(step) identical(step[[name]], initial[[name]]),
          logical(1)
        ))
    ) {
      return(FALSE)
    }
  }
  for (i in seq_along(steps)) {
    step <- steps[[i]]
    if (
      !openid_app_matches(step, expectation, case_id, package_version) ||
        !isTRUE(step[["discovery_issuer_exact"]]) ||
        !openid_count(step[["operations"]][["audit_token_exchange"]], i) ||
        !openid_count(step[["operations"]][["audit_userinfo"]], i) ||
        !openid_count(step[["session_number"]], initial[["session_number"]] + i)
    ) {
      return(FALSE)
    }
  }
  after <- steps[[logins]]
  if (!openid_string(after[["token_key_id_digest"]])) {
    return(FALSE)
  }
  if (isTRUE(expectation[["preload_jwks"]])) {
    ids <- unlist(initial[["prefetched_key_ids"]])
    if (
      !isTRUE(initial[["prefetch_completed"]]) ||
        !length(ids) ||
        !all(vapply(as.list(ids), openid_string, logical(1))) ||
        after[["token_key_id_digest"]] %in% ids
    ) {
      return(FALSE)
    }
  } else {
    before <- steps[[1L]]
    if (
      !openid_string(before[["token_key_id_digest"]]) ||
        identical(
          before[["token_key_id_digest"]],
          after[["token_key_id_digest"]]
        )
    ) {
      return(FALSE)
    }
  }
  between <- result[["between_logins"]]
  if (length(between) != logins - 1L) {
    return(FALSE)
  }
  for (state in between) {
    if (
      !identical(state[["app_instance"]], initial[["app_instance"]]) ||
        !identical(state[["cache_instance"]], initial[["cache_instance"]]) ||
        !identical(state[["authenticated"]], FALSE) ||
        !identical(state[["has_token"]], FALSE) ||
        !identical(state[["error_code"]], "logged_out")
    ) {
      return(FALSE)
    }
  }
  # The pinned suite forbids JWKS storage. Keep the actual cache object, honor
  # that policy and explicitly leave cached-key refresh coverage incomplete.
  for (state in c(list(initial), steps, between)) {
    for (name in c("cache_updates", "cache_hits")) {
      if (!openid_count(state[[name]]) || state[[name]] != 0L) return(FALSE)
    }
  }
  TRUE
}

openid_form_post_matches <- function(result, context) {
  navigation <- result[["form_post"]]
  callback <- result[["app"]][["form_post"]]
  cookie <- navigation[["cookie"]]
  if (
    !all(vapply(
      context[c("provider_origin", "app_origin")],
      openid_string,
      logical(1)
    )) ||
      !all(c("provider_origin", "app_origin") %in% names(context))
  ) {
    return(FALSE)
  }
  origins <- c(context[["provider_origin"]], context[["app_origin"]])
  cross_site <- identical(context[["profile"]], "form-post-cross-site")
  if (
    !(if (cross_site) {
      grepl("^https://localhost:[0-9]+$", origins[[1L]]) &&
        grepl("^https://127\\.0\\.0\\.1:[0-9]+$", origins[[2L]])
    } else {
      all(grepl("^https://localhost:[0-9]+$", origins))
    }) ||
      identical(origins[[1L]], origins[[2L]])
  ) {
    return(FALSE)
  }
  identical(navigation[["provider_origin"]], context[["provider_origin"]]) &&
    identical(navigation[["app_origin"]], context[["app_origin"]]) &&
    identical(navigation[["authorization_method"]], "GET") &&
    identical(navigation[["callback_method"]], "POST") &&
    isTRUE(navigation[["bridge_redirect_303"]]) &&
    isTRUE(navigation[["secure_context"]]) &&
    identical(navigation[["cross_origin"]], TRUE) &&
    identical(callback[["method"]], "POST") &&
    isTRUE(callback[["origin_matched"]]) &&
    isTRUE(callback[["form_urlencoded"]]) &&
    (!cross_site ||
      (identical(callback[["sec_fetch_site"]], "cross-site") &&
        isTRUE(callback[["binding_cookie_absent"]]))) &&
    openid_string(callback[["sec_fetch_site"]]) &&
    callback[["sec_fetch_site"]] %in% c("same-site", "cross-site") &&
    identical(
      navigation[["cross_site"]],
      identical(callback[["sec_fetch_site"]], "cross-site")
    ) &&
    openid_count(cookie[["binding_cookie_count"]], 1L) &&
    isTRUE(cookie[["secure"]]) &&
    identical(cookie[["same_site"]], "Strict") &&
    (if (
      cross_site && identical(result[["app"]][["error_code"]], "login_required")
    ) {
      identical(
        result[["app"]][["operations"]][["audit_callback_validation_success"]],
        0L
      ) &&
        identical(
          result[["app"]][["operations"]][["audit_error_state_consumed"]],
          1L
        )
    } else {
      openid_count(
        result[["app"]][["operations"]][["audit_callback_validation_success"]],
        1L
      )
    })
}

openid_transport_matches <- function(result, expectation, context) {
  transport <- context[["transport"]]
  if (
    !transport %in% c("sync", "mirai", "future") ||
      (identical(transport, "future") &&
        !context[["profile"]] %in% c("smoke", "refresh"))
  ) {
    return(FALSE)
  }
  evidence <- result[["app"]][["transport"]]
  initial <- result[["initial"]][["transport"]]
  async <- !identical(transport, "sync")
  if (
    !identical(evidence[["backend"]], transport) ||
      !isTRUE(evidence[["backend_verified"]]) ||
      !isTRUE(evidence[["events_verified"]]) ||
      !isTRUE(result[["worker_cleanup_verified"]]) ||
      !openid_count(evidence[["app_pid"]], 1L) ||
      !identical(evidence[["app_pid"]], initial[["app_pid"]]) ||
      !identical(evidence[["probes"]], initial[["probes"]]) ||
      !identical(
        evidence[["cache_scope"]],
        if (async) "serialized_per_dispatch" else "main_process"
      )
  ) {
    return(FALSE)
  }
  for (name in c(
    "audit_token_exchange",
    "audit_userinfo",
    "audit_login_success",
    "audit_login_failed",
    "audit_callback_validation_success",
    "audit_token_refresh",
    "audit_session_cleared"
  )) {
    main <- evidence[["main_operations"]][[name]]
    worker <- evidence[["worker_operations"]][[name]]
    total <- result[["app"]][["operations"]][[name]]
    if (
      !openid_count(main) ||
        !openid_count(worker) ||
        !openid_count(total) ||
        main + worker != total
    ) {
      return(FALSE)
    }
    if (
      (!async && worker != 0L) ||
        (async &&
          name %in%
            c(
              "audit_token_exchange",
              "audit_userinfo",
              "audit_token_refresh"
            ) &&
          main != 0L)
    ) {
      return(FALSE)
    }
  }
  pids <- unlist(evidence[["worker_pids"]])
  if (
    identical(expectation[["outcome"]], "authorization_error") &&
      (!identical(
        evidence[["main_operations"]][["audit_error_state_consumed"]],
        1L
      ) ||
        !identical(
          evidence[["worker_operations"]][["audit_error_state_consumed"]],
          0L
        ))
  ) {
    return(FALSE)
  }
  probes <- evidence[["probes"]]
  if (!async) {
    return(length(pids) == 0L && length(probes) == 0L)
  }
  if (
    length(probes) != 2L ||
      !all(vapply(
        probes,
        function(probe) {
          openid_count(probe[["pid"]], 1L) &&
            probe[["pid"]] != evidence[["app_pid"]] &&
            identical(
              probe[["package_version"]],
              context[["package_version"]]
            ) &&
            all(vapply(
              c(
                "package_matches",
                "ca_matches",
                "tls_verified",
                "hostname_rejected"
              ),
              function(name) isTRUE(probe[[name]]),
              logical(1)
            ))
        },
        logical(1)
      ))
  ) {
    return(FALSE)
  }
  probe_pids <- vapply(probes, function(probe) probe[["pid"]], numeric(1))
  if (
    anyDuplicated(probe_pids) ||
      anyDuplicated(pids) ||
      !all(pids %in% probe_pids)
  ) {
    return(FALSE)
  }
  if (identical(expectation[["action"]], "discovery")) {
    return(length(pids) == 0L)
  }
  if (
    expectation[["outcome"]] %in% c("callback_rejected", "authorization_error")
  ) {
    return(
      (!identical(expectation[["outcome"]], "authorization_error") ||
        !length(pids)) &&
        all(vapply(
          c("audit_token_exchange", "audit_userinfo"),
          function(name) {
            evidence[["worker_operations"]][[name]] == 0L
          },
          logical(1)
        ))
    )
  }
  if (!length(pids)) {
    return(FALSE)
  }
  if (expectation[["outcome"]] %in% c("rejected", "refresh_rejected")) {
    return(openid_count(evidence[["worker_validation_errors"]], 1L))
  }
  if (identical(expectation[["outcome"]], "authorized")) {
    return(
      openid_count(
        evidence[["worker_operations"]][["audit_token_exchange"]],
        1L
      ) &&
        identical(evidence[["worker_operations"]][["audit_userinfo"]], 0L)
    )
  }
  openid_count(evidence[["worker_operations"]][["audit_token_exchange"]], 1L) &&
    openid_count(evidence[["worker_operations"]][["audit_userinfo"]], 1L)
}

openid_check_provenance <- function(report, context, lock) {
  if (
    is.null(lock) ||
      !identical(context[["source_revision"]], lock[["source_revision"]]) ||
      !identical(context[["images"]], lock[["images"]]) ||
      !identical(report[["images"]], lock[["images"]])
  ) {
    stop("Evidence images do not match the suite lock and run context")
  }
  for (value in list(report[["checkout_dirty"]], context[["checkout_dirty"]])) {
    if (!is.logical(value) || length(value) != 1L || is.na(value)) {
      stop("Missing or invalid checkout dirty flag")
    }
  }
  if (!identical(report[["checkout_dirty"]], context[["checkout_dirty"]])) {
    stop("Checkout dirty flag does not match the run context")
  }
  for (sources in list(report[["image_sources"]], context[["image_sources"]])) {
    if (
      !is.list(sources) ||
        !identical(names(sources), names(lock[["images"]])) ||
        !all(vapply(
          sources,
          function(value) {
            openid_string(value) && value %in% c("cached", "pulled")
          },
          logical(1)
        ))
    ) {
      stop("Missing or invalid image acquisition metadata")
    }
  }
  if (!identical(report[["image_sources"]], context[["image_sources"]])) {
    stop("Image acquisition metadata does not match the run context")
  }
  invisible(TRUE)
}

openid_assessment_limitations <- function(limitations) {
  categories <- list(
    selection_scope = c(
      "upstream_module_selection_only",
      "comprehensive_plan_selection_only",
      "fapi_security_profile_selection_only",
      "fapi_oauth_private_key_jwt_dpop_only",
      "fapi_oidc_private_key_jwt_dpop_only",
      "message_signing_oidc_private_key_jwt_dpop_query_only",
      "oidc_mtls_mtls_only",
      "oidc_private_key_jwt_mtls_only",
      "private_key_jwt_mtls_oauth_only",
      "tls_client_auth_mtls_oauth_only",
      "mtls_client_authentication_not_selected",
      "resource_request_in_main_process",
      "unsigned_authorization_server_metadata_only",
      "shared_pool_sequential_reuse_only",
      "https_cross_site_loopback_form_post_only"
    ),
    interoperability_advisories = "oauth_state_length_over_128_warning",
    provider_limitations = c(
      "mtls_resource_denial_not_established",
      "suite_exact_certificate_registration_only",
      "mtls_client_authentication_denial_not_tested",
      "suite_jwks_no_store_prevents_cached_key_refresh_test",
      "suite_public_variant_omits_none_in_discovery",
      "suite_skips_pkce_verifier_check_companion_verifies_requests"
    ),
    client_limitations = "http_callback_rejection_retains_query"
  )
  limitations <- unique(unlist(limitations, use.names = FALSE))
  if (length(setdiff(limitations, unlist(categories, use.names = FALSE)))) {
    stop("Unclassified assessment limitation")
  }
  lapply(categories, function(codes) as.list(intersect(limitations, codes)))
}

openid_result_assessment <- function(report, expected, available, limitations) {
  results <- report[["results"]]
  modules <- vapply(results, function(row) row[["module"]], character(1))
  verdicts <- vapply(results, function(row) row[["suite_result"]], character(1))
  complete <- setequal(modules, unlist(available, use.names = FALSE))
  exceptions <- lapply(which(verdicts != "PASSED"), function(i) {
    row <- results[[i]]
    expectation <- expected[[match(
      row[["module"]],
      vapply(
        expected,
        function(e) e[["module"]],
        character(1)
      )
    )]]
    list(
      profile = report[["profile"]],
      module = row[["module"]],
      suite_id = row[["suite_id"]],
      suite_result = row[["suite_result"]],
      policy = if (identical(row[["suite_result"]], "WARNING")) {
        expectation[["advisory_policy"]]
      } else {
        expectation[["optional_policy"]]
      }
    )
  })
  list(
    upstream_plan_complete = complete,
    assessment = list(
      schema_version = 1L,
      status = "validated",
      certification_status = "not_assessed",
      module_counts = list(
        available = length(available),
        selected = length(expected),
        finished = length(results)
      ),
      suite_verdict_counts = setNames(
        lapply(c("PASSED", "WARNING", "SKIPPED"), function(verdict) {
          sum(verdicts == verdict)
        }),
        c("PASSED", "WARNING", "SKIPPED")
      ),
      accepted_non_passed_results = exceptions,
      limitations = openid_assessment_limitations(c(
        limitations,
        if (!complete) "upstream_module_selection_only"
      ))
    )
  )
}

openid_failed_assessment <- function() {
  list(
    upstream_plan_complete = FALSE,
    assessment = list(
      schema_version = 1L,
      status = "unavailable",
      certification_status = "not_assessed"
    )
  )
}

openid_check_report <- function(report, context, manifest) {
  tryCatch(
    {
      if (
        !(identical(report[["schema_version"]], 3L) ||
          identical(report[["schema_version"]], 4L)) ||
          !identical(report[["schema_version"]], context[["schema_version"]])
      ) {
        stop("Unsupported evidence schema")
      }
      openid_check_provenance(report, context, manifest[["suite_lock"]])
      if (identical(report[["schema_version"]], 4L)) {
        openid_check_source(report, context)
      }
      callback_policy <- context[["callback_rejection_policy"]]
      if (
        (!is.null(callback_policy) &&
          !identical(callback_policy, "opaque_error_v1")) ||
          !identical(report[["callback_rejection_policy"]], callback_policy)
      ) {
        stop("Missing or unrelated HTTP callback rejection policy")
      }
      for (name in c(
        "run_id",
        "attempt_id",
        "checkout_revision",
        "source_revision",
        "profile",
        "transport",
        "package_version",
        "plan_id"
      )) {
        if (
          !openid_string(context[[name]]) ||
            !identical(report[[name]], context[[name]])
        ) {
          stop("Evidence does not belong to this run and checkout")
        }
      }
      if (
        !identical(context[["source_revision"]], manifest[["source_revision"]])
      ) {
        stop("Unexpected suite revision")
      }
      profile <- manifest[["profiles"]][[context[["profile"]]]]
      if (is.null(profile)) {
        stop("Unknown evidence profile")
      }
      spec <- openid_plan_spec(manifest, context[["profile"]])
      auth_profile <- openid_auth_profile(context[["profile"]])
      if (auth_profile) {
        for (name in c("public_probe_plan_id", "public_probe_suite_id")) {
          if (!identical(report[[name]], context[[name]])) {
            stop("Stale public-client probe identity")
          }
        }
      }
      if (
        auth_profile &&
          !openid_public_capability_matches(
            report[["public_client_capability"]],
            context,
            manifest
          )
      ) {
        stop("Missing pinned public-client capability gap evidence")
      }
      if (context[["profile"]] %in% c("form-post", "form-post-cross-site")) {
        for (name in c("provider_origin", "app_origin")) {
          if (
            !openid_string(context[[name]]) ||
              !identical(report[[name]], context[[name]])
          ) {
            stop("Form Post origins do not belong to this run")
          }
        }
      }
      expected <- profile[["modules"]]
      names_expected <- vapply(
        expected,
        function(x) x[["module"]],
        character(1)
      )
      if (
        (isTRUE(profile[["complete_profile"]]) ||
          isTRUE(profile[["all_modules_required"]])) &&
          !setequal(names_expected, unlist(spec[["available_modules"]]))
      ) {
        stop("Complete profile does not select every pinned module")
      }
      if (
        identical(context[["profile"]], "config") &&
          (!isTRUE(report[["jwks_cache_policy"]][["no_store"]]) ||
            !identical(
              report[["jwks_cache_policy"]][["source_revision"]],
              context[["source_revision"]]
            ) ||
            !openid_string(report[["jwks_cache_policy"]][["suite_id"]]))
      ) {
        stop("Missing pinned-suite JWKS cache-policy evidence")
      }
      results <- report[["results"]]
      if (!length(expected) || length(results) != length(expected)) {
        stop("Incomplete module selection")
      }
      names_actual <- vapply(results, function(x) x[["module"]], character(1))
      if (
        anyDuplicated(names_actual) || !setequal(names_actual, names_expected)
      ) {
        stop("Missing, duplicated or unrelated module results")
      }
      ids <- vapply(results, function(x) x[["suite_id"]], character(1))
      if (
        anyDuplicated(ids) ||
          !all(vapply(as.list(ids), openid_string, logical(1)))
      ) {
        stop("Missing or reused suite instance")
      }
      variant <- utils::modifyList(
        spec[["plan_variant"]],
        as.list(spec[["module_variant"]])
      )
      for (result in results) {
        expectation <- expected[[match(result[["module"]], names_expected)]]
        if (
          openid_fapi_plan(spec[["plan"]]) &&
            !openid_fapi_matches(result, expectation)
        ) {
          stop(
            "Missing FAPI PAR, client authentication, sender constraint or resource evidence"
          )
        }
        if (isTRUE(expectation[["manual_initiation"]])) {
          initiation <- result[["authorization_initiation"]]
          if (
            !is.list(initiation) ||
              !isTRUE(initiation[["login_control_ready"]]) ||
              !openid_count(initiation[["discovery_request_count"]], 1L) ||
              !identical(initiation[["par_request_count"]], 0L) ||
              !identical(initiation[["authorization_request_count"]], 0L) ||
              !identical(initiation[["token_request_count"]], 0L)
          ) {
            stop(
              "Missing FAPI evidence of a ready login before authorization begins"
            )
          }
        }
        if (
          isTRUE(expectation[["trusted_initiation"]]) &&
            !isTRUE(result[["authorization_initiation"]][[
              "trusted_user_activation"
            ]])
        ) {
          stop(
            "Missing FAPI evidence of a trusted login click with user activation"
          )
        }
        if (
          isTRUE(expectation[["pre_login_state"]]) &&
            !openid_pre_login_state_clear(
              result[["authorization_initiation"]][["pre_login_state"]]
            )
        ) {
          stop(
            "Missing FAPI evidence of a clear login session before the click"
          )
        }
        if (
          auth_profile &&
            (!openid_auth_matches(result, spec) ||
              identical(
                result[["suite_id"]],
                report[["public_client_capability"]][["suite_id"]]
              ))
        ) {
          stop("Missing actual client-authentication or S256 request evidence")
        }
        if (
          identical(spec[["plan_variant"]][["sender_constrain"]], "mtls") &&
            !identical(expectation[["action"]], "discovery") &&
            !isTRUE(result[["app"]][["mtls_configured"]])
        ) {
          stop("Missing actual mTLS client configuration evidence")
        }
        if (
          !identical(result[["run_id"]], context[["run_id"]]) ||
            !identical(result[["attempt_id"]], context[["attempt_id"]]) ||
            !identical(
              result[["checkout_revision"]],
              context[["checkout_revision"]]
            ) ||
            !identical(
              result[["source_revision"]],
              context[["source_revision"]]
            ) ||
            !identical(result[["plan_id"]], context[["plan_id"]]) ||
            !identical(
              openid_variant_key(result[["variant"]]),
              openid_variant_key(variant)
            )
        ) {
          stop("Stale or mismatched module evidence")
        }
        expected_verdict <- "PASSED"
        if (
          identical(
            expectation[["advisory_policy"]],
            "state_length_over_128"
          ) &&
            openid_fapi_state_advisory_matches(result, expectation)
        ) {
          expected_verdict <- "WARNING"
        }
        if (
          identical(
            expectation[["optional_policy"]],
            "reject_unsigned_id_token"
          ) &&
            identical(
              result[["module"]],
              "oidcc-client-test-idtoken-sig-none"
            ) &&
            identical(expectation[["outcome"]], "rejected") &&
            identical(expectation[["reason"]], "disallowed_algorithm") &&
            identical(expectation[["suite_result"]], "SKIPPED")
        ) {
          expected_verdict <- "SKIPPED"
        }
        if (
          !identical(result[["suite_status"]], "FINISHED") ||
            !identical(result[["suite_result"]], expected_verdict) ||
            !is.null(result[["exception"]])
        ) {
          stop("Module did not finish with the expected suite verdict")
        }
        discovery <- identical(expectation[["action"]], "discovery")
        if (
          identical(profile[["state_transport"]], "reference") && !discovery
        ) {
          proof <- result[["fapi"]]
          if (
            !identical(result[["app"]][["state_transport"]], "reference") ||
              !isTRUE(proof[["state_reference_valid"]]) ||
              !openid_count(proof[["state_characters"]], 22L) ||
              proof[["state_characters"]] > 128L
          ) {
            stop("Missing actual compact state-reference evidence")
          }
        }
        refreshing <- identical(expectation[["action"]], "refresh")
        if (identical(expectation[["outcome"]], "callback_rejected")) {
          if (
            !identical(
              result[["callback_http"]][["schema_version"]],
              if (identical(callback_policy, "opaque_error_v1")) 2L else NULL
            )
          ) {
            stop(
              "HTTP callback evidence does not establish the required cleanup policy"
            )
          }
        }
        if (
          !identical(
            result[["action"]],
            if (discovery) {
              "discovery"
            } else if (refreshing) {
              "refresh"
            } else {
              "login"
            }
          ) ||
            !(if (identical(expectation[["outcome"]], "callback_rejected")) {
              openid_http_callback_matches(result, expectation)
            } else {
              isTRUE(result[[
                if (discovery) "no_callback" else "callback_cleaned"
              ]])
            }) ||
            !openid_string(result[["browser_version"]])
        ) {
          stop("Missing browser navigation evidence")
        }
        if (
          context[["profile"]] %in%
            c("form-post", "form-post-cross-site") &&
            !openid_form_post_matches(result, context)
        ) {
          stop("Missing real-browser Form Post, bridge or binding evidence")
        }
        if (
          identical(context[["profile"]], "form-post-cross-site") &&
            (!openid_form_post_requests_match(result, expectation) ||
              !identical(result[["app"]][["pending_state_count"]], 0L) ||
              !identical(
                result[["form_post_tls"]][["app_origin"]],
                context[["app_origin"]]
              ) ||
              !isTRUE(result[["form_post_tls"]][["ca_verified"]]) ||
              !isTRUE(result[["form_post_tls"]][["wrong_pin_rejected"]]))
        ) {
          stop(
            "Missing cross-site Form Post request, denial or state-consumption evidence"
          )
        }
        if (
          identical(expectation[["outcome"]], "authorization_error") &&
            (!isTRUE(result[["form_post_error"]][["visible"]]) ||
              !isTRUE(result[["form_post_error"]][[
                "provider_description_absent"
              ]]))
        ) {
          stop("Missing safe browser-visible authorization error")
        }
        if (!openid_transport_matches(result, expectation, context)) {
          stop(
            "Missing verified transport, worker execution or cleanup evidence"
          )
        }
        if (
          isTRUE(expectation[["observe_userinfo_requests"]]) &&
            !openid_userinfo_requests_match(result, expectation)
        ) {
          stop(
            "Missing UserInfo request or signed response validation evidence"
          )
        }
        if (
          !openid_case_app_matches(
            result,
            expectation,
            paste0(context[["run_id"]], "-", result[["suite_id"]]),
            context[["package_version"]]
          )
        ) {
          stop("Missing or incorrect application evidence")
        }
        if (
          !openid_rotation_matches(
            result,
            expectation,
            paste0(context[["run_id"]], "-", result[["suite_id"]]),
            context[["package_version"]]
          )
        ) {
          stop("Missing retained app/cache or signing-key rotation evidence")
        }
      }
      if (!isTRUE(report[["driver_failure_control_passed"]])) {
        stop("The real app failure control did not pass")
      }
      if (!isTRUE(report[["cleanup_verified"]])) {
        stop("Owned resources were not cleaned up")
      }
      cache_limited <- identical(context[["profile"]], "config") &&
        isTRUE(report[["jwks_cache_policy"]][["no_store"]])
      mtls_limited <- identical(
        spec[["plan_variant"]][["sender_constrain"]],
        "mtls"
      )
      if (
        mtls_limited &&
          !all(vapply(
            report[["mtls_controls"]],
            function(row) {
              identical(
                openid_variant_key(row[["variant"]]),
                openid_variant_key(variant)
              )
            },
            logical(1)
          ))
      ) {
        stop("mTLS control variants do not match this plan")
      }
      if (
        mtls_limited &&
          !openid_mtls_controls_match(report[["mtls_controls"]], context, ids)
      ) {
        stop("Missing isolated mTLS certificate controls")
      }
      advisory_limited <- any(vapply(
        expected,
        function(e) identical(e[["advisory_policy"]], "state_length_over_128"),
        logical(1)
      ))
      profile_limitations <- unlist(profile[["coverage_limitations"]])
      if (
        identical(callback_policy, "opaque_error_v1") &&
          any(vapply(
            expected,
            function(e) {
              identical(e[["outcome"]], "callback_rejected")
            },
            logical(1)
          ))
      ) {
        profile_limitations <- setdiff(
          profile_limitations,
          "http_callback_rejection_retains_query"
        )
      }
      check <- list(
        gate_passed = TRUE,
        selection_complete = TRUE,
        coverage_complete = isTRUE(profile[["complete_profile"]]) &&
          !cache_limited &&
          !mtls_limited &&
          !advisory_limited,
        coverage_limitations = as.list(unique(c(
          profile_limitations,
          if (advisory_limited) "oauth_state_length_over_128_warning",
          if (mtls_limited) "mtls_resource_denial_not_established",
          if (
            mtls_limited && identical(variant[["client_auth_type"]], "mtls")
          ) {
            c(
              "suite_exact_certificate_registration_only",
              "mtls_client_authentication_denial_not_tested"
            )
          },
          if (cache_limited) {
            "suite_jwks_no_store_prevents_cached_key_refresh_test"
          }
        ))),
        cached_key_refresh_tested = if (cache_limited) FALSE else NULL,
        reason = NULL
      )
      c(
        check,
        openid_result_assessment(
          report,
          expected,
          spec[["available_modules"]],
          check[["coverage_limitations"]]
        )
      )
    },
    error = function(e) {
      c(
        list(
          gate_passed = FALSE,
          selection_complete = FALSE,
          coverage_complete = FALSE,
          reason = conditionMessage(e)
        ),
        openid_failed_assessment()
      )
    }
  )
}

openid_report_context <- function(root, profile, transport, package_version) {
  lock <- openid_lock(root)
  source <- openid_source_identity(root)
  random <- function() paste(format(openssl::rand_bytes(12)), collapse = "")
  dependencies <- c(
    "httr2",
    "jsonlite",
    "openssl",
    "processx",
    "callr",
    "chromote",
    "ps",
    if (!identical(transport, "sync")) c(transport, "promises", "later")
  )
  list(
    schema_version = 4L,
    status = "failed",
    run_id = random(),
    attempt_id = random(),
    checkout_revision = source[["revision"]],
    checkout_dirty = source[["dirty"]],
    checkout_source = source,
    source_verified = FALSE,
    source_revision = lock[["source_revision"]],
    images = lock[["images"]],
    profile = profile,
    transport = transport,
    callback_rejection_policy = "opaque_error_v1",
    package_version = package_version,
    r_version = as.character(getRversion()),
    r_platform = R.version[["platform"]],
    dependency_versions = setNames(
      lapply(
        dependencies,
        function(package) as.character(utils::packageVersion(package))
      ),
      dependencies
    ),
    results = list(),
    cleanup_verified = FALSE,
    gate_passed = FALSE,
    selection_complete = FALSE,
    coverage_complete = FALSE,
    upstream_plan_complete = FALSE,
    assessment = openid_failed_assessment()[["assessment"]]
  )
}
