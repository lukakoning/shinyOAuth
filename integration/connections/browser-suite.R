#' Run a retained connection browser suite
#'
#' Load the selected provider fixture and run each scenario in a fresh test
#' environment. Write sanitized evidence even when a test fails.
#'
#' @param files Scenario files relative to integration/connections.
#' @param evidence Suite-specific evidence including the gate identifier.
#' @param prefix Artifact directory prefix.
#' @param fixture Provider fixture file.
#' @param extra_packages Packages required by this suite beyond the shared
#'   dependencies.
#' @param fail_on_warning Whether warnings fail this suite.
#' @return The evidence list, invisibly.
#' @keywords internal
#' @noRd
run_connection_suite <- function(
  files,
  evidence,
  prefix = "",
  fixture = "fixture-provider.R",
  extra_packages = "future",
  fail_on_warning = FALSE
) {
  required <- c(
    "shinyOAuth",
    "shiny",
    "httpuv",
    "webfakes",
    "chromote",
    "testthat",
    "callr",
    "withr",
    "curl",
    "jsonlite",
    "promises",
    "mirai",
    extra_packages
  )
  missing <- Filter(
    function(package) !requireNamespace(package, quietly = TRUE),
    required
  )
  if (length(missing)) {
    stop("Missing browser-test packages: ", paste(missing, collapse = ", "))
  }
  retention_root <- normalizePath(".", winslash = "/")
  retention_evidence_env <- new.env(parent = emptyenv())
  authorization_method <- evidence[["authorization_method"]]
  dir <- file.path(retention_root, "integration", "connections")
  artifacts <- file.path(
    dir,
    ".artifacts",
    paste0(prefix, format(Sys.time(), "%Y%m%d-%H%M%S"))
  )
  dir.create(artifacts, recursive = TRUE)
  evidence[["status"]] <- "failed"
  evidence[["versions"]] <- stats::setNames(
    lapply(required, function(package) {
      as.character(utils::packageVersion(package))
    }),
    required
  )
  on.exit(
    {
      evidence[["chrome"]] <- retention_evidence_env[["chrome"]]
      jsonlite::write_json(
        evidence,
        file.path(artifacts, "evidence.json"),
        auto_unbox = TRUE,
        pretty = TRUE
      )
    },
    add = TRUE
  )
  for (file in c(fixture, "helper-browser.R")) {
    source(file.path(dir, file), local = TRUE)
  }

  counts <- do.call(
    rbind,
    lapply(files, function(file) {
      as.data.frame(testthat::test_file(
        file.path(dir, file),
        env = environment(),
        reporter = "summary",
        stop_on_failure = FALSE
      ))
    })
  )
  for (field in c("passed", "failed", "error", "skipped", "warning")) {
    evidence[[field]] <- sum(counts[[field]])
  }
  # Keep the existing plural keys for readers of earlier account and scope reports.
  if (evidence[["gate"]] %in% c("account retention", "P7a")) {
    evidence[["failures"]] <- evidence[["failed"]]
    evidence[["errors"]] <- evidence[["error"]]
  }
  if (
    !nrow(counts) ||
      evidence[["failed"]] ||
      evidence[["error"]] ||
      evidence[["skipped"]] ||
      (fail_on_warning && evidence[["warning"]])
  ) {
    stop(evidence[["gate"]], " browser gate did not fully pass")
  }
  evidence[["status"]] <- "passed"
  cat(
    evidence[["gate"]],
    "browser gate passed with",
    evidence[["passed"]],
    "assertions and no skips.\n"
  )
  invisible(evidence)
}
