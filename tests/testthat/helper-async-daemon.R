# Reuse the checkout installation within a test run.
installed_shinyoauth_path <- local({
  installed_path <- NULL
  function() {
    if (!is.null(installed_path)) {
      return(installed_path)
    }

    path <- getNamespaceInfo("shinyOAuth", "path")
    if (file.exists(file.path(path, "Meta", "package.rds"))) {
      # R CMD check installs shinyOAuth before running the tests
      installed_path <<- path
    } else {
      new_lib <- tempfile("shinyOAuth-dev-lib-")
      dir.create(new_lib)
      callr::rcmd(
        "INSTALL",
        c(
          "-l",
          new_lib,
          "--data-compress=none",
          "--no-byte-compile",
          "--no-data",
          "--no-demo",
          "--no-docs",
          "--no-help",
          "--no-html",
          "--use-vanilla",
          path
        ),
        fail_on_status = TRUE
      )
      installed_path <<- normalizePath(
        file.path(new_lib, "shinyOAuth"),
        "/"
      )
    }
    installed_path
  }
})

# Ensure worker processes can load shinyOAuth, installing the checkout into a
# shared temporary library first if needed.
local_shinyoauth_install <- function(.local_envir = parent.frame()) {
  # run-local.R already built the checkout in this session.
  test_library <- getOption(".shinyOAuth.test_library")
  pkg_path <- if (is.null(test_library)) {
    installed_shinyoauth_path()
  } else {
    file.path(test_library, "shinyOAuth")
  }
  pkg_path <- normalizePath(pkg_path, winslash = "/", mustWork = TRUE)
  test_library <- dirname(pkg_path)
  withr::local_libpaths(test_library, "prefix", .local_envir = .local_envir)
  # Worker processes inherit R_LIBS from the parent's environment
  libs <- paste(.libPaths(), collapse = .Platform[["path.sep"]])
  withr::local_envvar(
    R_LIBS = libs,
    R_LIBS_USER = libs,
    .local_envir = .local_envir
  )
  invisible(pkg_path)
}

assert_shinyoauth_worker_path <- function(actual_path, expected_path) {
  if (is.character(actual_path) && length(actual_path) == 1L) {
    actual_path <- normalizePath(actual_path, winslash = "/", mustWork = FALSE)
  }
  if (!identical(actual_path, expected_path)) {
    stop(
      "Worker did not load shinyOAuth from the test library. Expected ",
      expected_path,
      "; worker returned ",
      paste(actual_path, collapse = " "),
      call. = FALSE
    )
  }
}

# Start real mirai daemons for a test, skipping when they cannot be launched,
# and reset to no daemons when the test finishes.
local_daemons <- function(n = 1, ..., .env = parent.frame()) {
  skip_if_not_installed("mirai")
  expected_path <- local_shinyoauth_install(.local_envir = .env)
  ok <- tryCatch(
    {
      mirai::daemons(n, ...)
      TRUE
    },
    error = function(...) FALSE
  )
  skip_if(!ok, "Could not start mirai daemons")
  withr::defer(mirai::daemons(0), envir = .env)
  probe <- mirai::mirai(
    getNamespaceInfo(loadNamespace("shinyOAuth"), "path"),
    .timeout = 15000L
  )
  mirai::call_mirai(probe)
  assert_shinyoauth_worker_path(probe[["data"]], expected_path)
  invisible(TRUE)
}
