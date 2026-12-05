# Install shinyOAuth is needed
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
      dir.create(new_lib <- tempfile("shinyOAuth-dev-lib-"))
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
  if (nzchar(Sys.getenv("SHINYOAUTH_TEST_LIBRARY"))) {
    return(invisible(FALSE))
  }

  pkg_path <- installed_shinyoauth_path()
  test_library <- dirname(pkg_path)
  withr::local_libpaths(test_library, "prefix", .local_envir = .local_envir)
  # Worker processes inherit R_LIBS from the parent's environment
  libs <- paste(.libPaths(), collapse = .Platform[["path.sep"]])
  withr::local_envvar(
    R_LIBS = libs,
    R_LIBS_USER = libs,
    .local_envir = .local_envir
  )
  invisible(TRUE)
}

# Start real mirai daemons for a test, skipping when they cannot be launched,
# and reset to no daemons when the test finishes.
local_daemons <- function(n = 1, ..., .env = parent.frame()) {
  skip_if_not_installed("mirai")
  local_shinyoauth_install(.local_envir = .env)
  ok <- tryCatch(
    {
      mirai::daemons(n, ...)
      TRUE
    },
    error = function(...) FALSE
  )
  skip_if(!ok, "Could not start mirai daemons")
  withr::defer(mirai::daemons(0), envir = .env)
  invisible(TRUE)
}
