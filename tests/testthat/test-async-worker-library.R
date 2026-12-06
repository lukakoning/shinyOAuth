test_that("workers use the checkout with a same-version install on the library path", {
  skip_on_cran()
  skip_if_not_installed("mirai")

  expected_path <- local_shinyoauth_install()
  other_library <- withr::local_tempdir()
  expect_true(file.copy(expected_path, other_library, recursive = TRUE))
  withr::local_libpaths(other_library, "prefix")

  other_path <- callr::r(function() {
    getNamespaceInfo(loadNamespace("shinyOAuth"), "path")
  })
  expect_identical(
    normalizePath(other_path, winslash = "/"),
    normalizePath(file.path(other_library, "shinyOAuth"), winslash = "/")
  )
  expect_error(
    assert_shinyoauth_worker_path(other_path, expected_path),
    "Worker did not load shinyOAuth from the test library"
  )

  local_daemons(1, rs = "--vanilla")
  probe <- mirai::mirai(
    getNamespaceInfo(loadNamespace("shinyOAuth"), "path"),
    .timeout = 15000L
  )
  mirai::call_mirai(probe)
  expect_identical(
    normalizePath(probe[["data"]], winslash = "/"),
    expected_path
  )
})
