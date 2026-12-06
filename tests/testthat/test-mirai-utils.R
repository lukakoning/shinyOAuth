# Tests for mirai-related utilities:
# - mirai_daemons_active() / mirai_connection_count()
# - classify_mirai_error()
# - async_dispatch() .timeout / shinyOAuth.async_timeout option
# - async_backend_available() with daemons_set()

# --- mirai_daemons_active / mirai_connection_count -------------------------

test_that("mirai_daemons_active returns TRUE when daemons are set", {
  skip_on_cran()
  skip_if_not_installed("mirai")

  mirai::daemons(sync = TRUE)
  withr::defer(mirai::daemons(0))

  expect_true(shinyOAuth:::mirai_daemons_active())
})

test_that("mirai_daemons_active returns FALSE when no daemons", {
  skip_on_cran()
  skip_if_not_installed("mirai")

  tryCatch(mirai::daemons(0), error = function(...) NULL)

  expect_false(shinyOAuth:::mirai_daemons_active())
})

test_that("mirai_daemons_active fails closed on backend errors", {
  skip_if_not_installed("mirai")
  local_mocked_bindings(
    daemons_set = function(...) stop("backend unavailable"),
    .package = "mirai"
  )
  expect_false(shinyOAuth:::mirai_daemons_active())
})

test_that("mirai_connection_count returns count when daemons active", {
  skip_on_cran()
  skip_if_not_installed("mirai")

  local_mocked_bindings(
    info = function(...) list(connections = 3L),
    .package = "mirai"
  )

  count <- shinyOAuth:::mirai_connection_count()
  expect_equal(count, 3L)
})

test_that("mirai_connection_count returns 0L on error", {
  skip_on_cran()
  skip_if_not_installed("mirai")

  local_mocked_bindings(
    info = function(...) stop("boom"),
    .package = "mirai"
  )
  expect_equal(shinyOAuth:::mirai_connection_count(), 0L)
})

# --- classify_mirai_error --------------------------------------------------

test_that("classify_mirai_error returns NULL for non-errors", {
  skip_if_not_installed("mirai")
  expect_null(shinyOAuth:::classify_mirai_error(42))
  expect_null(shinyOAuth:::classify_mirai_error("hello"))
  expect_null(shinyOAuth:::classify_mirai_error(NULL))
  expect_null(shinyOAuth:::classify_mirai_error(list(a = 1)))
})

test_that("classify_mirai_error returns NULL when mirai not installed", {
  local_mocked_bindings(
    is_installed = function(pkg, ...) if (pkg == "mirai") FALSE else TRUE,
    .package = "rlang"
  )
  expect_null(shinyOAuth:::classify_mirai_error("anything"))
})

test_that("classify_mirai_error returns 'mirai_error' for code errors", {
  skip_if_not_installed("mirai")
  # Mock: is_mirai_error returns TRUE, others FALSE
  local_mocked_bindings(
    is_mirai_error = function(x) TRUE,
    is_mirai_interrupt = function(x) FALSE,
    is_error_value = function(x) FALSE,
    .package = "mirai"
  )
  expect_equal(
    shinyOAuth:::classify_mirai_error("some error"),
    "mirai_error"
  )
})

test_that("classify_mirai_error returns 'mirai_interrupt' for interrupts", {
  skip_if_not_installed("mirai")
  local_mocked_bindings(
    is_mirai_error = function(x) FALSE,
    is_mirai_interrupt = function(x) TRUE,
    is_error_value = function(x) FALSE,
    .package = "mirai"
  )
  expect_equal(
    shinyOAuth:::classify_mirai_error("interrupted"),
    "mirai_interrupt"
  )
})

test_that("classify_mirai_error returns 'mirai_timeout' for errorValue 5", {
  skip_if_not_installed("mirai")
  val <- structure(5L, class = "errorValue")
  local_mocked_bindings(
    is_mirai_error = function(x) FALSE,
    is_mirai_interrupt = function(x) FALSE,
    is_error_value = function(x) inherits(x, "errorValue"),
    .package = "mirai"
  )
  expect_equal(
    shinyOAuth:::classify_mirai_error(val),
    "mirai_timeout"
  )
})

test_that("classify_mirai_error returns 'mirai_connection_reset' for errorValue 19", {
  skip_if_not_installed("mirai")
  val <- structure(19L, class = "errorValue")
  local_mocked_bindings(
    is_mirai_error = function(x) FALSE,
    is_mirai_interrupt = function(x) FALSE,
    is_error_value = function(x) inherits(x, "errorValue"),
    .package = "mirai"
  )
  expect_equal(
    shinyOAuth:::classify_mirai_error(val),
    "mirai_connection_reset"
  )
})

test_that("classify_mirai_error returns 'mirai_error_value' for other error values", {
  skip_if_not_installed("mirai")
  val <- structure(99L, class = "errorValue")
  local_mocked_bindings(
    is_mirai_error = function(x) FALSE,
    is_mirai_interrupt = function(x) FALSE,
    is_error_value = function(x) inherits(x, "errorValue"),
    .package = "mirai"
  )
  expect_equal(
    shinyOAuth:::classify_mirai_error(val),
    "mirai_error_value"
  )
})

# --- async_dispatch: .timeout / shinyOAuth.async_timeout --------------------

test_that("resolve_async_timeout enforces mirai's integer range", {
  expect_null(shinyOAuth:::resolve_async_timeout())
  expect_identical(shinyOAuth:::resolve_async_timeout(0), 0L)
  expect_identical(
    shinyOAuth:::resolve_async_timeout(.Machine[["integer.max"]]),
    .Machine[["integer.max"]]
  )

  withr::local_options(list(warn = 2))
  expect_error(
    shinyOAuth:::resolve_async_timeout(
      as.double(.Machine[["integer.max"]]) + 1
    ),
    class = "shinyOAuth_config_error"
  )
  expect_error(
    shinyOAuth:::resolve_async_timeout(1.5),
    class = "shinyOAuth_config_error"
  )
})

test_that("async_dispatch forwards mirai timeout settings with explicit precedence", {
  skip_if_not_installed("mirai")
  local_mocked_bindings(
    mirai_daemons_active = function() TRUE,
    .package = "shinyOAuth"
  )
  seen <- "not dispatched"
  result <- new.env(parent = emptyenv())
  local_mocked_bindings(
    mirai = function(..., .timeout) {
      seen <<- .timeout
      result
    },
    .package = "mirai"
  )
  cases <- list(
    list(explicit = 5000, option = NULL, expected = 5000L),
    list(explicit = NULL, option = 8000, expected = 8000L),
    list(explicit = 5000, option = 99999, expected = 5000L),
    list(explicit = NULL, option = NULL, expected = NULL)
  )
  for (case in cases) {
    seen <- "not dispatched"
    withr::local_options(list(shinyOAuth.async_timeout = case[["option"]]))
    expect_identical(
      shinyOAuth:::async_dispatch(quote(1 + 1), list(),
        .timeout = case[["explicit"]]),
      result
    )
    expect_identical(seen, case[["expected"]])
  }
})

test_that("async_dispatch rejects oversized mirai timeout options before dispatch", {
  skip_if_not_installed("mirai")
  local_mocked_bindings(
    mirai_daemons_active = function() TRUE,
    .package = "shinyOAuth"
  )
  local_mocked_bindings(
    mirai = function(...) fail("Invalid timeout reached mirai"),
    .package = "mirai"
  )
  withr::local_options(list(
    shinyOAuth.async_timeout = as.double(.Machine[["integer.max"]]) + 1,
    warn = 2
  ))
  expect_error(
    shinyOAuth:::async_dispatch(quote(1 + 1), list()),
    class = "shinyOAuth_config_error"
  )
})

test_that("async_dispatch declares parallel-safe RNG for futures", {
  skip_if_not_installed("promises")
  skip_if_not_installed("future")

  captured_seed <- NULL
  local_mocked_bindings(
    mirai_daemons_active = function() FALSE,
    .package = "shinyOAuth"
  )
  local_mocked_bindings(
    nbrOfWorkers = function(...) 1L,
    .package = "future"
  )
  local_mocked_bindings(
    future_promise = function(..., seed = FALSE) {
      captured_seed <<- seed
      structure(list(), class = "mock_future_promise")
    },
    .package = "promises"
  )

  result <- shinyOAuth:::async_dispatch(quote(stats::runif(1)), list())

  expect_s3_class(result, "mock_future_promise")
  expect_true(isTRUE(captured_seed))
})

# --- async_backend_available uses daemons_set() ----------------------------

test_that("async_backend_available returns 'mirai' when daemons are set", {
  skip_on_cran()
  skip_if_not_installed("mirai")

  mirai::daemons(sync = TRUE)
  withr::defer(mirai::daemons(0))

  expect_equal(shinyOAuth:::async_backend_available(), "mirai")
})

test_that("async_backend_available returns NULL when no backend configured", {
  skip_on_cran()

  # Ensure mirai daemons off
  if (rlang::is_installed("mirai")) {
    tryCatch(mirai::daemons(0), error = function(...) NULL)
  }

  # Ensure future sequential (nbrOfWorkers() returns 1 for sequential, but
  # sequential is still > 0, so mock it to fail or unload future)
  if (rlang::is_installed("future")) {
    old_plan <- future::plan()
    future::plan(future::sequential)
    withr::defer(future::plan(old_plan))
  }

  # With both backends "off", we need to mock to ensure neither is seen
  local_mocked_bindings(
    is_installed = function(pkg, ...) FALSE,
    .package = "rlang"
  )

  expect_null(shinyOAuth:::async_backend_available())
})

test_that("async_backend_available falls back to 'future' when mirai not set", {
  skip_on_cran()
  skip_if_not_installed("future")
  skip_if_not_installed("promises")

  # Ensure mirai daemons off
  if (rlang::is_installed("mirai")) {
    tryCatch(mirai::daemons(0), error = function(...) NULL)
  }

  old_plan <- future::plan()
  future::plan(future::multisession, workers = 1)
  withr::defer(future::plan(old_plan))

  expect_equal(shinyOAuth:::async_backend_available(), "future")
})

test_that("async_backend_available treats future::sequential as a configured future backend", {
  skip_on_cran()
  skip_if_not_installed("future")
  skip_if_not_installed("promises")

  if (rlang::is_installed("mirai")) {
    tryCatch(mirai::daemons(0), error = function(...) NULL)
  }

  old_plan <- future::plan()
  future::plan(future::sequential)
  withr::defer(future::plan(old_plan))

  expect_equal(shinyOAuth:::async_backend_available(), "future")
})
