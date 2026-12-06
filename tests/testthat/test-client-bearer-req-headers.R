test_that("resource_req accepts named character vector headers", {
  req <- resource_req(
    token = "tok",
    url = "https://example.com/base",
    headers = c(Accept = "application/json", `X-Test` = "1")
  )

  headers <- test_request_headers(req)
  expect_equal(headers[["authorization"]], "Bearer tok")
  expect_equal(headers[["accept"]], "application/json")
  expect_equal(headers[["x-test"]], "1")
})

test_that("resource_req ignores invalid headers input with warning", {
  expect_warning(
    req <- resource_req(
      token = "tok",
      url = "https://example.com/base",
      headers = c("application/json")
    ),
    regexp = "Ignoring invalid client bearer headers"
  )

  expect_equal(test_request_authorization(req), "Bearer tok")
  dry <- httr2::req_dry_run(req, quiet = TRUE)
  # Accept remains at package/httr2 default since invalid input was ignored
  expect_equal(dry[["headers"]][["accept"]], "*/*")
  # And no extra custom header slipped through
  expect_null(dry[["headers"]][["x-test"]])
})
