test_that("resource_hosts constrains URL and prebuilt requests before authentication", {
  withr::local_options(shinyOAuth.allowed_hosts = NULL)
  for (check in c(FALSE, TRUE)) {
    req <- resource_req(
      "fixture",
      "https://api.example.com/data",
      check_url = check,
      resource_hosts = "api.example.com"
    )
    expect_s3_class(req, "httr2_request")
    for (url in c(
      "https://other.example.com/data",
      "https://api.example.com.other/data"
    )) {
      expect_error(
        resource_req(
          "fixture",
          url,
          check_url = check,
          resource_hosts = "api.example.com"
        ),
        "resource_hosts"
      )
      expect_error(
        perform_resource_req(
          "fixture",
          httr2::request(url),
          check_url = check,
          resource_hosts = "api.example.com"
        ),
        "resource_hosts"
      )
    }
  }
  for (bad in list(
    character(),
    NA_character_,
    "",
    c("api.example.com", NA),
    1
  )) {
    expect_error(
      resource_req("fixture", "https://api.example.com", resource_hosts = bad),
      "resource_hosts must"
    )
  }
  withr::local_options(shinyOAuth.allowed_hosts = "other.example.com")
  expect_error(
    resource_req(
      "fixture",
      "https://api.example.com",
      resource_hosts = "api.example.com"
    ),
    "host/scheme"
  )
})

# --- Relative URLs -----------------------------------------------------------

test_that("resource_req rejects relative URLs", {
  expect_error(
    resource_req(token = "tok", url = "/api/resource"),
    class = "shinyOAuth_input_error"
  )

  expect_error(
    resource_req(token = "tok", url = "api/resource"),
    class = "shinyOAuth_input_error"
  )

  expect_error(
    resource_req(token = "tok", url = ""),
    class = "shinyOAuth_input_error"
  )
})

# --- Schemeless URLs ---------------------------------------------------------

test_that("resource_req rejects schemeless URLs", {
  # Schemeless hostname (would pass is_ok_host via normalization, but
  # resource_req requires an explicit scheme)
  expect_error(
    resource_req(token = "tok", url = "api.example.com/resource"),
    class = "shinyOAuth_input_error"
  )

  # Schemeless localhost (would pass is_ok_host via http:// normalization)
  expect_error(
    resource_req(token = "tok", url = "localhost:8080/api"),
    class = "shinyOAuth_input_error"
  )

  # Non-HTTP scheme
  expect_error(
    resource_req(token = "tok", url = "ftp://files.example.com/data"),
    class = "shinyOAuth_input_error"
  )
})

# --- Insecure HTTP hosts ----------------------------------------------------

test_that("resource_req rejects plain HTTP to non-loopback hosts", {
  expect_error(
    resource_req(token = "tok", url = "http://evil.example.com/leak"),
    class = "shinyOAuth_input_error"
  )

  expect_error(
    resource_req(token = "tok", url = "http://api.example.com/v1"),
    class = "shinyOAuth_input_error"
  )
})

# --- Allowed HTTP loopback hosts --------------------------------------------

test_that("resource_req allows HTTP to localhost/loopback", {
  req <- resource_req(token = "tok", url = "http://localhost:8080/api")
  expect_s3_class(req, "httr2_request")

  req2 <- resource_req(token = "tok", url = "http://127.0.0.1:3000/api")
  expect_s3_class(req2, "httr2_request")
})

# --- HTTPS always allowed ---------------------------------------------------

test_that("resource_req allows HTTPS URLs", {
  req <- resource_req(
    token = "tok",
    url = "https://api.example.com/resource"
  )
  expect_s3_class(req, "httr2_request")
})

# --- Disallowed hosts via option --------------------------------------------

test_that("resource_req rejects hosts not in allowed_hosts option", {
  withr::local_options(shinyOAuth.allowed_hosts = c("trusted.example.com"))

  # Allowed host passes
  req <- resource_req(
    token = "tok",
    url = "https://trusted.example.com/api"
  )
  expect_s3_class(req, "httr2_request")

  # Disallowed host is rejected
  expect_error(
    resource_req(token = "tok", url = "https://evil.example.com/steal"),
    class = "shinyOAuth_input_error"
  )
})

# --- check_url = FALSE override ---------------------------------------------

test_that("resource_req skips validation when check_url = FALSE", {
  # Even a blatantly bad URL is accepted
  req <- resource_req(
    token = "tok",
    url = "http://evil.example.com/leak",
    check_url = FALSE
  )
  expect_s3_class(req, "httr2_request")
})

# --- Non-string / NULL URL --------------------------------------------------

test_that("resource_req rejects NULL and non-string URLs", {
  expect_error(
    resource_req(token = "tok", url = NULL),
    class = "shinyOAuth_input_error"
  )

  expect_error(
    resource_req(token = "tok", url = 42),
    class = "shinyOAuth_input_error"
  )
})

test_that("resource_req reports the same invalid URL for ordinary and secret headers", {
  values <- list("fixture")
  if ("secret_value" %in% getNamespaceExports("httr2")) {
    values[[2L]] <- getExportedValue("httr2", "secret_value")("fixture")
  }
  for (value in values) {
    expect_error(
      resource_req("tok", NA_character_, headers = list(`X-App` = value)),
      "url must be a non-empty string", class = "shinyOAuth_input_error"
    )
  }
})

test_that("resource helpers reject invalid check_url before attaching credentials", {
  local_mocked_bindings(
    build_client_bearer_authorized_request = function(...) {
      stop("credentials must not be attached")
    },
    .package = "shinyOAuth"
  )
  invalid <- list(
    NULL,
    logical(),
    NA,
    c(TRUE, FALSE),
    "TRUE",
    "FALSE",
    0,
    1,
    list(TRUE),
    list(FALSE),
    NA_character_
  )
  for (helper in list(resource_req, perform_resource_req)) {
    targets <- list("https://api.example.com/data")
    if (identical(helper, perform_resource_req)) {
      targets <- c(targets, list(httr2::request(targets[[1L]])))
    }
    for (target in targets) {
      for (flag in invalid) {
        expect_error(
          helper(token = "access", url = target, check_url = flag),
          "check_url must be a single non-missing logical value",
          class = "shinyOAuth_input_error"
        )
      }
    }
  }
})
