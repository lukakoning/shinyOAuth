expect_mtls_refresh_denied <- function(fixture, token, reason, certificate = NULL) {
  root <- fixture[["root"]]
  request <- httr2::request(paste0(fixture[["issuer"]], "/mtls/token")) |>
    httr2::req_options(cainfo = file.path(root, "ca.pem")) |>
    httr2::req_body_form(
      client_id = "client",
      grant_type = "refresh_token",
      refresh_token = token@refresh_token
    ) |>
    httr2::req_error(is_error = function(...) FALSE) |>
    httr2::req_timeout(5)
  if (!is.null(certificate)) {
    request <- request |>
      httr2::req_options(
        sslcert = file.path(root, paste0(certificate, ".pem")),
        sslkey = file.path(root, paste0(certificate, "-key.pem"))
      )
  }
  response <- httr2::req_perform(request)
  testthat::expect_identical(httr2::resp_status(response), 400L)
  testthat::expect_identical(httr2::resp_header(response, "cache-control"), "no-store")
  testthat::expect_identical(
    httr2::resp_body_json(response),
    list(error = "invalid_grant", reason = reason)
  )
}

refresh_mtls_token <- function(client, token, async) {
  result <- shinyOAuth::refresh_token(client, token, async = async)
  if (!async) {
    return(result)
  }
  testthat::expect_true(promises::is.promise(result))
  refreshed <- NULL
  failure <- NULL
  promises::then(
    result,
    onFulfilled = function(value) {
      refreshed <<- value
    },
    onRejected = function(error) {
      failure <<- error
    }
  )
  deadline <- Sys.time() + 30
  while (is.null(refreshed) && is.null(failure) && Sys.time() < deadline) {
    later::run_now(0.02)
  }
  if (!is.null(failure)) {
    stop(failure)
  }
  if (is.null(refreshed)) {
    stop("Certificate-bound refresh timed out")
  }
  refreshed
}

run_public_mtls_refresh <- function(alg) {
  fixture <- strict_as_fixture(alg, authentication = "public_mtls_refresh")
  issuer <- fixture[["issuer"]]
  withr::local_envvar(
    R_LIBS = paste(.libPaths(), collapse = .Platform[["path.sep"]])
  )
  mirai::daemons(1L, rs = "--vanilla")
  withr::defer(mirai::daemons(0L))

  certificates <- c("client", "alternate")
  for (certificate in certificates) {
    other <- setdiff(certificates, certificate)
    leaf <- openssl::read_cert(file.path(fixture[["root"]], paste0(certificate, ".pem")))
    encoded <- openssl::base64_encode(openssl::sha256(openssl::write_der(leaf)))
    thumbprint <- sub("=+$", "", chartr("+/", "-_", encoded))
    for (async in c(FALSE, TRUE)) {
      for (par in c(FALSE, TRUE)) {
        aliases <- c(
          list(token_endpoint = paste0(issuer, "/mtls/token")),
          if (par) list(pushed_authorization_request_endpoint = paste0(issuer, "/mtls/par"))
        )
        for (confirmation in c(FALSE, TRUE)) {
          client <- mtls_resource_client(
            fixture, alg, certificate, par, confirmation,
            auth_style = "none",
            endpoint_aliases = aliases
          )
          token <- mtls_resource_login(
            client, async,
            tempfile("exchange-", tmpdir = fixture[["root"]]),
            expected_par = par
          )
          testthat::expect_false(is.na(token@refresh_token))
          expect_mtls_refresh_denied(fixture, token, "refresh_certificate")
          other_client <- mtls_resource_client(
            fixture, alg, other, par, confirmation,
            auth_style = "none",
            endpoint_aliases = aliases
          )
          rejected <- testthat::expect_error(
            refresh_mtls_token(other_client, token, async),
            class = "shinyOAuth_http_error"
          )
          testthat::expect_identical(rejected[["status"]], 400L)
          testthat::expect_identical(rejected[["oauth_error"]], "invalid_grant")

          for (rotation in seq_len(2L)) {
            expect_mtls_refresh_denied(fixture, token, "refresh_certificate", other)
            refreshed <- refresh_mtls_token(client, token, async)
            testthat::expect_true(S7::S7_inherits(refreshed, shinyOAuth::OAuthToken))
            testthat::expect_false(is.na(refreshed@refresh_token))
            testthat::expect_false(identical(refreshed@refresh_token, token@refresh_token))
            testthat::expect_false(identical(refreshed@access_token, token@access_token))
            testthat::expect_identical(refreshed@granted_scopes, token@granted_scopes)
            if (confirmation) {
              testthat::expect_identical(refreshed@cnf[["x5t#S256"]], thumbprint)
            } else {
              testthat::expect_length(refreshed@cnf, 0L)
            }
            expect_mtls_refresh_denied(fixture, token, "refresh_token", certificate)
            resource <- shinyOAuth::resource_req(
              refreshed, paste0(issuer, "/resource/records"), client = client
            ) |>
              httr2::req_perform()
            testthat::expect_identical(httr2::resp_status(resource), 200L)
            testthat::expect_identical(httr2::resp_body_json(resource), list(
              resource = "certificate-bound-content"
            ))
            expect_mtls_resource_denied(mtls_resource_attack(fixture, refreshed, other))
            token <- refreshed
          }
        }
      }
    }
  }
}

for (alg in c("RS256", "RS384")) {
  testthat::test_that(
    paste("public-client certificate-bound refresh over TLS with", alg),
    run_public_mtls_refresh(alg)
  )
}
