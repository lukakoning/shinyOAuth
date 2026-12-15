test_that("managed revocation skips unrepresentable remaining timeouts", {
  manager <- manager_test_fixture()[["manager"]]
  client <- manager[["clients"]][["a"]]
  token <- manager_test_token()
  observed <- numeric()
  local_mocked_bindings(
    Sys.time = function() as.POSIXct(0, origin = "1970-01-01"), .package = "base"
  )
  local_mocked_bindings(
    revoke_token = function(...) {
      observed <<- c(observed, getOption("shinyOAuth.timeout"))
      list(supported = FALSE)
    }
  )
  for (budget in c(0, 0.0005, 0.001, 1, 5)) {
    connection_manager_revoke(manager, client, token, budget, kinds = "access")
  }
  expect_equal(observed, c(0.001, 1, 2))
})
