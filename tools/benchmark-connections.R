# Run from the repository root with this checkout installed.
# Compare the same synthetic connection counts on one machine. All timings
# exclude login, network calls and the initial creation of the Shiny session.
fixtures <- new.env(parent = asNamespace("shinyOAuth"))
for (file in c(
  "helper-login.R",
  "helper-client-resources.R",
  "helper-connection-manager.R"
)) {
  sys.source(file.path("tests", "testthat", file), envir = fixtures)
}

#' Time one invalidated list read, cached reads and routine polls
#'
#' Invalidate the app's reactive list after populating the lifecycle cache.
#' Time the actions independently so setup and observer work stay out of the
#' list read. The fixture uses a single registered provider for every grant.
#'
#' @param sizes Increasing retained connection counts.
#' @param repetitions Number of samples for each size.
#' @return Median milliseconds per operation at each size.
#' @keywords internal
#' @noRd
benchmark_connections <- function(sizes = c(1L, 10L, 50L), repetitions = 3L) {
  f <- fixtures[["manager_test_fixture"]]()
  cookie <- fixtures[["manager_test_cookie"]](f)
  results <- new.env(parent = emptyenv())
  shiny::testServer(
    shinyOAuth::oauth_connections_server,
    args = list(id = "health", manager = f[["manager"]]),
    session = fixtures[["manager_test_session"]](cookie),
    {
      hooks <- controller[["hooks"]]("a")
      changed <- controller[["changed"]]
      for (n in sizes) {
        for (i in seq_len(n - length(controller[["records"]]()))) {
          context <- hooks[["prepare"]]()
          hooks[["accept"]](
            fixtures[["manager_test_token"]](),
            context,
            as.numeric(Sys.time())
          )
        }
        session[["flushReact"]]()
        stopifnot(length(connections()) == n)
        times <- replicate(repetitions, {
          changed(changed() + 1)
          session[["flushReact"]]()
          rebuild <- system.time(connections())[["elapsed"]]
          stopifnot(length(connections()) == n)
          cached <- system.time(
            for (i in 1:100) {
              connections()
            }
          )[["elapsed"]]
          poll <- system.time(
            for (i in 1:5) {
              controller[["poll"]]()
            }
          )[["elapsed"]]
          1000 *
            c(
              rebuild_ms = rebuild,
              cached_ms = cached / 100,
              poll_ms = poll / 5
            )
        })
        results[[as.character(n)]] <- c(
          records = n,
          apply(times, 1, stats::median)
        )
      }
    }
  )
  do.call(rbind, as.list(results)[as.character(sizes)])
}

print(benchmark_connections())
