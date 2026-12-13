test_that("protocol and validation code stay independent of Shiny controllers", {
  root <- test_path("..", "..", "R")
  skip_if_not(dir.exists(root), "Package R sources are unavailable")
  layers <- list.files(
    root,
    pattern = "^(authorization|callback|client|oauth21|token|userinfo|validation)__|^utils__(jwt|jwks)",
    full.names = TRUE
  )
  controllers <- list.files(
    root,
    pattern = "^(module__|oauth_module_server|connection_manager__|connection_module)",
    full.names = TRUE
  )
  expect_gt(length(layers), 0L)
  expect_gt(length(controllers), 0L)
  # Collect actual package bindings so moving or adding a controller updates
  # the check without a second list of names to maintain.
  bindings <- unlist(lapply(controllers, function(path) {
    unlist(lapply(parse(file = path, keep.source = FALSE), function(expr) {
      if (
        is.call(expr) &&
          identical(expr[[1]], as.name("<-")) &&
          is.symbol(expr[[2]])
      ) {
        as.character(expr[[2]])
      }
    }))
  }))
  expect_true("oauth_module_server" %in% bindings)
  for (path in layers) {
    symbols <- all.names(parse(file = path, keep.source = FALSE), unique = TRUE)
    forbidden <- intersect(symbols, c("shiny", bindings))
    expect_identical(
      forbidden,
      character(),
      info = paste(basename(path), paste(forbidden, collapse = ", "))
    )
  }
})
