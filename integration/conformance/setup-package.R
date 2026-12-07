local({
  loaded_path <- normalizePath(
    getNamespaceInfo(asNamespace("shinyOAuth"), "path"),
    winslash = "/"
  )
  expected_path <- Sys.getenv("SHINYOAUTH_CONFORMANCE_PACKAGE_PATH")
  if (!identical(loaded_path, expected_path)) {
    stop(
      "Conformance tests must load this checkout's private installation",
      call. = FALSE
    )
  }
})
