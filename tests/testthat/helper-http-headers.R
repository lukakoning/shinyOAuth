test_request_authorization <- function(req) {
  if ("req_get_headers" %in% getNamespaceExports("httr2")) {
    get_headers <- getExportedValue("httr2", "req_get_headers")
    return(get_headers(req, "reveal")[["Authorization"]])
  }
  req[["headers"]][["Authorization"]]
}
