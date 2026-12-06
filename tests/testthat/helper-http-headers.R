test_request_headers <- function(req) {
  headers <- httr2::req_get_headers(req, "reveal")
  stats::setNames(headers, tolower(names(headers)))
}

test_request_authorization <- function(req) {
  test_request_headers(req)[["authorization"]]
}
