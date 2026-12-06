test_request_authorization <- function(req) {
  httr2::req_get_headers(req, "reveal")[["Authorization"]]
}
