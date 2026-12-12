# In server(), let the module replace and revoke the tokens it owns.
# Each button triggers a separate action.
if (interactive()) {
  shiny::observeEvent(input[["profile"]], {
    shiny::req(auth[["authenticated"]])
    user_info <- get_userinfo(client, auth[["token"]])
  })
  shiny::observeEvent(input[["renew"]], {
    connection <- shiny::req(auth[["connection"]]())
    connection[["refresh"]]()
  })
  shiny::observeEvent(input[["sign_out"]], auth[["logout"]]())
}

# Outside the module, use these helpers only for tokens your code manages.
if (interactive()) {
  # Requires an introspection endpoint. NA means activity is unknown.
  result <- introspect_token(client, my_token)
  isTRUE(result[["active"]])

  # When refreshing, keep the replacement, including any rotated refresh token.
  my_token <- refresh_token(client, my_token)
}

# Call this separately when the user disconnects.
disconnect <- function(client, my_token) {
  revoke_token(client, my_token, token_kind = "refresh")
}
