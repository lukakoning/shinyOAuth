# One R process only. For multiple workers use shared storage with native
# atomic insert-with-expiry and get-and-delete operations.
backing <- cachem::cache_mem(max_age = 600)
read_entry <- function(key) {
  entry <- backing[["get"]](key, missing = NULL)
  if (!is.null(entry) && as.numeric(Sys.time()) >= entry[["expires"]]) {
    backing[["remove"]](key)
    return(NULL)
  }
  entry
}
write_entry <- function(key, value, ttl = NULL) {
  if (is.null(ttl)) ttl <- 600
  backing[["set"]](key, list(value = value, expires = as.numeric(Sys.time()) + ttl))
}

my_cache <- custom_cache(
  get = function(key, missing = NULL) {
    entry <- read_entry(key)
    if (is.null(entry)) missing else entry[["value"]]
  },
  set = write_entry,
  remove = backing[["remove"]],
  take = function(key, missing = NULL) {
    entry <- read_entry(key)
    if (is.null(entry)) return(missing)
    backing[["remove"]](key)
    entry[["value"]]
  },
  # For multiple workers, use one conditional delete in the shared backend.
  take_if_equal = function(key, expected, missing = NULL) {
    entry <- read_entry(key)
    if (is.null(entry) || !identical(entry[["value"]], expected)) {
      return(missing)
    }
    backing[["remove"]](key)
    entry[["value"]]
  },
  set_if_absent = function(key, value, ttl = NULL) {
    if (!is.null(read_entry(key))) return(FALSE)
    write_entry(key, value, ttl)
    TRUE
  },
  info = function() list(max_age = 600)
)
