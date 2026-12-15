# Run from the repository root using the R audit runner in AGENTS.md.
# Nested functions contribute to the size of their parent. Do not sum rows.

#' Measure the source span of every function in one package file
#'
#' Parse source without loading the package. Exclude blank and comment-only
#' lines so changes to documentation do not move a function up the list.
#'
#' @param path Path to an R source file.
#' @return A data frame of function locations and sizes, or NULL for no functions.
#' @keywords internal
#' @noRd
measure_functions <- function(path) {
  lines <- readLines(path, warn = FALSE, encoding = "UTF-8")
  active <- !grepl("^[[:space:]]*(#|$)", lines)
  parsed <- getParseData(parse(
    file = path,
    keep.source = TRUE,
    encoding = "UTF-8"
  ))
  parents <- parsed[["parent"]][parsed[["token"]] == "FUNCTION"]
  if (!length(parents)) {
    return(NULL)
  }
  spans <- parsed[match(parents, parsed[["id"]]), ]
  start <- spans[["line1"]]
  end <- spans[["line2"]]
  cumulative <- c(0L, cumsum(active))
  data.frame(
    file = basename(path),
    line = start,
    code = cumulative[end + 1L] - cumulative[start],
    signature = substr(trimws(lines[start]), 1L, 65L)
  )
}

files <- list.files("R", pattern = "\\.R$", full.names = TRUE)
sizes <- do.call(rbind, lapply(files, measure_functions))
print(utils::head(sizes[order(-sizes[["code"]]), ], 25L), row.names = FALSE)
