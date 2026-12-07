# shiny::testServer() calls shiny:::loadSupport(), which runs require(shiny).
# testthat sources testthat.R only in the main process, so in parallel workers
# shiny would be attached mid-suite, printing "Attaching package" and masking
# messages. Attach it up front (setup files run in every worker) to keep test
# output quiet.
suppressPackageStartupMessages(library(shiny))
