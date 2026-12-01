## R CMD check results

`R CMD check --as-cran` on the 0.9.0 source tarball with Windows R 4.6.2 and
R-devel (r90926).

0 errors | 0 warnings | 0 notes

## Reverse dependencies

Compared `arcgisutils` and its six recursive strong reverse dependencies
against CRAN shinyOAuth 0.8.0 and the 0.9.0 candidate. There were no new
problems. The compiled-code note in `arcgisgeocode` was identical in both
checks. The `arcgisplaces` runtime checks used the CRAN Windows binary in
both environments because the local source build could not link.

## Changes in this update

Provider discovery now works with Okta and similar providers that omit
signing algorithms for unused JWT client authentication methods. Rejected
Shiny callbacks clear sensitive callback parameters from the address bar,
and OpenID Connect token refresh works after restoring a saved authorization
with `offline_access` consent.
