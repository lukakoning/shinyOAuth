# This file contains the helpers that inspect, select, decode, and validate
# JWK and JWKS key objects
# A JWK is one public key, and a JWKS is a set of those keys
# Used for choosing usable verification keys after a provider's key set has
# been fetched

# 1 JWKS verification helpers --------------------------------------------------

## 1.1 Select candidate keys ---------------------------------------------------

#' Normalize a JWK key_ops array
#'
#' `jsonlite` represents JSON arrays as unnamed lists when parsing with
#' `simplifyVector = FALSE`. Accept that representation only when every array
#' element is a scalar string. Character vectors remain supported for callers
#' that already hold normalized JWKs.
#'
#' @param value A JWK `key_ops` value.
#' @return A character vector, or `NULL` when the value is malformed.
#' @keywords internal
#' @noRd
normalize_jwk_key_ops <- function(value) {
  if (is.character(value)) {
    return(value)
  }
  if (
    !is.list(value) ||
      !is.null(names(value))
  ) {
    return(NULL)
  }

  scalar_strings <- vapply(
    value,
    function(operation) {
      is.character(operation) &&
        length(operation) == 1L &&
        !is.na(operation)
    },
    logical(1)
  )
  if (!all(scalar_strings)) {
    return(NULL)
  }

  vapply(value, identity, character(1))
}

# RFC 7517 section 4.3 requires use and key_ops to agree when both are present.
jwk_key_ops_consistent <- function(key, operations) {
  use <- key[["use"]]
  if (identical(use, "sig")) {
    return(all(operations %in% c("sign", "verify")))
  }
  if (identical(use, "enc")) {
    return(all(
      operations %in%
        c(
          "encrypt",
          "decrypt",
          "wrapKey",
          "unwrapKey",
          "deriveKey",
          "deriveBits"
        )
    ))
  }
  TRUE
}

#' Internal: Select candidate JWKs for signature verification
#'
#' Filters keys that declare use != "sig" while retaining keys that omit `use`.
#' Optionally restricts to a specific `kid` and orders candidates to prefer
#' keys whose JWK `alg` matches the JWT header algorithm when provided. Used
#' before JWT signature verification begins.
#'
#' @param jwks_or_keys A JWKS list (with `jwks_or_keys[["keys"]]`) or a normalized list of JWKs
#' @param header_alg Optional JWT header alg (character)
#' @param kid Optional key id to restrict candidates to
#' @param pins Optional character vector of JWK thumbprints (base64url, RFC 7638)
#'   to restrict candidate keys to. Only keys with matching thumbprints are
#'   returned.
#'
#' @return A list of JWKs, filtered and ordered by preference
#'
#' @keywords internal
#' @noRd
select_candidate_jwks <- function(
  jwks_or_keys,
  header_alg = NULL,
  kid = NULL,
  pins = NULL
) {
  # Normalize input to a list of key objects
  keys <- jwks_or_keys
  if (
    is.list(jwks_or_keys) &&
      !is.null(jwks_or_keys[["keys"]])
  ) {
    keys <- jwks_or_keys[["keys"]]
  }
  if (is.data.frame(keys)) {
    keys <- unname(lapply(seq_len(nrow(keys)), function(i) {
      as.list(keys[i, , drop = FALSE])
    }))
  } else if (is.list(keys)) {
    nm <- names(keys)
    if (
      !is.null(nm) && any(nm %in% c("kty", "kid", "n", "e", "crv", "x", "y"))
    ) {
      keys <- list(keys)
    }
  } else {
    err_parse("JWKS keys malformed")
  }

  if (!is.list(keys)) {
    keys <- list()
  }

  # Resolve identity before filtering by kid, use, algorithm or pins. An alias
  # must not give the same RSA modulus/exponent a second algorithm.
  keys <- bind_jwks_rsa_algorithms(keys)

  # Keep keys where use is missing or explicitly 'sig'
  keep_use <- vapply(
    keys,
    function(k) {
      u <- try(k[["use"]], silent = TRUE)
      if (inherits(u, "try-error") || is.null(u)) {
        return(TRUE)
      }
      is.character(u) && length(u) == 1L && identical(u, "sig")
    },
    logical(1)
  )
  keys <- keys[keep_use]

  # Honor key_ops: keep keys where key_ops is missing or includes "verify"
  # (RFC 7517 Section 4.3: key_ops restricts permitted operations)
  keep_ops <- vapply(
    keys,
    function(k) {
      valid_key_ops <- c(
        "sign",
        "verify",
        "encrypt",
        "decrypt",
        "wrapKey",
        "unwrapKey",
        "deriveKey",
        "deriveBits"
      )
      ops <- try(k[["key_ops"]], silent = TRUE)
      if (inherits(ops, "try-error") || is.null(ops)) {
        return(TRUE)
      }
      ops <- normalize_jwk_key_ops(ops)
      if (is.null(ops) || length(ops) == 0L || anyNA(ops)) {
        return(FALSE)
      }
      if (
        !all(nzchar(ops)) ||
          anyDuplicated(ops) > 0L ||
          !all(ops %in% valid_key_ops) ||
          !jwk_key_ops_consistent(k, ops)
      ) {
        return(FALSE)
      }
      # For signature verification, the key must support "verify"
      "verify" %in% ops
    },
    logical(1)
  )
  keys <- keys[keep_ops]

  # If a kid is provided, restrict to matching keys
  if (!is.null(kid)) {
    keys <- Filter(
      function(k) {
        kk <- k[["kid"]] %||% NA_character_
        is.character(kk) && length(kk) == 1L && !is.na(kk) && identical(kk, kid)
      },
      keys
    )
  }

  # Order by preference: JWK alg matching header_alg comes first
  if (
    length(keys) > 1L &&
      is.character(header_alg) &&
      length(header_alg) == 1L &&
      nzchar(header_alg)
  ) {
    ha <- header_alg
    ord_score <- vapply(
      keys,
      function(k) {
        ka <- try(k[["alg"]], silent = TRUE)
        if (inherits(ka, "try-error") || is.null(ka)) {
          return(1L)
        }
        if (!is.character(ka) || length(ka) != 1L || !nzchar(ka)) {
          return(1L)
        }
        if (identical(ka, ha)) 0L else 1L
      },
      integer(1)
    )
    idx <- order(ord_score)
    keys <- keys[idx]
  }

  # Filter by pins: only return keys whose thumbprint is in the pin list.
  # This ensures signature verification uses only pinned keys, not merely
  # that the JWKS passes a presence check.
  if (!is.null(pins) && length(pins) > 0 && length(keys) > 0) {
    pins <- unique(as.character(pins))
    keys <- Filter(
      function(k) {
        tp <- try(compute_jwk_thumbprint(k), silent = TRUE)
        if (inherits(tp, "try-error")) {
          return(FALSE)
        }
        tp %in% pins
      },
      keys
    )
  }

  keys
}

#' Collect the RSA signature policies sharing a provider key set
#'
#' A key without an algorithm must have the same default across operations.
#' Each verifier still enforces its own allowed algorithms.
#' @param client OAuth client using the key set.
#' @param current Algorithms for the current verification operation.
#' @return RSA signature algorithms enabled by the client.
#' @keywords internal
#' @noRd
client_rsa_signature_algorithms <- function(client, current = character()) {
  provider <- client@provider
  algorithms <- c(
    current,
    if (provider@id_token_validation || provider@use_nonce) {
      provider@allowed_algs
    },
    if (is_valid_string(provider@userinfo_url)) {
      provider@userinfo_allowed_algs %||% provider@allowed_algs
    },
    if (!is.null(resolve_jarm_callback_transport(client))) {
      resolve_authorization_response_signing_alg(client)
    }
  )
  intersect(toupper(algorithms), c("RS256", "RS384", "RS512"))
}

# Resolve explicit RSA algorithm declarations across aliases of public material.
bind_jwks_rsa_algorithms <- function(keys) {
  identities <- rep(NA_character_, length(keys))
  bindings <- list()
  for (i in seq_along(keys)) {
    key <- keys[[i]]
    if (!is.list(key) || !identical(key[["kty"]], "RSA")) {
      next
    }
    tp <- try(compute_jwk_thumbprint(key), silent = TRUE)
    if (inherits(tp, "try-error")) {
      # Structural validation reports malformed material separately. Candidate
      # metadata helpers also accept incomplete keys that cannot be verified.
      next
    }
    identities[[i]] <- tp
    alg <- key[["alg"]]
    if (!is_valid_string(alg)) {
      next
    }
    bound <- bindings[[tp]]
    if (!is.null(bound) && !identical(bound, alg)) {
      err_parse(
        "JWKS assigns conflicting algorithms to the same RSA key material"
      )
    }
    bindings[[tp]] <- alg
  }
  for (i in which(!is.na(identities))) {
    bound <- bindings[[identities[[i]]]]
    if (!is.null(bound) && is.null(keys[[i]][["alg"]])) {
      # An explicit material binding also applies to aliases without an alg.
      keys[[i]][["alg"]] <- bound
    }
  }
  keys
}

#' Filter candidate JWKs by JWT algorithm
#'
#' Keeps only keys whose key type, curve, and material-bound `alg` are compatible.
#' @param keys Candidate JWK list.
#' @param alg JWT algorithm name.
#' @param allowed_algs Trusted policy. Without an explicit declaration on any
#'   alias, an unlabelled RSA key uses the sole permitted RSA algorithm, or RS256
#'   when several are permitted. The JWT header never selects this binding.
#' @return Filtered key list.
#' @keywords internal
#' @noRd
filter_jwks_for_alg <- function(
  keys,
  alg,
  allowed_algs = c("RS256", "ES256", "ES384", "ES512", "Ed25519", "EdDSA")
) {
  if (!is.list(keys) || length(keys) == 0L) {
    return(list())
  }

  if (!is_valid_string(alg)) {
    return(list())
  }
  keys <- bind_jwks_rsa_algorithms(keys)
  keys <- Filter(function(k) jwk_is_compatible_with_alg(k, alg), keys)

  Filter(
    function(k) {
      ka <- k[["alg"]] %||% NULL
      if (!is.null(ka)) {
        return(is_valid_string(ka) && identical(ka, alg))
      }
      # RSA keys support several distinct hashes. Bind bare keys using only
      # trusted policy, never the unverified header (RFC 8725 section 3.1).
      # EC curves select one supported algorithm; EdDSA with Ed25519 is the
      # legacy spelling of the same operation as the Ed25519 algorithm.
      if (identical(k[["kty"]], "RSA")) {
        permitted <- intersect(allowed_algs, c("RS256", "RS384", "RS512"))
        bound <- if (length(permitted) == 1L) permitted else "RS256"
        return(bound %in% permitted && identical(alg, bound))
      }
      TRUE
    },
    keys
  )
}

#' Internal: check whether one JWK matches a JWT algorithm
#'
#' Used by `filter_jwks_for_alg()` before candidate keys are narrowed to the
#' subset whose key type and curve can verify the requested JWT algorithm.
#'
#' @param jwk Parsed JWK object.
#' @param alg JWT algorithm name.
#' @return `TRUE` when the key is structurally compatible with `alg`, otherwise
#'   `FALSE`.
#' @keywords internal
#' @noRd
jwk_is_compatible_with_alg <- function(jwk, alg) {
  if (!is.list(jwk) || !is_valid_string(jwk[["kty"]] %||% NULL)) {
    return(FALSE)
  }
  kty <- jwk[["kty"]]
  crv_value <- jwk[["crv"]] %||% NULL
  crv <- if (is_valid_string(crv_value)) crv_value else ""
  switch(
    alg,
    RS256 = kty == "RSA",
    RS384 = kty == "RSA",
    RS512 = kty == "RSA",
    ES256 = (kty == "EC" && crv == "P-256"),
    ES384 = (kty == "EC" && crv == "P-384"),
    ES512 = (kty == "EC" && crv == "P-521"),
    Ed25519 = (kty == "OKP" && crv == "Ed25519"),
    EdDSA = (kty == "OKP" && crv %in% c("Ed25519", "Ed448")),
    FALSE
  )
}

## 1.2 Convert and validate key material ---------------------------------------

#' Internal: Convert JWK (RSA, EC, or OKP) to an openssl public key
#'
#' Used immediately before signature verification.
#'
#' @param jwk Parsed JWK object.
#' @return OpenSSL public-key object.
#' @keywords internal
#' @noRd
jwk_to_pubkey <- function(jwk) {
  kty <- jwk[["kty"]] %||% err_parse("JWK missing kty")
  if (!kty %in% c("RSA", "EC", "OKP")) {
    err_parse(paste0("Unsupported JWK kty: ", kty))
  }
  if (identical(kty, "RSA")) {
    # Importing a key does not validate its RSA public parameters.
    validate_jwk_rsa_public_key(jwk)
  }
  if (identical(kty, "OKP")) {
    if (!identical(jwk[["crv"]], "Ed25519")) {
      err_parse("Unsupported OKP signing curve; only Ed25519 is supported")
    }
    public_bytes <- strict_decode_jwk_base64url_uint(
      jwk[["x"]],
      "OKP JWK x",
      minimal = FALSE
    )
    if (length(public_bytes) != 32L) {
      err_parse("Ed25519 JWK x must decode to 32 bytes")
    }
    return(openssl::read_ed25519_pubkey(public_bytes))
  }
  # RFC 7517 requires ignoring unrecognized members. Give jose only exact
  # public parameters: its partial member lookup for `d` can mistake extensions such as
  # "description" for private key material. Keep the original JWK for selection
  # metadata and pinning in the caller.
  public_jwk <- if (identical(kty, "RSA")) {
    list(kty = kty, n = jwk[["n"]], e = jwk[["e"]])
  } else {
    list(kty = kty, crv = jwk[["crv"]], x = jwk[["x"]], y = jwk[["y"]])
  }
  jwk_json <- jsonlite::toJSON(public_jwk, auto_unbox = TRUE, null = "null")
  key <- try(jose::read_jwk(jwk_json), silent = TRUE)
  if (inherits(key, "try-error")) {
    err_parse("Failed to parse JWK")
  }
  key
}

#' Verify a signed token across one key rotation
#'
#' Reselect pinned candidates and apply the same policy after a key miss or a
#' signature failure. Keep the two failure modes distinct for ID tokens and
#' signed authorization responses.
#'
#' @param jwt Compact signed token.
#' @param alg Validated header algorithm.
#' @param kid Optional key identifier.
#' @param jwks Initial provider key set.
#' @param pins Allowed key thumbprints.
#' @param filter_keys Apply algorithm and issuer policy to the selected
#'   candidates.
#' @param refresh Fetch a fresh key set under the existing throttle, or return
#'   NULL.
#' @param unknown_kid Optional error handler for a missing identifier. Receives
#'   whether refresh was rate limited.
#' @return The verified key or NULL and the number of eligible candidates.
#' @keywords internal
#' @noRd
verify_jwt_with_rotation <- function(
  jwt,
  alg,
  kid,
  jwks,
  pins,
  filter_keys,
  refresh,
  unknown_kid
) {
  keys <- select_candidate_jwks(jwks, header_alg = alg, kid = kid, pins = pins)
  missing_id <- !is.null(unknown_kid) && !is.null(kid) && !length(keys)
  verified <- NULL
  if (!missing_id) {
    keys <- filter_keys(keys)
    verified <- verify_jwt_with_jwks(jwt, keys, alg)
  }
  if (is.null(verified)) {
    fresh <- refresh()
    if (!is.null(fresh)) {
      keys <- select_candidate_jwks(
        fresh,
        header_alg = alg,
        kid = kid,
        pins = pins
      )
      if (missing_id && !length(keys)) {
        unknown_kid(FALSE)
      }
      keys <- filter_keys(keys)
      verified <- verify_jwt_with_jwks(jwt, keys, alg)
    } else if (missing_id) {
      unknown_kid(TRUE)
    }
  }
  list(verified = verified, candidates = length(keys))
}

#' Verify a JWT against candidate JWKS keys
#'
#' Tries each already-selected candidate key and returns the matching JWK and
#' parsed public key. Used by ID token, JARM, and signed UserInfo validation so
#' they can retry once after a JWKS refresh without duplicating verification
#' logic.
#'
#' @param jwt Compact JWT string.
#' @param keys Candidate JWK list.
#' @param alg Expected signing algorithm.
#' @return A list containing `jwk` and `key`, or `NULL` when none verify.
#' @keywords internal
#' @noRd
verify_jwt_with_jwks <- function(jwt, keys, alg) {
  for (jwk in keys) {
    key <- try(jwk_to_pubkey(jwk), silent = TRUE)
    if (inherits(key, "try-error")) {
      next
    }
    if (isTRUE(verify_jws_signature_no_time(jwt, key, alg))) {
      return(list(jwk = jwk, key = key))
    }
  }
  NULL
}

#' Internal: Compute RFC 7638 JWK thumbprint (SHA-256, base64url, no padding)
#'
#' Supports RSA, EC, and OKP public keys. The canonical JSON serialization uses
#' the minimal member set in lexicographic key order:
#' - RSA: {"e":"...","kty":"RSA","n":"..."}
#' - EC:  {"crv":"...","kty":"EC","x":"...","y":"..."}
#' - OKP: {"crv":"...","kty":"OKP","x":"..."}
#' Used by JWKS pinning and cache-key helpers.
#'
#' @param jwk Parsed JWK object.
#' @return Base64url-encoded RFC 7638 JWK thumbprint.
#' @keywords internal
#' @noRd
compute_jwk_thumbprint <- function(jwk) {
  if (!is.list(jwk)) {
    err_parse("JWK must be a list")
  }
  kty <- jwk[["kty"]] %||% err_parse("JWK missing kty")
  if (kty == "RSA") {
    e <- jwk[["e"]] %||% err_parse("RSA JWK missing e")
    n <- jwk[["n"]] %||% err_parse("RSA JWK missing n")
    if (!is.character(e) || !is.character(n)) {
      err_parse("RSA JWK e/n must be character")
    }
    strict_decode_jwk_base64url_uint(e, "RSA JWK e")
    strict_decode_jwk_base64url_uint(n, "RSA JWK n")
    canon <- list(e = e, kty = "RSA", n = n)
    # Order keys explicitly as required by RFC 7638 (lexicographic)
    canon <- canon[c("e", "kty", "n")]
  } else if (kty == "EC") {
    crv <- jwk[["crv"]] %||% err_parse("EC JWK missing crv")
    x <- jwk[["x"]] %||% err_parse("EC JWK missing x")
    y <- jwk[["y"]] %||% err_parse("EC JWK missing y")
    if (!is.character(crv) || !is.character(x) || !is.character(y)) {
      err_parse("EC JWK crv/x/y must be character")
    }
    canon <- list(crv = crv, kty = "EC", x = x, y = y)
    canon <- canon[c("crv", "kty", "x", "y")]
  } else if (kty == "OKP") {
    crv <- jwk[["crv"]] %||% err_parse("OKP JWK missing crv")
    x <- jwk[["x"]] %||% err_parse("OKP JWK missing x")
    if (!is.character(crv) || !is.character(x)) {
      err_parse("OKP JWK crv/x must be character")
    }
    canon <- list(crv = crv, kty = "OKP", x = x)
    canon <- canon[c("crv", "kty", "x")]
  } else {
    err_parse("Unsupported JWK kty for thumbprint")
  }
  json <- jsonlite::toJSON(canon, auto_unbox = TRUE, null = "null", digits = NA)
  # Ensure minified JSON (no whitespace); jsonlite pretty=FALSE by default
  json_raw <- charToRaw(as.character(json))
  digest <- openssl::sha256(json_raw)
  base64url_encode(digest)
}

#' Canonicalize a locally serialized public key
#'
#' Some JOSE serializers retain the ASN.1 sign octet of RSA integers. Remove
#' it only for trusted local key serialization, before publishing or hashing.
#' @param jwk Public JWK serialized from a local OpenSSL key.
#' @return JWK with minimal unsigned RSA integers.
#' @keywords internal
#' @noRd
canonicalize_local_public_jwk <- function(jwk) {
  if (identical(jwk[["kty"]], "RSA")) {
    for (field in c("n", "e")) {
      bytes <- base64url_decode_raw(jwk[[field]])
      while (length(bytes) > 1L && bytes[[1L]] == as.raw(0)) {
        bytes <- bytes[-1L]
      }
      jwk[[field]] <- base64url_encode(bytes)
    }
  }
  jwk
}

# 2 JWK decoding helpers -------------------------------------------------------

## 2.1 Decode and size-check key fields ----------------------------------------

#' Strictly decode a JWK base64urlUInt field
#'
#' Used when RSA, EC, and OKP key material is decoded from JWKS data. EC and
#' OKP fields contain fixed-width bytes rather than minimal integers.
#'
#' @param value Encoded field value.
#' @param field_name Field name used in parse errors.
#' @param minimal Require a minimal unsigned integer representation. Set to
#'   `FALSE` for fixed-width EC coordinates and OKP public keys.
#' @return Raw decoded bytes.
#' @keywords internal
#' @noRd
strict_decode_jwk_base64url_uint <- function(
  value,
  field_name,
  minimal = TRUE
) {
  if (
    !is.character(value) ||
      length(value) != 1L ||
      is.na(value) ||
      !nzchar(value)
  ) {
    err_parse(paste0(field_name, " must be a non-empty base64urlUInt"))
  }

  if (!grepl("^[A-Za-z0-9_-]+$", value)) {
    err_parse(paste0(field_name, " must be a strict base64urlUInt"))
  }

  decoded <- tryCatch(base64url_decode_raw(value), error = function(...) NULL)
  if (is.null(decoded) || !is.raw(decoded) || length(decoded) == 0L) {
    err_parse(paste0(field_name, " must be a valid base64urlUInt"))
  }
  if (!identical(base64url_encode(decoded), value)) {
    err_parse(paste0(field_name, " must be a canonical base64urlUInt"))
  }
  if (minimal && length(decoded) > 1L && decoded[[1]] == as.raw(0)) {
    err_parse(paste0(field_name, " must be a minimal base64urlUInt"))
  }

  decoded
}

#' Validate RSA public parameters before accepting or importing a JWK
#'
#' Enforces the public checks from RFC 8017 Section 3.1 and the minimum key
#' size from RFC 7518 Section 3.3. The R openssl API does not expose a public-key
#' validation primitive. Coprimality with lambda(n) cannot be checked without
#' the private prime factors.
#'
#' @param jwk Parsed RSA JWK object.
#' @return Invisibly returns `TRUE` on success; otherwise raises a parse error.
#' @keywords internal
#' @noRd
validate_jwk_rsa_public_key <- function(jwk) {
  if (!is.character(jwk[["n"]]) || !is.character(jwk[["e"]])) {
    err_parse("RSA JWK missing n/e")
  }
  modulus_raw <- strict_decode_jwk_base64url_uint(jwk[["n"]], "RSA JWK n")
  exponent_raw <- strict_decode_jwk_base64url_uint(jwk[["e"]], "RSA JWK e")
  if (jwk_rsa_modulus_bits(modulus_raw) < 2048L) {
    err_parse("RSA JWK modulus must be at least 2048 bits")
  }

  # Use OpenSSL big integers to avoid rounding large exponents or moduli.
  modulus <- openssl::bignum(modulus_raw)
  exponent <- openssl::bignum(exponent_raw)
  if (modulus %% openssl::bignum(2) == 0) {
    err_parse("RSA JWK modulus must be odd")
  }
  if (
    exponent < 3 || exponent %% openssl::bignum(2) == 0 || exponent >= modulus
  ) {
    err_parse("RSA JWK exponent must be odd and satisfy 3 <= e < n")
  }

  invisible(TRUE)
}

#' Compute RSA modulus size in bits
#'
#' Used by key-strength validation helpers.
#'
#' @param modulus_raw Raw decoded RSA modulus bytes.
#' @return Integer bit length.
#' @keywords internal
#' @noRd
jwk_rsa_modulus_bits <- function(modulus_raw) {
  non_zero_idx <- which(modulus_raw != as.raw(0))
  if (length(non_zero_idx) == 0L) {
    return(0L)
  }

  trimmed <- modulus_raw[non_zero_idx[1]:length(modulus_raw)]
  first_octet <- as.integer(trimmed[[1]])
  ((length(trimmed) - 1L) * 8L) + floor(log(first_octet, base = 2)) + 1L
}

#' Strictly decode an EC coordinate
#'
#' Used by EC JWK validation helpers before the key is converted into an
#' OpenSSL public key.
#'
#' @param value Encoded coordinate value.
#' @param field_name Field name used in parse errors.
#' @param curve Curve name.
#' @return Raw decoded bytes.
#' @keywords internal
#' @noRd
strict_decode_jwk_ec_coordinate <- function(value, field_name, curve) {
  decoded <- strict_decode_jwk_base64url_uint(
    value,
    field_name,
    minimal = FALSE
  )
  expected_len <- switch(
    as.character(curve %||% ""),
    "P-256" = 32L,
    "P-384" = 48L,
    "P-521" = 66L,
    NULL
  )

  if (!is.null(expected_len) && length(decoded) != expected_len) {
    err_parse(paste0(
      field_name,
      " must decode to ",
      expected_len,
      " bytes for curve ",
      curve
    ))
  }

  decoded
}

## 2.2 Validate fetched JWKS objects -------------------------------------------

#' Internal: Validate JWKS structure and optionally enforce pinning
#'
#' @param jwks Parsed JWKS (list)
#' @param pins Optional character vector of JWK thumbprints (base64url, RFC 7638)
#'   to pin against.
#' @param pin_mode Either "any" (at least one key matches a pin) or "all"
#'   (every RSA/EC/OKP key must match a pin).
#' @param wire Whether the input was parsed directly from network JSON with
#'   `simplifyVector = FALSE`, so JSON array types must still be preserved.
#'
#' @return Invisibly returns `TRUE` on success. Otherwise this function raises a
#'   parse error.
#' @keywords internal
#' @noRd
validate_jwks <- function(
  jwks,
  pins = NULL,
  pin_mode = c("any", "all"),
  wire = FALSE
) {
  pin_mode <- match.arg(pin_mode)
  if (!is.list(jwks)) {
    err_parse("Invalid JWKS structure")
  }
  ks <- jwks[["keys"]]
  if (is.null(ks)) {
    err_parse("JWKS missing keys array")
  }
  if (is.data.frame(ks)) {
    ks <- unname(lapply(seq_len(nrow(ks)), function(i) {
      as.list(ks[i, , drop = FALSE])
    }))
  } else if (!is.list(ks)) {
    err_parse("JWKS keys malformed")
  }
  if (!is.list(ks) || !is.null(names(ks))) {
    err_parse("JWKS keys must be a JSON array")
  }
  if (length(ks) > 100) {
    err_parse("JWKS contains excessive keys")
  }

  # Deliberate whole-set policy: malformed supported public entries reject the
  # set before candidate filtering, even when unrelated to the requested kid.
  # See the provider key-set validation section in advanced-security.Rmd.
  # Validate each key minimally and ensure no private params leaked
  supported_seen <- 0L
  private_params <- c("d", "p", "q", "dp", "dq", "qi", "oth", "k")
  thumbprints <- character()
  for (i in seq_along(ks)) {
    k <- ks[[i]]
    if (!is.list(k)) {
      err_parse("JWK entry must be an object")
    }
    kty <- k[["kty"]] %||% err_parse("JWK missing kty")
    if (!is_valid_string(kty)) {
      err_parse("JWK kty must be a non-empty character scalar")
    }
    kid <- k[["kid"]]
    if ("kid" %in% names(k)) {
      if (
        !is.character(kid) ||
          length(kid) != 1L ||
          is.na(kid) ||
          nchar(kid) > 128L
      ) {
        err_parse("JWK kid invalid")
      }
    }
    for (field in c("use", "alg")) {
      value <- k[[field]]
      if (field %in% names(k) && !is_valid_string(value)) {
        err_parse(paste0(
          "JWK ",
          field,
          " must be a non-empty character scalar"
        ))
      }
    }
    if ("key_ops" %in% names(k)) {
      value <- k[["key_ops"]]
      if (wire && (!is.list(value) || !is.null(names(value)))) {
        err_parse("JWK key_ops must be a JSON array")
      }
      operations <- normalize_jwk_key_ops(value)
      if (
        is.null(operations) ||
          anyNA(operations) ||
          !all(nzchar(operations)) ||
          anyDuplicated(operations)
      ) {
        err_parse("JWK key_ops must contain unique operation strings")
      }
      if (!jwk_key_ops_consistent(k, operations)) {
        err_parse("JWK use and key_ops are inconsistent")
      }
    }
    # No private key parameters in a JWKS
    if (identical(kty, "oct") || any(names(k) %in% private_params)) {
      err_parse("JWKS contains private key material")
    }
    if (kty %in% c("RSA", "EC", "OKP")) {
      supported_seen <- supported_seen + 1L
      # Minimal member presence
      if (kty == "RSA") {
        validate_jwk_rsa_public_key(k)
      } else if (kty == "EC") {
        if (
          !is_valid_string(k[["crv"]]) ||
            !is.character(k[["x"]]) ||
            !is.character(k[["y"]])
        ) {
          err_parse("EC JWK missing crv/x/y")
        }
        strict_decode_jwk_ec_coordinate(
          k[["x"]],
          "EC JWK x",
          k[["crv"]]
        )
        strict_decode_jwk_ec_coordinate(
          k[["y"]],
          "EC JWK y",
          k[["crv"]]
        )
      } else if (kty == "OKP") {
        if (
          !is_valid_string(k[["crv"]]) ||
            !is.character(k[["x"]])
        ) {
          err_parse("OKP JWK missing crv/x")
        }
        strict_decode_jwk_base64url_uint(
          k[["x"]],
          "OKP JWK x",
          minimal = FALSE
        )
      }
      # Compute thumbprint for pinning
      tp <- try(compute_jwk_thumbprint(k), silent = TRUE)
      if (!inherits(tp, "try-error")) {
        thumbprints <- c(thumbprints, tp)
      }
    }
  }
  if (supported_seen == 0L) {
    err_parse("JWKS contains no supported public keys (RSA/EC/OKP)")
  }
  bind_jwks_rsa_algorithms(ks)

  # Enforce pinning if configured
  if (!is.null(pins) && length(pins) > 0) {
    pins <- unique(as.character(pins))
    if (pin_mode == "any") {
      if (!any(thumbprints %in% pins)) {
        err_parse("JWKS pinning failed: no key matches a configured pin")
      }
    } else if (pin_mode == "all") {
      # All supported keys must be pinned
      if (length(thumbprints) != supported_seen) {
        err_parse(
          "JWKS pinning failed: could not compute every supported key thumbprint"
        )
      }
      missed <- setdiff(thumbprints, pins)
      if (length(missed) > 0) {
        err_parse("JWKS pinning failed: unpinned key(s) present")
      }
    }
  }
  invisible(TRUE)
}
