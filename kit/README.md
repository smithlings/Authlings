# kit

Shared code the exercises import as `#kit/<file>.ts`. Learners read it and
never edit it. Each module has its own tests beside it, run by `npm test`.

- `clock.ts`: `createClock(start)` returns a virtual clock with `now()`,
  `advance(ms)` and `set(ms)`. Times are whole milliseconds since the epoch.
  It refuses NaN, infinities, negatives and fractions, and `advance` refuses
  to go backwards. Only `set` moves the clock back.
- `keys.ts`: fresh, extractable WebCrypto keys made at test time:
  `hs256Key`, `ed25519KeyPair`, `es256KeyPair`, `rs256KeyPair` and
  `ps256KeyPair` (RSA keys are 2048 bits).
- `vectors/`: test vectors copied verbatim from RFCs, one file per RFC,
  each citing its section with a link. `rfc4231.ts` holds the HMAC-SHA-256
  rows of test cases 1 to 7, and `rfc5869.ts` the HKDF-SHA-256 test cases 1
  to 3. The tests check each vector against `node:crypto` and WebCrypto.
- `browser.ts`: an in-process user agent. `new Browser({ clock })` serves
  `(request: Request) => Promise<Response>` handlers per origin
  (`browser.serve("https://app.example.com", app)`), and pages navigate,
  submit forms and call `fetch` between them with `Origin` and
  `Sec-Fetch-*` headers set the way a browser sets them. Its cookie jar
  follows RFC 6265bis draft -22: Secure, HttpOnly, SameSite (no attribute
  means Lax), the `__Host-` and `__Secure-` prefixes, and Domain and Path
  matching, with expiry on the virtual clock. Cross-origin `fetch` runs the
  Fetch standard's CORS check and preflight. `browser.history` records every
  request, and `jar.receive` says why a cookie was refused. Frames,
  Referer, the preflight cache and the full public suffix list are not
  modelled.

- `cbor.ts`: a strict CBOR decoder and a small encoder for WebAuthn.
  `decodeCbor(bytes, { maxBytes })` accepts only the CTAP2 canonical form
  (CTAP 2.2 section 8): shortest heads, definite lengths, sorted map keys,
  no duplicate keys, no tags, no floats, valid UTF-8, at most four levels of
  nesting, no trailing bytes. Every refusal is a `CborError` with a `code`
  and the byte `offset`. `decodeCborPrefix` also says how many bytes the
  item used, which attested credential data needs.
- `authenticator.ts`: a fake WebAuthn authenticator on WebCrypto, ES256 or
  Ed25519. `createAuthenticator({ algorithm, kind })` registers credentials
  (attestation `none` or `packed-self`) and signs assertions, and returns
  the bytes a browser would send: `clientDataJSON`, `authenticatorData`
  with flags, signCount and a COSE key, an `attestationObject`, and the
  `...JSON` forms that @simplewebauthn/server reads. `kind: "synced"` sets
  BE and BS and keeps signCount at 0; `"device-bound"` counts up. A
  `tamper` option and a free `origin` write the output of a wrong origin, a
  wrong RP ID hash or a bad flags byte. The parsing a Relying Party needs
  is here too: `parseAuthenticatorData`, `parseAttestationObject`,
  `importCoseKey`, `verifyCoseSignature` (DER to r || s for ES256),
  `fromBase64url` and `toBase64url`. `vectors/webauthn3.ts` holds the
  WebAuthn Level 3 section 16 examples, which the tests check it against.

A module goes in kit when at least two chapters use it. Otherwise it lives
in the exercise that needs it.
