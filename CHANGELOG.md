#### v2.2.0 2026-12-18

Verification now requires the expected algorithm, and code that could skip or
weaken verification no longer compiles.

* BREAKING: `JWT.decode(token, key)` and `JWT.decode(token) { key }` are compile errors.
  Pass the algorithm: `JWT.decode(token, key, JWT::Algorithm::HS256)` or
  `JWT.decode(token, JWT::Algorithm::HS256) { key }`.
  Previously the first accepted any token with an empty signature and the second
  verified with whatever algorithm the token's own header named
* BREAKING: decoding without an algorithm requires a literal `verify: false`.
  `verify: true` or a variable is a compile error, as is passing a key block
  with `verify: false`
* BREAKING: the `alg` header must match the expected algorithm for every
  algorithm, and is checked before the key block is called
* BREAKING: `Algorithm::None` can no longer be used to verify a token, and an
  empty verification key is rejected. Both raise `ArgumentError`
* Adds `JWT.decode_unverified(token)`, equivalent to `JWT.decode(token, verify: false)`

#### v1.1.0 2018-06-17

* Adds RSA token support
* Supports specifying custom headers
* Supports skipping verification and validation
* BREAKING: uses enum to select JWT Algorithm

#### v0.3.0 2018-06-17

* Compatibility with Crystal 0.25

#### v0.2.3 2018-05-28

* Joined crystal-community org

#### v0.2.2 2016-12-12

* Compatibility with Crystal 0.20 (alanwillms)

#### v0.2.1 2016-11-21

* Compatibility with Crystal 0.19 (akwiatkowski)

#### v0.2.0 2016-05-18

* Migrate to Crystal 0.17.0
* `JWT.decode` returns Tuple instead of Array

#### v0.1.1 2016-01-29

* Support of all JWT claims

#### v0.1.0 2016-01-24

* First public release
