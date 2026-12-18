# Crystal JWT

[![CI](https://github.com/crystal-community/jwt/actions/workflows/ci.yml/badge.svg)](https://github.com/crystal-community/jwt/actions/workflows/ci.yml)

An implementation of [JSON Web Token (JWT)](https://tools.ietf.org/html/rfc7519) in Crystal programming language.

* [Crystal JWT](#crystal-jwt)
  * [Installation](#installation)
  * [Usage](#usage)
  * [Supported algorithms](#supported-algorithms)
  * [Supported reserved claim names](#supported-reserved-claim-names)
    * [Expiration time (exp)](#expiration-time-exp)
    * [Not before time (nbf)](#not-before-time-nbf)
    * [Issued At (iat)](#issued-at-iat)
    * [Audience (aud)](#audience-aud)
    * [Issuer (iss)](#issuer-iss)
    * [Subject (sub)](#subject-sub)
    * [JWT ID (jti)](#jwt-id-jti)
  * [Exceptions](#exceptions)
  * [Test](#test)
  * [Contributors](#contributors)

## Installation

Add this to your application's `shard.yml`:

```yaml
dependencies:
  jwt:
    github: crystal-community/jwt
```

## Usage

```crystal
# Encoding
payload = { "foo" => "bar" }
token = JWT.encode(payload, "SecretKey", JWT::Algorithm::HS256)
# => "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJmb28iOiJiYXIifQ.Y3shN5Wh4FmOPM34biIm9QQmat373hJFKNxgSANQWJo"

# Custom headers
token = JWT.encode(payload, "SecretKey", JWT::Algorithm::HS256, custom: "header")

# Decoding
payload, header = JWT.decode(token, "SecretKey", JWT::Algorithm::HS256)
# payload = {"foo" => "bar"}
# header = {"typ" => "JWT", "alg" => "HS256"}

# The algorithm is required, the token's own `alg` header is never trusted.
# These do not compile:
#   JWT.decode(token, "SecretKey")
#   JWT.decode(token) { "SecretKey" }

# You may dynamically decide the key by passing a block to the decode function
# Pin the algorithm before looking up a key. Block arguments are unverified.
payload, header = JWT.decode(token, JWT::Algorithm::HS256) do |header, payload|
  "SecretKey"
end

# To inspect a token without checking its signature, say so with a literal
# `verify: false` (or call JWT.decode_unverified). The result is untrusted.
payload, header = JWT.decode(token, verify: false, validate: false)
# Validation is checking if the token has expired etc
# `verify: true`, a variable, or a key block here does not compile
```

## Supported algorithms

* [x] none (encoding only)
* [x] HMAC (HS256, HS384, HS512)
* [x] RSA (RS256, RS384, RS512)
* [x] RSA-PSS (PS256, PS384, PS512)
* [x] ECDSA (ES256, ES256K, ES384, ES512)
* [x] Edwards-curve Digital Signature Algorithm (`Ed25519`, `Ed448`, and legacy `EdDSA`)
* [x] ML-DSA (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`)

Ed25519 requires OpenSSL 1.1.1 or later, or LibreSSL 3.7 or later. Use
`JWT::Algorithm::Ed25519` for the `Ed25519` identifier and
`JWT::Algorithm::EdDSA` for legacy tokens. Sign with a 32-byte hex-encoded seed
or an unencrypted PKCS#8 PEM key. Verify `Ed25519` tokens with a 32-byte
hex-encoded public key or a PEM public key. Direct `EdDSA` decoding also accepts
hex-encoded private seeds for compatibility. [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html#section-2.2)

Ed448 requires OpenSSL 1.1.1 or later. Use `JWT::Algorithm::Ed448` for new tokens and
`JWT::Algorithm::EdDSA` when interoperating with the legacy EdDSA identifier. Provide a
57-byte hex-encoded private seed for signing or a 57-byte hex-encoded public key for
verification. Both operations also accept PEM keys. [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html#section-2.2)

ML-DSA requires OpenSSL 3.5 or later. Use `JWT::Algorithm::MLDSA44`,
`JWT::Algorithm::MLDSA65`, or `JWT::Algorithm::MLDSA87`. Pass an unencrypted PKCS#8
PEM private key or a hex-encoded 32-byte seed to sign. Pass a PEM public key or the
hex-encoded raw public key to verify. [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html#section-5)

## Supported reserved claim names

JSON Web Token defines some reserved claim names and how they should be used.
* ['exp' (Expiration Time) Claim](#expiration-time-exp)
* ['nbf' (Not Before Time) Claim](#not-before-time-nbf)
* ['iss' (Issuer) Claim](#issuer-iss)
* ['aud' (Audience) Claim](#audience-aud)
* ['jti' (JWT ID) Claim](#jwt-id-jti)
* ['iat' (Issued At) Claim](#issued-at-iat)
* ['sub' (Subject) Claim](#subject-sub)
* ['typ' (Type) Claim](#type-typ)

### Expiration Time (exp)

From [RFC 7519](https://tools.ietf.org/html/rfc7519#section-4.1.4):
> The "exp" (expiration time) claim identifies the expiration time on or after which the JWT MUST NOT be accepted for processing. The processing of the "exp" claim requires that the current date/time MUST be before the expiration date/time listed in the "exp" claim.
> Implementers MAY provide for some small leeway, usually no more than a few minutes, to account for clock skew.  Its value MUST be a number containing a NumericDate value.  Use of this claim is OPTIONAL

Example:

```crystal
# Create token that expires in 1 minute
exp = Time.utc.to_unix + 60
payload = { "foo" => "bar", "exp" => exp }
token = JWT.encode(payload, "SecretKey", JWT::Algorithm::HS256)

# At this moment token can be decoded
payload, header = JWT.decode(token, "SecretKey", JWT::Algorithm::HS256)

sleep 61
# Now token is expired, so JWT::ExpiredSignatureError will be raised
payload, header = JWT.decode(token, "SecretKey", JWT::Algorithm::HS256)
```

### Not Before Time (nbf)

From [RFC 7519](https://tools.ietf.org/html/rfc7519#section-4.1.5):
> MUST NOT be accepted for processing. The processing of the "nbf" The "nbf" (not before) claim identifies the time before which the JWT claim requires that the current date/time MUST be after or equal to the not-before date/time listed in the "nbf" claim.
> Implementers MAY provide for some small leeway, usually no more than a few minutes, to account for clock skew.  Its value MUST be a number containing a NumericDate value.  Use of this claim is OPTIONAL.

Example:

```crystal
# Create token that will become acceptable in 1 minute
nbf = Time.utc.to_unix + 60
payload = { "foo" => "bar", "nbf" => nbf }
token = JWT.encode(payload, "SecretKey", JWT::Algorithm::HS256)

# Currently it's not acceptable, raises JWT::ImmatureSignatureError
JWT.decode(token, "SecretKey", JWT::Algorithm::HS256)
```

### Issued At (iat)

From [RFC 7519](https://tools.ietf.org/html/rfc7519#section-4.1.6):
> The "iat" (issued at) claim identifies the time at which the JWT was issued. This claim can be used to determine the age of the JWT. Its value MUST be a number containing a NumericDate value. Use of this claim is OPTIONAL.

Example:
```crystal
payload = { "foo" => "bar", "iat" => Time.utc.to_unix }
token = JWT.encode(payload, "SecretKey", JWT::Algorithm::HS256)
```

### Audience (aud)

From [RFC 7519](https://tools.ietf.org/html/rfc7519#section-4.1.3):
> The aud (audience) claim identifies the recipients that the JWT is intended for. Each principal intended to process the JWT MUST identify itself with a value in the audience claim. If the principal processing the claim does not identify itself with a value in the aud claim when this claim is present, then the JWT MUST be rejected. In the general case, the aud value is an array of case-sensitive strings, each containing a StringOrURI value. In the special case when the JWT has one audience, the aud value MAY be a single case-sensitive string containing a StringOrURI value. The interpretation of audience values is generally application specific. Use of this claim is OPTIONAL.

Example:
```crystal
payload = {"foo" => "bar", "aud" => ["sergey", "julia"]}
token = JWT.encode(payload, "key", JWT::Algorithm::HS256)

# OK, aud matches
payload, header = JWT.decode(token, "key", JWT::Algorithm::HS256, aud: "sergey")

# aud does not match, raises JWT::InvalidAudienceError
payload, header = JWT.decode(token, "key", JWT::Algorithm::HS256, aud: "max")
```

### Issuer (iss)

From [RFC 7519](https://tools.ietf.org/html/rfc7519#section-4.1.1):
> The iss (issuer) claim identifies the principal that issued the JWT. The processing of this claim is generally application specific. The iss value is a case-sensitive string containing a StringOrURI value. Use of this claim is OPTIONAL.

Example:
```crystal
payload = { "foo" => "bar", "iss" => "me"}
token = JWT.encode(payload, "SecretKey", "HS256")

# OK, because iss matches
payload, header = JWT.decode(token, "SecretKey", JWT::Algorithm::HS256, iss: "me")

# iss does not match, raises JWT::InvalidIssuerError
payload, header = JWT.decode(token, "SecretKey", JWT::Algorithm::HS256, iss: "you")
```

### Subject (sub)

From [RFC 7519](https://tools.ietf.org/html/rfc7519#section-4.1.2):
> The sub (subject) claim identifies the principal that is the subject of the JWT. The Claims in a JWT are normally statements about the subject. The subject value MUST either be scoped to be locally unique in the context of the issuer or be globally unique. The processing of this claim is generally application specific. The sub value is a case-sensitive string containing a StringOrURI value. Use of this claim is OPTIONAL.

Example:
```crystal
payload = { "nomo" => "Sergeo", "sub" => "Esperanto" }
token = JWT.encode(payload, "key", JWT::Algorithm::HS256)

# Raises JWT::InvalidSubjectError, because "sub" claim does not match
JWT.decode(token, "key", JWT::Algorithm::HS256, sub: "Junularo")
```

### Type (typ)

From [RFC 7519](https://datatracker.ietf.org/doc/html/rfc7519#section-5.1):
> This is intended for use by the JWT application when values that are not JWTs could also be present in an application data structure that can contain a JWT object; the application can use this value to disambiguate among the different kinds of objects that might be present.. While media type names are not case sensitive, it is RECOMMENDED that "JWT" always be spelled using uppercase characters for compatibility with legacy implementations. Use of this Header Parameter is OPTIONAL.

Example:
```crystal
# NOTE typ defaults to "JWT" so setting it manually to this value is unnecessary
payload = { "foo" => "bar" }
token = JWT.encode(payload, "SecretKey", JWT::Algorithm::HS256, typ: "JWT")
```

### JWT ID (jti)

From [RFC 7519](https://tools.ietf.org/html/rfc7519#section-4.1.7):
> The jti (JWT ID) claim provides a unique identifier for the JWT. The identifier value MUST be assigned in a manner that ensures that there is a negligible probability that the same value will be accidentally assigned to a different data object; if the application uses multiple issuers, collisions MUST be prevented among values produced by different issuers as well. The jti claim can be used to prevent the JWT from being replayed. The jti value is a case-sensitive string. Use of this claim is OPTIONAL.

Example:
```crystal
require "secure_random"

jti = SecureRandom.urlsafe_base64
payload = { "foo" => "bar", "jti" => jti }
token = JWT.encode(payload, "SecretKey", JWT::Algorithm::HS256)
```

## Exceptions

* JWT::Error
  * JWT::DecodeError
    * JWT::VerificationError
    * JWT::ExpiredSignatureError
    * JWT::ImmatureSignatureError
    * JWT::InvalidAudienceError
    * JWT::InvalidIssuerError
    * JWT::InvalidSubjectError
  * UnsupportedAlgorithmError

## JWKS behind an HTTP proxy

`JWT::JWKS` fetches OIDC metadata and keys with `HTTP::Client`, which ignores proxy environment variables. To route those fetches through `https_proxy` / `http_proxy` (or `HTTPS_PROXY` / `HTTP_PROXY`), add [connect-proxy](https://github.com/spider-gazelle/connect-proxy) to your dependencies and require the optional extension:

```yaml
dependencies:
  connect-proxy:
    github: spider-gazelle/connect-proxy
```

```crystal
require "jwt/jwks_proxy"
```

With no proxy variable set, requests connect directly as before.

## Test

```
crystal spec
```

## Contributors

- [greyblake](https://github.com/greyblake) Potapov Sergey - creator, maintainer
