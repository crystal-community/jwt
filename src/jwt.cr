require "json"
require "base64"
require "bindata/asn1"
require "openssl/hmac"
require "openssl_ext"
require "crypto/subtle"

require "./jwt/version"
require "./jwt/errors"
require "./jwt/openssl_signature"

module JWT
  extend self

  enum Algorithm
    None
    HS256
    HS384
    HS512
    RS256
    RS384
    RS512
    ES256
    ES384
    ES512
    ES256K
    {% if compare_versions(LibCrypto::OPENSSL_VERSION, "3.0.0") >= 0 %}
      PS256
      PS384
      PS512
    {% end %}
    EdDSA
    Ed448
    MLDSA44
    MLDSA65
    MLDSA87
    Ed25519

    # The algorithm identifier used in JOSE headers.
    def jose_name : String
      case self
      when None    then "none"
      when MLDSA44 then "ML-DSA-44"
      when MLDSA65 then "ML-DSA-65"
      when MLDSA87 then "ML-DSA-87"
      else              to_s
      end
    end

    def ml_dsa? : Bool
      in?(MLDSA44, MLDSA65, MLDSA87)
    end
  end

  def encode(payload, key : String, algorithm : Algorithm, **header_keys) : String
    segments = [] of String
    segments << encode_header(algorithm, **header_keys)
    segments << encode_payload(payload)
    segments << encoded_signature(algorithm, key, segments.join("."))
    segments.join(".")
  end

  # Decodes a token, verifying its signature with *key* and the pinned *algorithm*.
  #
  # The algorithm is required: the `alg` header of a token is chosen by whoever
  # sent it and must never decide how the token is verified.
  def decode(token : String, key : String, algorithm : Algorithm, verify : Bool = true, validate = true, **options) : Tuple
    decode(token, algorithm, verify, validate, **options) { key }
  end

  # Decodes a token, verifying its signature with the pinned *algorithm* and the
  # key returned by the block.
  #
  # The block receives the header and payload before they have been verified.
  def decode(token : String, algorithm : Algorithm, verify : Bool = true, validate = true, **options, &) : Tuple
    verify_data, _, encoded_signature = token.rpartition('.')

    check_verify_data(verify_data)
    header, payload = decode_verify_data(verify_data)

    if verify
      verification_algorithm!(algorithm)
      validate_signature_algorithm!(header, algorithm)
    end
    key = yield header, payload
    verify(key, algorithm, verify_data, encoded_signature) if verify
    validate_typ!(header, options[:typ]?) if options[:typ]?
    validate(payload, options) if validate

    {payload, header}
  rescue error : TypeCastError
    raise DecodeError.new("Invalid JWT payload", error)
  end

  # Decodes a token without an algorithm, which is only possible when the
  # signature check is switched off with a literal `verify: false`:
  #
  # ```
  # payload, header = JWT.decode(token, verify: false)
  # ```
  #
  # Anything else fails to compile, so a token can never go unverified, or be
  # verified with an algorithm of its own choosing, by accident.
  macro decode(token, *, verify = nil, **options, &block)
    {% if options[:algorithm] %}
      {% rest = [] of Nil %}
      {% rest << "verify: #{verify}" unless verify.is_a?(NilLiteral) %}
      {% for name, value in options %}
        {% rest << "#{name.id}: #{value}" unless name == :key || name == :algorithm %}
      {% end %}
      {% if options[:key] %}
        ::JWT.decode({{ token }}, {{ options[:key] }}, {{ options[:algorithm] }}, {{ rest.join(", ").id }}) {{ block }}
      {% elsif block %}
        ::JWT.decode({{ token }}, {{ options[:algorithm] }}, {{ rest.join(", ").id }}) {{ block }}
      {% else %}
        {% raise "JWT.decode needs a key, or a block returning one, to verify a token" %}
      {% end %}
    {% elsif verify.is_a?(BoolLiteral) && verify == false %}
      {% if block %}
        {% raise "JWT.decode with `verify: false` does not check the signature, so a key block " \
                 "would never be used. Remove the block, or pass the expected algorithm to verify" %}
      {% end %}
      ::JWT.decode_unverified({{ token }}, {{ options.double_splat }})
    {% elsif verify.is_a?(NilLiteral) %}
      {% raise "JWT.decode needs the expected algorithm to verify a token, e.g. " \
               "JWT.decode(token, key, JWT::Algorithm::HS256) or " \
               "JWT.decode(token, JWT::Algorithm::HS256) { key }. " \
               "Pass a literal `verify: false` to decode without checking the signature" %}
    {% else %}
      {% raise "JWT.decode without an algorithm cannot verify a token, so `verify:` must be the " \
               "literal `false` here. Pass the expected algorithm to verify the signature" %}
    {% end %}
  end

  # Decodes a token **without checking its signature**. The result is whatever
  # the sender of the token wrote and must not be trusted.
  #
  # `JWT.decode(token, verify: false)` expands to this method.
  def decode_unverified(token : String, validate = true, **options) : Tuple
    verify_data, _, _ = token.rpartition('.')

    check_verify_data(verify_data)
    header, payload = decode_verify_data(verify_data)

    validate_typ!(header, options[:typ]?) if options[:typ]?
    validate(payload, options) if validate

    {payload, header}
  rescue error : TypeCastError
    raise DecodeError.new("Invalid JWT payload", error)
  end

  private def verification_algorithm!(algorithm)
    raise ArgumentError.new("Algorithm::None cannot verify a token, pass the expected signing algorithm") if algorithm.none?
  end

  private def validate_signature_algorithm!(header, algorithm)
    unless header["alg"]?.try(&.as_s?) == algorithm.jose_name
      raise DecodeError.new("Invalid alg in JWT header: expected #{algorithm.jose_name}")
    end
  end

  private def check_verify_data(verify_data)
    count = verify_data.count('.')
    if count != 1
      raise DecodeError.new("Invalid number of segments in the token. Expected 3 got #{count + 2}")
    end
  end

  private def decode_verify_data(verify_data)
    encoded_header, encoded_payload = verify_data.split('.')
    header_json = Base64.decode_string(encoded_header)
    header = JSON.parse(header_json).as_h

    payload_json = Base64.decode_string(encoded_payload)
    payload = JSON.parse(payload_json)

    {header, payload}
  rescue error : Base64::Error
    raise DecodeError.new("Invalid Base64", error)
  rescue error : JSON::ParseException
    raise DecodeError.new("Invalid JSON", error)
  rescue error : TypeCastError
    raise DecodeError.new("Invalid JWT header", error)
  end

  {% begin %}
  # public key verification for RSA and ECDSA algorithms
  private def verify(key, algorithm, verify_data, encoded_signature)
    raise ArgumentError.new("A verification key is required") if key.empty?

    case algorithm
    in Algorithm::None
      raise VerificationError.new("Unsigned tokens cannot be verified")
    in Algorithm::RS256, Algorithm::RS384, Algorithm::RS512
      rsa = OpenSSL::PKey::RSA.new(key)
      digest = OpenSSL::Digest.new("sha#{algorithm.to_s[2..-1]}")
      if !rsa.verify(digest, Base64.decode_string(encoded_signature), verify_data)
        raise VerificationError.new("Signature verification failed")
      end
    {% if compare_versions(LibCrypto::OPENSSL_VERSION, "3.0.0") >= 0 %}
    in Algorithm::PS256, Algorithm::PS384, Algorithm::PS512
      rsa = OpenSSL::PKey::RSA.new(key)
      digest = OpenSSL::Digest.new("sha#{algorithm.to_s[2..-1]}")
      if !rsa.verify_pss(digest, Base64.decode(encoded_signature), verify_data)
        raise VerificationError.new("Signature verification failed")
      end
    {% end %}
    in Algorithm::ES256, Algorithm::ES384, Algorithm::ES512, Algorithm::ES256K
      dsa = OpenSSL::PKey::EC.new(key)
      # ES256K uses SHA-256 like ES256, but with secp256k1 curve
      digest_algo = algorithm == Algorithm::ES256K ? "sha256" : "sha#{algorithm.to_s[2..-1]}"
      digest = OpenSSL::Digest.new(digest_algo).update(verify_data).final
      result = begin
        dsa.ec_verify(digest, raw_to_asn1(Base64.decode(encoded_signature), dsa))
      rescue e
        raise VerificationError.new("Signature verification failed", e)
      end
      raise VerificationError.new("Signature verification failed") if !result
    in Algorithm::EdDSA, Algorithm::Ed25519, Algorithm::Ed448, Algorithm::MLDSA44, Algorithm::MLDSA65, Algorithm::MLDSA87
      verify_openssl_signature(algorithm, key, verify_data, encoded_signature)
    in Algorithm::HS256, Algorithm::HS384, Algorithm::HS512
      expected_encoded_signature = encoded_signature(algorithm, key, verify_data)
      unless Crypto::Subtle.constant_time_compare(encoded_signature, expected_encoded_signature)
        raise VerificationError.new("Signature verification failed")
      end
    end
  end
  {% end %}

  private def verify_openssl_signature(algorithm, key, data, encoded_signature)
    verified = begin
      OpenSSLSignature.verify(algorithm, key, data, Base64.decode(encoded_signature))
    rescue e : ArgumentError | Base64::Error | OpenSSL::Error
      raise VerificationError.new("Signature verification failed", e)
    end
    raise VerificationError.new("Signature verification failed") unless verified
  end

  private def validate(payload, opts)
    check = payload.as_h
    validate_exp!(check["exp"]) if check["exp"]?
    validate_nbf!(check["nbf"]) if check["nbf"]?
    validate_aud!(check, opts[:aud]?) if opts[:aud]?
    validate_iss!(check, opts[:iss]?) if opts[:iss]?
    validate_sub!(check, opts[:sub]?) if opts[:sub]?
  end

  def encode_header(algorithm : Algorithm, **keys) : String
    header = {typ: "JWT", alg: algorithm.jose_name}.merge(keys)
    base64_encode(header.to_json)
  end

  def encode_payload(payload) : String
    json = payload.to_json
    base64_encode(json)
  end

  def encoded_signature(algorithm : Algorithm, key : String, data : String)
    signature = sign(algorithm, key, data)
    base64_encode(signature)
  end

  {% begin %}
  def sign(algorithm : Algorithm, key : String, data : String)
    case algorithm
    in Algorithm::None then ""
    in Algorithm::HS256
      OpenSSL::HMAC.digest(:sha256, key, data)
    in Algorithm::HS384
      OpenSSL::HMAC.digest(:sha384, key, data)
    in Algorithm::HS512
      OpenSSL::HMAC.digest(:sha512, key, data)
    in Algorithm::RS256
      OpenSSL::PKey::RSA.new(key).sign(OpenSSL::Digest.new("sha256"), data)
    in Algorithm::RS384
      OpenSSL::PKey::RSA.new(key).sign(OpenSSL::Digest.new("sha384"), data)
    in Algorithm::RS512
      OpenSSL::PKey::RSA.new(key).sign(OpenSSL::Digest.new("sha512"), data)
    {% if compare_versions(LibCrypto::OPENSSL_VERSION, "3.0.0") >= 0 %}
    in Algorithm::PS256
      OpenSSL::PKey::RSA.new(key).sign_pss(OpenSSL::Digest.new("sha256"), data)
    in Algorithm::PS384
      OpenSSL::PKey::RSA.new(key).sign_pss(OpenSSL::Digest.new("sha384"), data)
    in Algorithm::PS512
      OpenSSL::PKey::RSA.new(key).sign_pss(OpenSSL::Digest.new("sha512"), data)
    {% end %}
    in Algorithm::ES256
      pkey = OpenSSL::PKey::EC.new(key)
      asn1_to_raw(pkey.ec_sign(OpenSSL::Digest.new("sha256").update(data).final), pkey)
    in Algorithm::ES384
      pkey = OpenSSL::PKey::EC.new(key)
      asn1_to_raw(pkey.ec_sign(OpenSSL::Digest.new("sha384").update(data).final), pkey)
    in Algorithm::ES512
      # https://tools.ietf.org/html/rfc7518#section-3.4
      # NOTE:: key size 521 for ES512
      pkey = OpenSSL::PKey::EC.new(key)
      asn1_to_raw(pkey.ec_sign(OpenSSL::Digest.new("sha512").update(data).final), pkey)
    in Algorithm::ES256K
      # https://tools.ietf.org/html/rfc8812
      # ES256K uses secp256k1 curve with SHA-256
      pkey = OpenSSL::PKey::EC.new(key)
      asn1_to_raw(pkey.ec_sign(OpenSSL::Digest.new("sha256").update(data).final), pkey)
    in Algorithm::EdDSA, Algorithm::Ed25519, Algorithm::Ed448, Algorithm::MLDSA44, Algorithm::MLDSA65, Algorithm::MLDSA87
      OpenSSLSignature.sign(algorithm, key, data)
    end
  end
  {% end %}

  private def base64_encode(data)
    Base64.urlsafe_encode(data, false)
  end

  private def validate_exp!(exp)
    if exp.to_s.to_i < Time.utc.to_unix
      raise ExpiredSignatureError.new("Signature is expired")
    end
  end

  private def validate_nbf!(nbf)
    if nbf.to_s.to_i > Time.utc.to_unix
      raise ImmatureSignatureError.new("Signature nbf has not been reached")
    end
  end

  private def validate_aud!(payload, aud)
    payload_aud = payload["aud"]?
    if !payload_aud
      raise InvalidAudienceError.new("Invalid audience (aud). Expected #{aud.inspect}, received nothing")
    elsif payload_aud.as_s?
      unless Crypto::Subtle.constant_time_compare(aud.to_s, payload_aud.as_s)
        raise InvalidAudienceError.new("Invalid audience (aud). Expected #{aud.inspect}, received #{payload_aud.raw.inspect}")
      end
    elsif auds = payload_aud.as_a?.try(&.map(&.raw))
      if !auds.includes?(aud)
        msg = "Invalid audience (aud). Expected #{aud.inspect}, received #{auds.inspect}"
        raise InvalidAudienceError.new(msg)
      end
    else
      raise InvalidAudienceError.new("aud claim must be a string or array of strings")
    end
  end

  private def validate_iss!(payload, iss)
    payload_iss = payload["iss"]?
    if !payload_iss
      raise InvalidIssuerError.new("Invalid issuer (iss). Expected #{iss.inspect}, received nothing")
    elsif !Crypto::Subtle.constant_time_compare(iss.to_s, payload_iss.to_s)
      raise InvalidIssuerError.new("Invalid issuer (iss). Expected #{iss.inspect}, received #{payload_iss.raw.inspect}")
    end
  end

  private def validate_sub!(payload, sub)
    payload_sub = payload["sub"]?
    if payload_sub
      unless Crypto::Subtle.constant_time_compare(sub.to_s, payload_sub.to_s)
        raise InvalidSubjectError.new("Invalid subject (sub). Expected #{sub.inspect}, received #{payload_sub.raw.inspect}")
      end
    else
      raise InvalidSubjectError.new("Invalid subject (sub). Expected #{sub.inspect}, received nothing")
    end
  end

  private def validate_typ!(header, typ)
    header_typ = header["typ"]?
    if !header_typ
      raise InvalidTypError.new("Invalid type (typ). Expected #{typ.inspect}, received nothing")
    elsif !Crypto::Subtle.constant_time_compare(typ.to_s.downcase, header_typ.to_s.downcase)
      raise InvalidTypError.new("Invalid type (typ). Expected #{typ.inspect}, received #{header_typ.raw.inspect}")
    end
  end

  # OpenSSL returns signatures encoded as ASN.1 values
  # However the JWT specification requires these to be raw integers
  def asn1_to_raw(signature : Bytes, private_key : OpenSSL::PKey::EC) : Bytes
    byte_size = (private_key.group_degree + 7) // 8
    io = IO::Memory.new(signature)
    sequence = io.read_bytes(ASN1::BER)
    parts = sequence.children
    bytes = parts[0].get_integer_bytes
    char = parts[1].get_integer_bytes

    raw = IO::Memory.new

    size = byte_size - bytes.size
    raw.write Bytes.new(size) if size > 0
    raw.write bytes

    size = byte_size - char.size
    raw.write Bytes.new(size) if size > 0
    raw.write char
    raw.to_slice
  end

  def raw_to_asn1(signature : Bytes, public_key : OpenSSL::PKey::EC) : Bytes
    byte_size = (public_key.group_degree + 7) // 8
    sig_bytes = signature[0..(byte_size - 1)]
    sig_char = signature[byte_size..-1]

    bytes_asn1 = ASN1::BER.new
    bytes_asn1.tag_number = ASN1::BER::UniversalTags::Integer
    bytes_asn1.set_integer sig_bytes

    char_asn1 = ASN1::BER.new
    char_asn1.tag_number = ASN1::BER::UniversalTags::Integer
    char_asn1.set_integer sig_char

    sequence = ASN1::BER.new
    sequence.tag_number = ASN1::BER::UniversalTags::Sequence
    sequence.children = {bytes_asn1, char_asn1}
    sequence.to_slice
  end
end
