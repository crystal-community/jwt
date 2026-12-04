require "../../spec_helper"

describe "OpenSSL signature algorithms" do
  issuer = "https://signature-tests.example"
  jwks_uri = "#{issuer}/keys"
  payload = {iss: issuer, sub: "test"}

  before_each do
    WebMock.reset
    WebMock.stub(:get, "#{issuer}/.well-known/openid-configuration")
      .to_return(status: 200, body: {issuer: issuer, jwks_uri: jwks_uri}.to_json)
  end

  {% if compare_versions(LibCrypto::OPENSSL_VERSION, "1.1.1") >= 0 %}
    # RFC 8032, section 7.4 (Blank).
    ed448_seed = "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3" +
                 "528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b"
    ed448_public = "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778" +
                   "edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180"
    ed448_jwk = {kid: "ed-key", kty: "OKP", crv: "Ed448", x: Base64.urlsafe_encode(ed448_public.hexbytes, false)}

    [JWT::Algorithm::Ed448, JWT::Algorithm::EdDSA].each do |algorithm|
      it "signs and verifies Ed448 tokens with alg=#{algorithm.jose_name}" do
        token = JWT.encode(payload, ed448_seed, algorithm, kid: "ed-key")
        decoded, header = JWT.decode(token, ed448_public, algorithm)
        header["alg"].should eq(algorithm.jose_name)
        decoded["sub"].should eq("test")
        Base64.decode(token.split('.').last).size.should eq(114)

        other = algorithm == JWT::Algorithm::Ed448 ? JWT::Algorithm::EdDSA : JWT::Algorithm::Ed448
        expect_raises(JWT::DecodeError, /Invalid alg in JWT header/) { JWT.decode(token, ed448_public, other) }

        WebMock.stub(:get, jwks_uri)
          .to_return(status: 200, body: {keys: [ed448_jwk.merge({alg: algorithm.jose_name})]}.to_json)
        JWT::JWKS.new.validate(token, issuer: issuer).should eq(decoded)
      end
    end

    it "rejects an Ed448 public key labeled as Ed25519" do
      token = JWT.encode(payload, ed448_seed, JWT::Algorithm::EdDSA, kid: "ed-key")
      WebMock.stub(:get, jwks_uri)
        .to_return(status: 200, body: {keys: [ed448_jwk.merge({crv: "Ed25519"})]}.to_json)
      JWT::JWKS.new.validate(token, issuer: issuer).should be_nil
    end
  {% end %}

  {% if compare_versions(LibCrypto::OPENSSL_VERSION, "3.5.0") >= 0 %}
    [
      {JWT::Algorithm::MLDSA44, "ML-DSA-44", "11", 1312, 2420},
      {JWT::Algorithm::MLDSA65, "ML-DSA-65", "12", 1952, 3309},
      {JWT::Algorithm::MLDSA87, "ML-DSA-87", "13", 2592, 4627},
    ].each do |algorithm, name, oid_suffix, public_size, signature_size|
      it "signs and verifies #{name} with raw and PEM keys and with JWKS" do
        seed = "00" * 32
        # RFC 9881 PKCS#8 seed-only key, used to get the public key independently of JWT signing.
        der = "3034020100300b06096086480165030403#{oid_suffix}04228020#{seed}".hexbytes
        private_pem = "-----BEGIN PRIVATE KEY-----\n#{Base64.strict_encode(der)}\n-----END PRIVATE KEY-----\n"
        public_key = OpenSSL::PKey::OneShot.from_private_key(private_pem).raw_public_key
        public_key.size.should eq(public_size)

        token = JWT.encode(payload, seed, algorithm)
        decoded, header = JWT.decode(token) { public_key.hexstring }
        header["alg"].should eq(name)
        decoded["sub"].should eq("test")
        Base64.decode(token.split('.').last).size.should eq(signature_size)

        jwk = {kty: "AKP", alg: name, pub: Base64.urlsafe_encode(public_key, false)}
        public_pem = JWT::JWKS::JWK.from_json(jwk.to_json).to_pem
        public_pem.should start_with("-----BEGIN PUBLIC KEY-----")
        pem_token = JWT.encode(payload, private_pem, algorithm)
        JWT.decode(pem_token, public_pem, algorithm).first.should eq(decoded)

        header_part, _, signature_part = token.split('.')
        tampered = "#{header_part}.#{JWT.encode_payload({iss: issuer, sub: "altered"})}.#{signature_part}"
        expect_raises(JWT::VerificationError) { JWT.decode(tampered, public_pem, algorithm) }
        expect_raises(JWT::VerificationError) { JWT.decode(token, public_pem, JWT::Algorithm::Ed448) }
        expect_raises(ArgumentError, /32-byte/) { JWT.encode(payload, "00", algorithm) }

        jwks_stub = WebMock.stub(:get, jwks_uri).to_return(status: 200, body: {keys: [jwk]}.to_json)
        JWT::JWKS.new.validate(token, issuer: issuer).should eq(decoded)

        token_with_kid = JWT.encode(payload, seed, algorithm, kid: "ml-key")
        jwks_stub.to_return(status: 200, body: {keys: [jwk.merge({kid: "ml-key"})]}.to_json)
        JWT::JWKS.new.validate(token_with_kid, issuer: issuer).should eq(decoded)

        jwk_with_wrong_alg = jwk.merge({kid: "ml-key", alg: "Ed448"})
        jwks_stub.to_return(status: 200, body: {keys: [jwk_with_wrong_alg]}.to_json)
        JWT::JWKS.new.validate(token_with_kid, issuer: issuer).should be_nil
      end
    end
  {% else %}
    it "reports the ML-DSA OpenSSL version requirement" do
      expect_raises(JWT::UnsupportedAlgorithmError, /requires OpenSSL 3.5/) do
        JWT.encode(payload, "00" * 32, JWT::Algorithm::MLDSA44)
      end
    end
  {% end %}
end
