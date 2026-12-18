require "./spec_helper"

describe JWT do
  describe "#encode" do
    it "encodes with HS256" do
      payload = {"k1" => "v1", "k2" => "v2"}
      key = "SecretKey"
      token = JWT.encode(payload, key, JWT::Algorithm::HS256)
      token.should eq "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJrMSI6InYxIiwiazIiOiJ2MiJ9.spzfy63YQSKdoM3av9HHvLtWzFjPd1hbch2g3T1-nu4"
    end
  end

  describe "#decode" do
    it "decodes and verifies JWT" do
      token = "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJrMSI6InYxIiwiazIiOiJ2MiJ9.spzfy63YQSKdoM3av9HHvLtWzFjPd1hbch2g3T1-nu4"
      payload, header = JWT.decode(token, "SecretKey", JWT::Algorithm::HS256)
      header.should eq({"typ" => "JWT", "alg" => "HS256"})
      payload.should eq({"k1" => "v1", "k2" => "v2"})
    end

    it "decodes and verifies JWT with dynamic key" do
      token = "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJrMSI6InYxIiwiazIiOiJ2MiJ9.spzfy63YQSKdoM3av9HHvLtWzFjPd1hbch2g3T1-nu4"
      payload, header = JWT.decode(token, algorithm: JWT::Algorithm::HS256) do |_header, _payload|
        "SecretKey"
      end
      header.should eq({"typ" => "JWT", "alg" => "HS256"})
      payload.should eq({"k1" => "v1", "k2" => "v2"})
    end

    it "accepts the key and algorithm as named arguments" do
      algorithm = JWT::Algorithm::HS256
      token = JWT.encode({sub: "test"}, "key", algorithm)
      JWT.decode(token, key: "key", algorithm: algorithm)[0]["sub"].should eq("test")
      JWT.decode(token, key: "key", algorithm: algorithm, verify: true)[0]["sub"].should eq("test")
      JWT.decode(token, algorithm: algorithm) { "key" }[0]["sub"].should eq("test")
      expect_raises(JWT::VerificationError) { JWT.decode(token, key: "wrong", algorithm: algorithm, verify: true) }
    end

    it "decodes without verification only when asked explicitly" do
      token = JWT.encode({sub: "test"}, "key", JWT::Algorithm::HS256)
      payload, header = JWT.decode(token, verify: false)
      header["alg"].should eq("HS256")
      payload["sub"].should eq("test")
      JWT.decode_unverified(token)[0].should eq(payload)
      JWT.decode(token, "wrong", JWT::Algorithm::HS256, verify: false)[0].should eq(payload)
      JWT.decode(token, JWT::Algorithm::HS256, verify: false) { "wrong" }[0].should eq(payload)

      expired = JWT.encode({exp: 1}, "key", JWT::Algorithm::HS256)
      expect_raises(JWT::ExpiredSignatureError) { JWT.decode(expired, verify: false) }
      JWT.decode(expired, verify: false, validate: false)[0]["exp"].should eq(1)
    end

    describe "calls that could skip or weaken verification" do
      {
        "a key without an algorithm"       => {"JWT.decode(token, \"key\")", /wrong number of arguments/},
        "a key block without an algorithm" => {"JWT.decode(token) { \"key\" }", /needs the expected algorithm/},
        "no key or algorithm"              => {"JWT.decode(token)", /needs the expected algorithm/},
        "verify: true and no algorithm"    => {"JWT.decode(token, verify: true)", /must be the literal `false`/},
        "a runtime verify flag"            => {"flag = false; JWT.decode(token, verify: flag)", /must be the literal `false`/},
        "a key block and verify: false"    => {"JWT.decode(token, verify: false) { \"key\" }", /would never be used/},
        "an algorithm but no key"          => {"JWT.decode(token, algorithm: JWT::Algorithm::HS256)", /needs a key/},
      }.each do |name, (code, message)|
        it "does not compile with #{name}" do
          compile_error(code).should match(message)
        end
      end
    end

    it "raises ArgumentError for an empty verification key" do
      algorithm = JWT::Algorithm::HS256
      token = JWT.encode({sub: "test"}, "", algorithm)
      expect_raises(ArgumentError, /key is required/) { JWT.decode(token, "", algorithm) }
      expect_raises(ArgumentError, /key is required/) { JWT.decode(token, algorithm) { "" } }
    end

    it "raises ArgumentError when asked to verify with Algorithm::None" do
      token = JWT.encode({sub: "test"}, "key", JWT::Algorithm::None)
      expect_raises(ArgumentError, /Algorithm::None/) { JWT.decode(token, "key", JWT::Algorithm::None) }
      expect_raises(ArgumentError, /Algorithm::None/) do
        JWT.decode(token, JWT::Algorithm::None) { raise "Unexpected key lookup" }
      end
    end

    it "checks the declared algorithm even for a valid HMAC and before key lookup" do
      algorithm = JWT::Algorithm::HS256
      token = JWT.encode({sub: "test"}, "key", algorithm, alg: "HS384")
      expect_raises(JWT::DecodeError, /expected HS256/) { JWT.decode(token, "key", algorithm) }
      expect_raises(JWT::DecodeError, /expected HS256/) do
        JWT.decode(token, algorithm) { raise "Unexpected key lookup" }
      end
    end

    it "checks the declared algorithm for RSA and ECDSA signatures" do
      rsa = OpenSSL::PKey::RSA.new(2048)
      ec = OpenSSL::PKey::EC.new(256)
      {
        {rsa.to_pem, rsa.public_key.to_pem, JWT::Algorithm::RS256, "RS384"},
        {ec.to_pem, ec.public_key.to_pem, JWT::Algorithm::ES256, "ES384"},
      }.each do |private_key, public_key, algorithm, declared|
        JWT.decode(JWT.encode({sub: "test"}, private_key, algorithm), public_key, algorithm)[0]["sub"].should eq("test")

        token = JWT.encode({sub: "test"}, private_key, algorithm, alg: declared)
        expect_raises(JWT::DecodeError, /expected #{algorithm}/) { JWT.decode(token, public_key, algorithm) }
        expect_raises(JWT::DecodeError, /expected #{algorithm}/) do
          JWT.decode(token, algorithm) { raise "Unexpected key lookup" }
        end
      end
    end
  end

  describe "#encode_header" do
    it "encodes header using Base64" do
      encoded_header = JWT.encode_header(JWT::Algorithm::HS256)
      header = Base64.decode_string(encoded_header)
      header.should eq %({"typ":"JWT","alg":"HS256"})
    end
  end

  describe "#encode_payload" do
    it "encodes payload with Base64" do
      encoded_payload = JWT.encode_payload({"name" => "Sergey", "drink" => "mate"})
      payload_json = Base64.decode_string(encoded_payload)
      payload_json.should eq %({"name":"Sergey","drink":"mate"})
    end
  end

  describe "#sign" do
    context "when algorithm is none" do
      it "returns an empty string" do
        result = JWT.encoded_signature(JWT::Algorithm::None, "key", "data")
        result.should eq ""
      end
    end

    context "when algorithm is HS256" do
      it "returns signature" do
        result = JWT.encoded_signature(JWT::Algorithm::HS256, "key", "data")
        result.should eq "UDH-PZicbRU3oBP6bnOdojRj_a7DtwE32Cjjas4iG9A"
      end
    end
  end
end
