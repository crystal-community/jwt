module JWT
  private module OpenSSLSignature
    extend self

    alias Key = OpenSSL::PKey::OneShot
    alias KeyAlgorithm = Key::Algorithm

    def sign(algorithm : Algorithm, key : String, data : String) : Bytes
      load_key(algorithm, key, signing: true).sign(data)
    end

    def verify(algorithm : Algorithm, key : String, data : String, signature : Bytes) : Bool
      public_key = load_key(algorithm, key, signing: false)
      return true if public_key.verify(signature, data)

      # A legacy Ed25519 hex key can also be a private seed. PEM and JWKS keys
      # explicitly identify the key as public.
      if algorithm.ed_dsa? && public_key.algorithm.ed25519? && !key.starts_with?("-----BEGIN ")
        Key.from_private_key(key.hexbytes, :ed25519).verify(signature, data)
      else
        false
      end
    end

    def key_algorithm(algorithm : Algorithm) : KeyAlgorithm
      case algorithm
      when .ed25519? then KeyAlgorithm::Ed25519
      when .ed448?   then KeyAlgorithm::Ed448
      when .mldsa44? then KeyAlgorithm::MLDSA44
      when .mldsa65? then KeyAlgorithm::MLDSA65
      when .mldsa87? then KeyAlgorithm::MLDSA87
      else
        raise UnsupportedAlgorithmError.new("Unsupported signature algorithm: #{algorithm.jose_name}")
      end
    end

    private def load_key(algorithm : Algorithm, key : String, signing : Bool) : Key
      if key.starts_with?("-----BEGIN ")
        encoded = key
        expected = key_algorithm(algorithm) unless algorithm.ed_dsa?
      else
        encoded = key.hexbytes
        expected = if algorithm.ed_dsa?
                     encoded.size == 57 ? KeyAlgorithm::Ed448 : KeyAlgorithm::Ed25519
                   else
                     key_algorithm(algorithm)
                   end
      end

      pkey = signing ? Key.from_private_key(encoded, expected) : Key.from_public_key(encoded, expected)
      if algorithm.ed_dsa? && !pkey.algorithm.in?(KeyAlgorithm::Ed25519, KeyAlgorithm::Ed448)
        raise ArgumentError.new("Expected an Ed25519 or Ed448 key")
      end
      pkey
    rescue ex : Key::UnsupportedAlgorithmError
      raise UnsupportedAlgorithmError.new(ex.message, ex)
    end
  end
end
