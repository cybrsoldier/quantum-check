# frozen_string_literal: true

require "jwt"
require "openssl"

module Tramline
  # A day pass. Two passes are equal when their number and zones are.
  class Pass
    attr_reader :number, :zones, :valid_until

    def initialize(number, zones, valid_until)
      @number = number
      @zones = zones.sort
      @valid_until = valid_until
    end

    def eql?(other) = other.is_a?(Pass) && number == other.number && zones == other.zones
    alias == eql?

    def hash = [number, zones].hash
  end

  # The gates have no network, so a pass has to bring everything with it.
  class PassToken
    class Invalid < StandardError; end

    CURVE = "secp384r1"
    ISSUER = "https://passes.example.org"

    def self.new_key
      OpenSSL::PKey::EC.generate(CURVE)
    end

    def initialize(key, key_id)
      @key = key
      @key_id = key_id
    end

    def issue(pass)
      claims = {
        iss: ISSUER,
        sub: pass.number,
        zones: pass.zones,
        exp: pass.valid_until.to_i
      }
      JWT.encode(claims, @key, "ES384", { kid: @key_id })
    end

    # The gates load this list of lost passes at night.
    def blocklist(numbers)
      body = numbers.sort.join("\n")
      { body: body, seal: @key.sign("SHA384", body).unpack1("H*") }
    end

    # Partner railways have their own keys, the loader fetches them again when they change.
    def self.read(text, issuers:, loader:)
      claims, _header = JWT.decode(
        text, nil, true,
        algorithms: %w[ES384 RS256], jwks: loader, iss: issuers, verify_iss: true
      )
      Pass.new(claims["sub"], claims["zones"], Time.at(claims["exp"]))
    rescue JWT::DecodeError => e
      raise Invalid, "Pass can not be read: #{e.message}"
    end
  end
end
