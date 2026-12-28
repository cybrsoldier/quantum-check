# frozen_string_literal: true

require "openssl"
require "rack"
require "rbnacl"
require "stringio"

module Gatekeeper
  # Rack middleware in front of the order service. Only partners we know get through.
  class SignedWebhooks
    SCHEMES = {
      "hmac" => :check_shared_secret,
      "ed25519" => :check_public_key
    }.freeze

    def initialize(app, partners)
      @app = app
      @partners = partners
      @digest = ENV.fetch("WEBHOOK_DIGEST")
    end

    def call(env)
      partner = @partners[env["HTTP_X_PARTNER"]]
      return refuse("Unknown partner") if partner.nil?

      scheme, value = env["HTTP_X_PARTNER_SIGNATURE"].to_s.split("=", 2)
      check = SCHEMES[scheme]
      return refuse("Use one of #{SCHEMES.keys.join(', ')}") if check.nil?

      body = env["rack.input"].read
      env["rack.input"] = StringIO.new(body)
      return refuse("The body was changed on its way") unless send(check, partner, value.to_s, body)

      @app.call(env)
    end

    private

    def check_shared_secret(partner, value, body)
      expected = OpenSSL::HMAC.hexdigest(@digest, partner.secret, body)
      Rack::Utils.secure_compare(expected, value)
    end

    def check_public_key(partner, value, body)
      key = RbNaCl::VerifyKey.new([partner.public_key].pack("H*"))
      key.verify([value].pack("H*"), body)
    rescue RbNaCl::BadSignatureError, RbNaCl::LengthError
      false
    end

    def refuse(reason)
      [401, { "content-type" => "text/plain" }, ["#{reason}\n"]]
    end
  end
end
