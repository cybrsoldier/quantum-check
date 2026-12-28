# frozen_string_literal: true

require "net/http"
require "openssl"
require "socket"

module Meterworks
  # The electricity meters in the cellars call in once an hour.
  class Listener
    PORT = 8443
    BILLING = URI("https://billing.example.net/readings")

    def initialize(cert_file:, key_file:)
      @cert_file = cert_file
      @key_file = key_file
    end

    def open
      OpenSSL::SSL::SSLServer.new(TCPServer.new(PORT), context)
    end

    # The billing system was installed in 2011.
    def forward(readings)
      body = readings.map { |meter, value| billing_line(meter, value) }.join("\r\n")
      Net::HTTP.start(BILLING.host, BILLING.port, use_ssl: true, ssl_version: :TLSv1_1) do |http|
        http.post(BILLING.path, body, "content-type" => "text/plain")
      end
    end

    private

    def context
      ctx = OpenSSL::SSL::SSLContext.new
      ctx.min_version = OpenSSL::SSL::TLS1_2_VERSION
      ctx.ciphers = "ECDHE+AESGCM:!aNULL:!MD5"
      certificate = OpenSSL::X509::Certificate.new(File.read(@cert_file))
      ctx.add_certificate(certificate, OpenSSL::PKey.read(File.read(@key_file)))
      ctx
    end

    def billing_line(meter, value)
      format("%-12s%s%09.3f", meter, sign(value), value.abs)
    end

    # Houses with solar panels can have a negative reading.
    def sign(value)
      value.negative? ? "-" : "+"
    end
  end
end
