# frozen_string_literal: true

require "active_support"
require "active_support/core_ext/integer/time"
require "active_support/key_generator"
require "active_support/message_encryptor"

# Links to invoices and medical certificates that a club sends by mail.
class DocumentLinks
  class Expired < StandardError; end

  BASE_URL = "https://members.example.com/documents"
  LIFETIME = 7.days

  def initialize(secret)
    keys = ActiveSupport::KeyGenerator.new(secret, hash_digest_class: OpenSSL::Digest::SHA256)
    @box = ActiveSupport::MessageEncryptor.new(
      keys.generate_key("document links", 32),
      cipher: "aes-256-gcm",
      url_safe: true
    )
  end

  def url_for(document, member)
    ids = { "document" => document.id, "member" => member.id }
    "#{BASE_URL}/#{@box.encrypt_and_sign(ids, expires_in: LIFETIME, purpose: :mail)}"
  end

  def find(text)
    ids = @box.decrypt_and_verify(text, purpose: :mail)
    raise Expired, "This link can not be used any more" if ids.nil?

    Document.find_by!(id: ids["document"], member_id: ids["member"])
  rescue ActiveSupport::MessageEncryptor::InvalidMessage
    raise Expired, "This link is not complete"
  end
end
