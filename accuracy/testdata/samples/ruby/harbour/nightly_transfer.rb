#!/usr/bin/env ruby
# frozen_string_literal: true

# Sends the customs papers of the day to the port offices.
# Usage: nightly_transfer.rb FOLDER

require "hashie"
require "net/sftp"
require "openssl"
require "securerandom"
require "yaml"

SETTINGS = Hashie::Mash.new(YAML.safe_load_file("/etc/harbour/transfer.yml"))
CHUNK = 1024 * 1024

def lock_file(path, passphrase)
  salt = SecureRandom.random_bytes(16)
  cipher = OpenSSL::Cipher.new("aes-256-gcm").encrypt
  cipher.key = OpenSSL::KDF.pbkdf2_hmac(
    passphrase,
    salt: salt,
    iterations: 600_000,
    length: cipher.key_len,
    hash: "sha512"
  )

  target = "#{path}.locked"
  File.open(target, "wb") do |out|
    out << salt << cipher.random_iv
    File.open(path, "rb") do |file|
      out << cipher.update(file.read(CHUNK)) until file.eof?
    end
    out << cipher.final << cipher.auth_tag
  end
  target
end

def checksum(path)
  OpenSSL::Digest.new(SETTINGS.checksum).file(path).hexdigest
end

def send_papers(office, files)
  Net::SFTP.start(
    office.host,
    office.user,
    keys: [SETTINGS.key_file],
    non_interactive: true,
    kex: ["curve25519-sha256"],
    encryption: ["aes256-ctr"]
  ) do |sftp|
    files.each do |file|
      name = File.basename(file)
      sftp.upload!(file, "/incoming/#{name}")
      sftp.file.open("/incoming/#{name}.sum", "w") { |sum| sum.puts(checksum(file)) }
    end
  end
end

abort "Usage: #{$PROGRAM_NAME} FOLDER" if ARGV.empty?

papers = Dir.glob(File.join(ARGV.first, "*.pdf"))
SETTINGS.offices.each do |office|
  locked = papers.map { |path| lock_file(path, ENV.fetch("HARBOUR_PASSPHRASE")) }
  send_papers(office, locked)
  puts "#{office.host}: #{locked.size} files"
rescue SystemCallError, Net::SSH::Exception => e
  warn "#{office.host}: #{e.message}"
end
