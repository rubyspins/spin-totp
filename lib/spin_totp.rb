# frozen_string_literal: true
# strict: true

require "openssl"
require_relative "spin_totp/version"
require_relative "spin_totp/defaults"
require_relative "spin_totp/base32"
require_relative "spin_totp/totp"

# Time-based one-time passwords (RFC 6238) on CRuby and Spinel.
module SpinTotp
  DEFAULT = TOTP.new

  # Generates a random Base32 secret (default 20 bytes / 160 bits, minimum 16 bytes / 128 bits).
  def self.secret(bytes = DEFAULT_SECRET_BYTES)
    raise ArgumentError, "bytes must be an Integer >= #{MIN_SECRET_BYTES}" unless bytes.is_a?(Integer) && bytes >= MIN_SECRET_BYTES

    Base32.encode(OpenSSL::Random.random_bytes(bytes))
  end

  # Generates a 6-digit SHA-1 TOTP code (30s interval) for `secret` at `at`.
  def self.code(secret, at: Time.now) = DEFAULT.code(secret, at:)

  # Verifies a 6-digit SHA-1 TOTP code within `drift` steps of `at`, refusing steps <= `after`.
  # Returns the matched time step (Integer) or nil.
  def self.verify(secret, code, at: Time.now, drift: DEFAULT_DRIFT, after: nil) = DEFAULT.verify(secret, code, at:, drift:, after:)

  # Builds an `otpauth://totp/...` provisioning URI for a QR code.
  def self.uri(secret, account:, issuer: nil) = DEFAULT.uri(secret, account:, issuer:)
end
