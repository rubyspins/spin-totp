# frozen_string_literal: true
# strict: true

require "openssl"
require_relative "base32"
require_relative "uri"

module SpinTotp
  DEFAULT_DIGITS = 6
  DEFAULT_INTERVAL = 30
  DEFAULT_DIGEST = "SHA1"
  DEFAULT_DRIFT = 1
  DEFAULT_SECRET_BYTES = 20
  MIN_SECRET_BYTES = 16

  # RFC 6238 Time-Based One-Time Password generator and verifier.
  class TOTP
    DIGESTS = %w[SHA1 SHA256 SHA512].freeze

    attr_reader :digits, :interval, :digest

    def initialize(digits: DEFAULT_DIGITS, interval: DEFAULT_INTERVAL, digest: DEFAULT_DIGEST)
      raise ArgumentError, "digits must be an Integer from 6 to 8" unless digits.is_a?(Integer) && digits >= 6 && digits <= 8
      raise ArgumentError, "interval must be a positive Integer" unless interval.is_a?(Integer) && interval > 0

      normalized = validate_digest(digest)
      @digits = digits
      @interval = interval
      @digest = normalized
      @modulo = 10**digits
    end

    # Generates the TOTP code for `secret` at `at` (Time or Unix timestamp Integer).
    def code(secret, at: Time.now)
      key = Base32.decode(secret)
      code_for_step(key, parse_time(at) / @interval)
    end

    # Verifies `code` against `secret` within `drift` steps of `at`, refusing steps <= `after`.
    # Returns the matched time step (Integer) on success, or nil on mismatch/replay.
    def verify(secret, code, at: Time.now, drift: DEFAULT_DRIFT, after: nil)
      key = Base32.decode(secret)
      step = parse_time(at) / @interval
      validate_verify_options(drift, after)
      return nil unless code.is_a?(String)

      input = code.to_s # strict: allow code is checked to be a String
      return nil unless input.bytesize == @digits

      match_window(key, input, step, drift, after)
    end

    # Builds an `otpauth://totp/...` URI for QR code provisioning.
    def uri(secret, account:, issuer: nil) = Uri.build(self, secret, account:, issuer:)

    private

    def validate_digest(digest)
      raise ArgumentError, "digest must be SHA1, SHA256, or SHA512" unless digest.is_a?(String)

      upper = digest.upcase
      raise ArgumentError, "digest must be SHA1, SHA256, or SHA512" unless DIGESTS.include?(upper)

      upper
    end

    def parse_time(time)
      timestamp = case time
                  when Time, Integer then time.to_i # strict: allow accepts Time or Integer
                  else raise ArgumentError, "at must be a Time or Integer"
                  end
      raise ArgumentError, "at must not be negative" if timestamp < 0

      timestamp
    end

    def validate_verify_options(drift, after)
      raise ArgumentError, "drift must be a non-negative Integer" unless drift.is_a?(Integer) && drift >= 0
      raise ArgumentError, "after must be an Integer or nil" unless after.nil? || after.is_a?(Integer)
    end

    def match_window(key, code, step, drift, after)
      matched = nil
      candidate = step > drift ? step - drift : 0
      last_step = step + drift
      while candidate <= last_step
        expected = code_for_step(key, candidate)
        matched = candidate if secure_compare(code, expected) && (after.nil? || candidate > after)
        candidate += 1
      end
      matched
    end

    def code_for_step(key, step)
      counter = [step >> 32, step & 0xffffffff].pack("N2")
      mac = OpenSSL::HMAC.digest(@digest, key, counter)
      (dynamic_truncate(mac) % @modulo).to_s.rjust(@digits, "0")
    end

    def dynamic_truncate(mac)
      offset = (mac.getbyte(mac.bytesize - 1) || 0) & 0x0f
      b0 = (mac.getbyte(offset) || 0) & 0x7f
      b1 = mac.getbyte(offset + 1) || 0
      b2 = mac.getbyte(offset + 2) || 0
      b3 = mac.getbyte(offset + 3) || 0
      (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
    end

    def secure_compare(left, right)
      return false unless left.bytesize == right.bytesize

      diff = 0
      index = 0
      size = left.bytesize
      while index < size
        diff |= (left.getbyte(index) || 0) ^ (right.getbyte(index) || 0)
        index += 1
      end
      diff == 0
    end
  end
end
