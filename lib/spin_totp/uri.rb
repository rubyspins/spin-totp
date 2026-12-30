# frozen_string_literal: true
# strict: true

require_relative "base32"
require_relative "defaults"

module SpinTotp
  # Builds Google Authenticator Key URI Format (`otpauth://totp/...`) addresses.
  module Uri
    HEX = "0123456789ABCDEF"
    UNRESERVED = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"

    def self.build_table
      table = Array.new(128, false)
      UNRESERVED.each_byte { |byte| table[byte] = true }
      table.freeze
    end
    private_class_method :build_table

    UNRESERVED_BYTES = build_table

    # Builds an `otpauth://totp/...` URI for QR code provisioning.
    def self.build(totp, secret, account:, issuer: nil)
      normalized = Base32.normalize(secret)
      account_name = validate_part(account, "account")
      issuer_name = issuer.nil? ? nil : validate_part(issuer, "issuer")
      label = format_label(account_name, issuer_name)
      params = query_params(totp, normalized, issuer_name)
      "otpauth://totp/#{label}?#{params.join("&")}"
    end

    def self.validate_part(value, name)
      raise ArgumentError, "#{name} must be a non-empty String" unless value.is_a?(String)
      raise ArgumentError, "#{name} must be valid UTF-8" unless value.valid_encoding?

      trimmed = value.strip
      raise ArgumentError, "#{name} must not be blank" if trimmed.empty?
      raise ArgumentError, "#{name} must not contain ':'" if trimmed.include?(":")

      trimmed
    end
    private_class_method :validate_part

    def self.format_label(account, issuer)
      return encode_component(account) if issuer.nil?

      "#{encode_component(issuer)}:#{encode_component(account)}"
    end
    private_class_method :format_label

    def self.query_params(totp, secret, issuer)
      params = ["secret=#{secret}"]
      params << "issuer=#{encode_component(issuer)}" if issuer
      params << "algorithm=#{totp.digest}" unless totp.digest == DEFAULT_DIGEST
      params << "digits=#{totp.digits}" unless totp.digits == DEFAULT_DIGITS
      params << "period=#{totp.interval}" unless totp.interval == DEFAULT_INTERVAL
      params
    end
    private_class_method :query_params

    def self.encode_component(text)
      out = +""
      text.each_byte do |byte|
        if byte < 128 && UNRESERVED_BYTES[byte]
          out << byte
        else
          out << "%" << (HEX.getbyte((byte >> 4) & 0x0f) || 0) << (HEX.getbyte(byte & 0x0f) || 0)
        end
      end
      out
    end
    private_class_method :encode_component
  end
end
