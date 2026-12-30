# frozen_string_literal: true
# strict: true

module SpinTotp
  # Strict RFC 4648 Base32 encoder and decoder for TOTP secrets.
  module Base32
    ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    VALID_PADDING = [1, 3, 4, 6].freeze
    INVALID_REMAINDERS = [1, 3, 6].freeze

    # Encodes binary bytes into uppercase unpadded RFC 4648 Base32.
    def self.encode(bytes)
      raise ArgumentError, "bytes must be a String" unless bytes.is_a?(String)

      out = +""
      held = 0
      bits = 0
      bytes.each_byte do |byte|
        held = (held << 8) | byte
        bits += 8
        while bits >= 5
          bits -= 5
          out << (ALPHABET.getbyte((held >> bits) & 31) || 0)
          held &= (1 << bits) - 1
        end
      end
      out << (ALPHABET.getbyte((held << (5 - bits)) & 31) || 0) if bits > 0
      out
    end

    # Validates and returns an uppercase, spaceless, unpadded Base32 secret.
    def self.normalize(text)
      raise ArgumentError, "secret must be a String" unless text.is_a?(String)

      # As bytes, so that no other letter becomes an ASCII one (`ſ` is `S` in Unicode's upper case).
      cleaned = text.b.delete(" ").upcase.force_encoding(Encoding::UTF_8)
      body = strip_padding(cleaned)
      validate_body(body)
      body
    end

    # Decodes a Base32 string into binary bytes. Raises ArgumentError on bad Base32.
    def self.decode(text) = decode_normalized(normalize(text))

    # Decodes canonical RFC 4648 Base32, also refusing non-zero unused trailing bits.
    def self.strict_decode(text)
      body = normalize(text)
      validate_trailing_bits(body)
      decode_normalized(body)
    end

    def self.strip_padding(cleaned)
      eq = cleaned.byteindex("=")
      return cleaned if eq.nil?

      size = cleaned.bytesize
      pad = size - eq
      raise ArgumentError, "invalid base32 padding" unless (size % 8) == 0 && VALID_PADDING.include?(pad) && cleaned.end_with?("=" * pad)

      cleaned.byteslice(0, eq) || ""
    end
    private_class_method :strip_padding

    def self.validate_body(body)
      size = body.bytesize
      raise ArgumentError, "secret must not be empty" if size == 0

      body.each_byte { |byte| char_value(byte) }
      raise ArgumentError, "invalid base32 length" if INVALID_REMAINDERS.include?(size % 8)
    end
    private_class_method :validate_body

    def self.validate_trailing_bits(body)
      rem = body.bytesize % 8
      return if rem == 0

      unused = (rem * 5) % 8
      last = char_value(body.getbyte(body.bytesize - 1) || 0)
      raise ArgumentError, "invalid base32 trailing bits" unless (last & ((1 << unused) - 1)) == 0
    end
    private_class_method :validate_trailing_bits

    def self.decode_normalized(body)
      bytes = []
      held = 0
      bits = 0
      body.each_byte do |byte|
        held = (held << 5) | char_value(byte)
        bits += 5
        next if bits < 8

        bits -= 8
        bytes << ((held >> bits) & 255)
        held &= (1 << bits) - 1
      end
      bytes.pack("C*")
    end
    private_class_method :decode_normalized

    def self.char_value(byte)
      return byte - 65 if byte >= 65 && byte <= 90
      return byte - 24 if byte >= 50 && byte <= 55

      raise ArgumentError, "invalid base32 character"
    end
    private_class_method :char_value
  end
end
