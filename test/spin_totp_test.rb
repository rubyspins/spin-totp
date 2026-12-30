require "spin_totp"

def refusal
  yield
  "missed"
rescue ArgumentError => e
  e.message
end

puts "version=#{SpinTotp::VERSION}"

# RFC 4648 Base32 vectors (unpadded encode, padded/unpadded/spaced/lowercase decode)
puts "b32_empty=#{SpinTotp::Base32.encode("")}"
puts "b32_f=#{SpinTotp::Base32.encode("f")}"
puts "b32_fo=#{SpinTotp::Base32.encode("fo")}"
puts "b32_foo=#{SpinTotp::Base32.encode("foo")}"
puts "b32_foob=#{SpinTotp::Base32.encode("foob")}"
puts "b32_fooba=#{SpinTotp::Base32.encode("fooba")}"
puts "b32_foobar=#{SpinTotp::Base32.encode("foobar")}"
puts "b32_rfc6238=#{SpinTotp::Base32.encode("12345678901234567890")}"

puts "dec_f=#{SpinTotp::Base32.decode("MY======")}"
puts "dec_f_unpadded=#{SpinTotp::Base32.decode("MY")}"
puts "dec_fo=#{SpinTotp::Base32.decode("MZXQ====")}"
puts "dec_foo=#{SpinTotp::Base32.decode("MZXW6===")}"
puts "dec_foob=#{SpinTotp::Base32.decode("MZXW6YQ=")}"
puts "dec_fooba=#{SpinTotp::Base32.decode("MZXW6YTB")}"
puts "dec_foobar=#{SpinTotp::Base32.decode("MZXW6YTBOI======")}"
puts "dec_spaced_lower=#{SpinTotp::Base32.decode("gezd gnbv gy3t qojq")}"
puts "norm_spaced=#{SpinTotp::Base32.normalize("gezd gnbv")}"
puts "norm_padded=#{SpinTotp::Base32.normalize("mzxw6===")}"

# Bad Base32 refusals
puts "bad_empty=#{refusal { SpinTotp::Base32.decode("") }}"
puts "bad_spaces=#{refusal { SpinTotp::Base32.decode("   ") }}"
puts "bad_pad_only=#{refusal { SpinTotp::Base32.decode("========") }}"
puts "bad_char_0=#{refusal { SpinTotp::Base32.decode("GEZD0NBV") }}"
puts "bad_char_1=#{refusal { SpinTotp::Base32.decode("GEZD1NBV") }}"
puts "bad_char_8=#{refusal { SpinTotp::Base32.decode("GEZD8NBV") }}"
puts "bad_char_9=#{refusal { SpinTotp::Base32.decode("GEZD9NBV") }}"
puts "bad_mid_pad=#{refusal { SpinTotp::Base32.decode("GEZD=NBV") }}"
puts "bad_pad_len=#{refusal { SpinTotp::Base32.decode("MZXW6=") }}"
puts "bad_pad_count=#{refusal { SpinTotp::Base32.decode("MZX=====") }}"
puts "bad_len_1=#{refusal { SpinTotp::Base32.decode("A") }}"
puts "bad_len_3=#{refusal { SpinTotp::Base32.decode("AAA") }}"
puts "bad_len_6=#{refusal { SpinTotp::Base32.decode("AAAAAA") }}"
puts "bad_unicode=#{refusal { SpinTotp::Base32.decode("あいうえ") }}"
puts "bad_nil=#{refusal { SpinTotp::Base32.decode(nil) }}"
