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
puts "bad_upcase_long_s=#{refusal { SpinTotp::Base32.decode("ſſſſſſſſ") }}"
puts "bad_upcase_ligature=#{refusal { SpinTotp::Base32.decode("ﬀﬀﬀﬀ") }}"
puts "bad_utf8=#{refusal { SpinTotp::Base32.decode("AAAA\xFFAAA") }}"
puts "bad_nil=#{refusal { SpinTotp::Base32.decode(nil) }}"
puts "strict_ok=#{SpinTotp::Base32.strict_decode("MY")}"
puts "nonstrict_trailing=#{SpinTotp::Base32.decode("MZ")}"
puts "strict_trailing_2=#{refusal { SpinTotp::Base32.strict_decode("MZ") }}"
puts "strict_trailing_1=#{refusal { SpinTotp::Base32.strict_decode("MZXW7===") }}"

# RFC 6238 Appendix B test vectors (SHA1, SHA256, SHA512, 8 digits, 30s)
rfc_sha1_secret = SpinTotp::Base32.encode("12345678901234567890")
rfc_sha256_secret = SpinTotp::Base32.encode("12345678901234567890123456789012")
rfc_sha512_secret = SpinTotp::Base32.encode("1234567890123456789012345678901234567890123456789012345678901234")
totp_sha1_8 = SpinTotp::TOTP.new(digits: 8, digest: "SHA1")
totp_sha256_8 = SpinTotp::TOTP.new(digits: 8, digest: "SHA256")
totp_sha512_8 = SpinTotp::TOTP.new(digits: 8, digest: "SHA512")

[59, 1_111_111_109, 1_111_111_111, 1_234_567_890, 2_000_000_000, 20_000_000_000].each do |ts|
  puts "rfc_sha1_8_#{ts}=#{totp_sha1_8.code(rfc_sha1_secret, at: ts)}"
  puts "rfc_sha256_8_#{ts}=#{totp_sha256_8.code(rfc_sha256_secret, at: ts)}"
  puts "rfc_sha512_8_#{ts}=#{totp_sha512_8.code(rfc_sha512_secret, at: ts)}"
end

# Default 6-digit SHA-1 codes (including Time input and leading zeros)
puts "default_59=#{SpinTotp.code(rfc_sha1_secret, at: 59)}"
puts "default_time=#{SpinTotp.code(rfc_sha1_secret, at: Time.at(1_234_567_890))}"
puts "default_20000000000=#{SpinTotp.code(rfc_sha1_secret, at: 20_000_000_000)}"

# Secret generation properties (deterministic assertions)
s1 = SpinTotp.secret
s2 = SpinTotp.secret
s32 = SpinTotp.secret(32)
puts "secret_default_len=#{s1.bytesize}"
puts "secret_default_bytes=#{SpinTotp::Base32.decode(s1).bytesize}"
puts "secret_32_bytes=#{SpinTotp::Base32.decode(s32).bytesize}"
puts "secret_distinct=#{s1 != s2}"
puts "secret_roundtrip=#{SpinTotp.verify(s1, SpinTotp.code(s1, at: 1_700_000_000), at: 1_700_000_000)}"

# Verification, drift, step 0, and replay protection (after:)
code_step_0 = SpinTotp.code(rfc_sha1_secret, at: 0)
code_step_1 = SpinTotp.code(rfc_sha1_secret, at: 30)
code_step_2 = SpinTotp.code(rfc_sha1_secret, at: 60)
code_step_3 = SpinTotp.code(rfc_sha1_secret, at: 90)
code_step_4 = SpinTotp.code(rfc_sha1_secret, at: 120)

puts "verify_step0=#{SpinTotp.verify(rfc_sha1_secret, code_step_0, at: 0).inspect}"
puts "verify_step0_replay=#{SpinTotp.verify(rfc_sha1_secret, code_step_0, at: 0, after: 0).inspect}"
puts "verify_step1_after0=#{SpinTotp.verify(rfc_sha1_secret, code_step_1, at: 30, after: 0).inspect}"

puts "verify_exact=#{SpinTotp.verify(rfc_sha1_secret, code_step_2, at: 60, drift: 0).inspect}"
puts "verify_drift0_prev=#{SpinTotp.verify(rfc_sha1_secret, code_step_1, at: 60, drift: 0).inspect}"
puts "verify_drift0_next=#{SpinTotp.verify(rfc_sha1_secret, code_step_3, at: 60, drift: 0).inspect}"
puts "verify_drift1_prev=#{SpinTotp.verify(rfc_sha1_secret, code_step_1, at: 60, drift: 1).inspect}"
puts "verify_drift1_next=#{SpinTotp.verify(rfc_sha1_secret, code_step_3, at: 60, drift: 1).inspect}"
puts "verify_drift1_far=#{SpinTotp.verify(rfc_sha1_secret, code_step_4, at: 60, drift: 1).inspect}"
puts "verify_drift2_far=#{SpinTotp.verify(rfc_sha1_secret, code_step_4, at: 60, drift: 2).inspect}"

puts "verify_replay_same=#{SpinTotp.verify(rfc_sha1_secret, code_step_2, at: 60, after: 2).inspect}"
puts "verify_replay_older=#{SpinTotp.verify(rfc_sha1_secret, code_step_1, at: 60, after: 2).inspect}"
puts "verify_after_newer=#{SpinTotp.verify(rfc_sha1_secret, code_step_3, at: 60, after: 2).inspect}"

puts "verify_wrong=#{SpinTotp.verify(rfc_sha1_secret, "000000", at: 60).inspect}"
puts "verify_short=#{SpinTotp.verify(rfc_sha1_secret, "12345", at: 60).inspect}"
puts "verify_empty=#{SpinTotp.verify(rfc_sha1_secret, "", at: 60).inspect}"
puts "verify_nil_code=#{SpinTotp.verify(rfc_sha1_secret, nil, at: 60).inspect}"
puts "verify_int_code=#{SpinTotp.verify(rfc_sha1_secret, 123_456, at: 60).inspect}"

# Validation errors
puts "err_secret_short=#{refusal { SpinTotp.secret(15) }}"
puts "err_secret_nil=#{refusal { SpinTotp.secret(nil) }}"
puts "err_encode_nil=#{refusal { SpinTotp::Base32.encode(nil) }}"
puts "err_digits=#{refusal { SpinTotp::TOTP.new(digits: 5) }}"
puts "err_digits_high=#{refusal { SpinTotp::TOTP.new(digits: 9) }}"
puts "err_digits_nil=#{refusal { SpinTotp::TOTP.new(digits: nil) }}"
puts "err_interval=#{refusal { SpinTotp::TOTP.new(interval: 0) }}"
puts "err_interval_nil=#{refusal { SpinTotp::TOTP.new(interval: nil) }}"
puts "err_digest=#{refusal { SpinTotp::TOTP.new(digest: "MD5") }}"
puts "err_digest_nil=#{refusal { SpinTotp::TOTP.new(digest: nil) }}"
puts "err_negative_at=#{refusal { SpinTotp.code(rfc_sha1_secret, at: -1) }}"
puts "err_at_nil=#{refusal { SpinTotp.code(rfc_sha1_secret, at: nil) }}"
puts "err_at_str=#{refusal { SpinTotp.code(rfc_sha1_secret, at: "60") }}"
puts "err_drift=#{refusal { SpinTotp.verify(rfc_sha1_secret, code_step_2, at: 60, drift: -1) }}"
puts "err_drift_nil=#{refusal { SpinTotp.verify(rfc_sha1_secret, code_step_2, at: 60, drift: nil) }}"
puts "err_bad_secret_verify=#{refusal { SpinTotp.verify("NOT-BASE32!", "000000", at: 60) }}"

# Provisioning URIs (otpauth://totp/...)
puts "uri_basic=#{SpinTotp.uri(rfc_sha1_secret, account: "alice@example.com", issuer: "Ruby Spins")}"
puts "uri_no_issuer=#{SpinTotp.uri(rfc_sha1_secret, account: "alice@example.com")}"
puts "uri_normalized=#{SpinTotp.uri("gezd gnbv gy3t====", account: "alice+tag@example.com", issuer: "A&B")}"
puts "uri_unicode=#{SpinTotp.uri(rfc_sha1_secret, account: "花子@example.jp", issuer: "ルビー")}"
custom_totp = SpinTotp::TOTP.new(digits: 8, interval: 60, digest: "SHA256")
puts "uri_custom=#{custom_totp.uri(rfc_sha1_secret, account: "alice@example.com", issuer: "MyApp")}"

puts "err_uri_secret=#{refusal { SpinTotp.uri("BAD0!", account: "alice@example.com") }}"
puts "err_uri_account_nil=#{refusal { SpinTotp.uri(rfc_sha1_secret, account: nil) }}"
puts "err_uri_account_blank=#{refusal { SpinTotp.uri(rfc_sha1_secret, account: "   ") }}"
puts "err_uri_account_colon=#{refusal { SpinTotp.uri(rfc_sha1_secret, account: "a:b") }}"
puts "err_uri_account_utf8=#{refusal { SpinTotp.uri(rfc_sha1_secret, account: "a\xFFb") }}"
puts "err_uri_issuer_blank=#{refusal { SpinTotp.uri(rfc_sha1_secret, account: "alice", issuer: " ") }}"
puts "err_uri_issuer_colon=#{refusal { SpinTotp.uri(rfc_sha1_secret, account: "alice", issuer: "My:App") }}"
