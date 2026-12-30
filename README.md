# SpinTotp

Two-factor TOTP codes (RFC 6238) on CRuby and native [Spinel](https://github.com/rubyspins/spinel) binaries, with no runtime dependencies beyond OpenSSL.

```ruby
# Gemfile: gem "spin-totp"
require "spin_totp"

secret = SpinTotp.secret
uri = SpinTotp.uri(secret, account: "alice@example.com", issuer: "MyApp")
# => "otpauth://totp/MyApp:alice%40example.com?secret=...&issuer=MyApp"
# Draw `uri` as a QR code with spinel-rqrcode.

code = SpinTotp.code(secret)
step = SpinTotp.verify(secret, code) # => matched Integer time step, or nil
```

## Prevent code reuse

`SpinTotp.verify` returns the matched time step instead of `true`. Store it, and pass it back as `after:` to refuse a code that was already used.

Two requests can arrive with the same code at the same moment, so save the step only if it is newer, in one database update. With [Spinoff](https://github.com/rubyspins/spinoff), and a `totp_last_step` column that starts at 0:

```ruby
step = SpinTotp.verify(user.totp_secret, params["code"].to_s.delete(" "), after: user.totp_last_step)

if step && db[:users].where(id: user.id, totp_last_step: ...step).update(totp_last_step: step) == 1
  # signed in
end
```

Codes must be exactly the digits, so remove the space that many apps show in the middle. `drift:` is how many 30-second steps before and after now are accepted (1 by default).

## Custom parameters

The top-level methods use the RFC 6238 / authenticator default: SHA-1, 6 digits, 30 seconds. For other settings (`digits:` 6–8, positive `interval:`, `digest:` `"SHA1"`, `"SHA256"`, or `"SHA512"`), keep a `SpinTotp::TOTP` instance in a constant:

```ruby
TOTP_256 = SpinTotp::TOTP.new(digits: 8, interval: 30, digest: "SHA256")
TOTP_256.code(secret, at: Time.now)
TOTP_256.verify(secret, code, drift: 1, after: last_step)
TOTP_256.uri(secret, account: "alice@example.com", issuer: "MyApp")
```

## Security

- **Rate-limit verification attempts.** A 6-digit code has only 1,000,000 possibilities. In a [Spin Road](https://github.com/rubyspins/spin-road) app, pair `SpinTotp.verify` with `road/rate_limit`:

  ```ruby
  require "road/rate_limit"

  post "/login/totp" do
    rate_limit "totp", to: 5, within: 300, by: pending_user.id
    # verify and save the step as above
  end
  ```

- **Keep secrets out of logs.** Never log a TOTP secret or its `otpauth://` URI (which contains the raw secret), and exclude them from request logs, exception reporters, and client-side analytics.
- **Constant-time comparison & strict Base32.** Codes are compared across the full drift window in constant time. Invalid Base32 secrets raise `ArgumentError`.

## Scope

In 0.1.0: secret generation, RFC 6238 TOTP code generation and replay-safe verification, and `otpauth://totp/` provisioning URIs.

Left out: recovery codes, WebAuthn, counter-based codes (HOTP), and UI pages. QR rendering is left to `spinel-rqrcode`.

## Verify

```sh
bundle install
./bin/verify --index
./bin/lint
./bin/strict
```

## License

MIT — see [LICENSE](LICENSE).
