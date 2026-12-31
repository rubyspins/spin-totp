# Changelog

## 0.1.1

- The gem's files have no `# frozen_string_literal: true`: run Ruby with `--enable-frozen-string-literal` to freeze string literals, as Spinel does.

## 0.1.0

First release.

- `SpinTotp.secret` generates random Base32 secrets via `OpenSSL::Random.random_bytes`.
- `SpinTotp.code` and `SpinTotp.verify` implement RFC 6238 TOTP (SHA-1, 6 digits, 30 seconds by default), constant-time comparison, configurable `drift:`, and replay protection by returning the matched time step and accepting `after:`.
- `SpinTotp::TOTP` supports custom `digits:` (6–8), `interval:`, and `digest:` (`SHA1`, `SHA256`, `SHA512`).
- `SpinTotp.uri` builds RFC 3986-encoded `otpauth://totp/` provisioning URIs.
- `SpinTotp::Base32` validates and decodes RFC 4648 Base32, refusing malformed secrets, with `strict_decode` for canonical trailing-bit validation.
