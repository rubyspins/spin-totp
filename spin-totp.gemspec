require_relative "lib/spin_totp/version"

Gem::Specification.new do |spec|
  spec.name = "spin-totp"
  spec.version = SpinTotp::VERSION
  spec.authors = ["Ruby Spins contributors"]
  spec.summary = "Two-factor TOTP codes (RFC 6238) on CRuby and Spinel"
  spec.description = "Generate secrets, verify RFC 6238 TOTP codes in constant time with replay protection, " \
                     "and build otpauth:// provisioning URIs. No runtime dependencies beyond OpenSSL. " \
                     "Runs on CRuby and compiles natively with Spinel."
  spec.license = "MIT"
  spec.homepage = "https://github.com/rubyspins/spin-totp"
  spec.metadata = {
    "changelog_uri" => "https://github.com/rubyspins/spin-totp/blob/main/CHANGELOG.md",
    "source_code_uri" => "https://github.com/rubyspins/spin-totp",
    "rubygems_mfa_required" => "true"
  }
  spec.required_ruby_version = ">= 3.4"

  # Explicit file list works before the first git commit and ships both require spellings.
  spec.files = [
    "CHANGELOG.md",
    "LICENSE",
    "README.md",
    "spin.toml",
    "spin-totp.rb",
    "spin_totp.rb",
    *Dir.glob("lib/**/*.rb", base: __dir__).sort,
    *Dir.glob("sig/**/*.rbs", base: __dir__).sort
  ].uniq
  spec.require_paths = ["lib"]
  # rbs -I sig validate checks the signatures in sig/ (bin/verify runs it).
  spec.add_development_dependency "rbs", ">= 3.4", "< 5"
end
