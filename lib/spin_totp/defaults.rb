# frozen_string_literal: true
# strict: true

module SpinTotp
  DEFAULT_DIGITS = 6
  DEFAULT_INTERVAL = 30
  DEFAULT_DIGEST = "SHA1"
  DEFAULT_DRIFT = 1
  DEFAULT_SECRET_BYTES = 20
  MIN_SECRET_BYTES = 16
end
