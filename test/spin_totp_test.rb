require "spin_totp"

puts "version=#{SpinTotp::VERSION}"
puts "init_count=#{SpinTotp.init_count}"
puts "ascii=#{SpinTotp.label("ruby")}"
puts "trimmed=#{SpinTotp.label("  spinel  ")}"
puts "unicode=#{SpinTotp.label("ルビー ruby")}"
puts "tags=#{SpinTotp.join_tags(["ruby", "", "  ", "ルビー", nil, "native"])}"
puts "empty_tags=#{SpinTotp.join_tags([])}"

begin
  SpinTotp.label("   ")
  puts "blank_error=missed"
rescue ArgumentError => e
  puts "blank_error=#{e.message}"
end

begin
  SpinTotp.label(nil)
  puts "nil_error=missed"
rescue ArgumentError => e
  puts "nil_error=#{e.message}"
end
