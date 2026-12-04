require 'openssl'

def legacy_names
  # bearer:expected ruby_pqc_prestandard_algorithm
  first = OpenSSL::PKey.generate_key('kyber768')
  # bearer:expected ruby_pqc_prestandard_algorithm
  second = OpenSSL::PKey.generate_key('dilithium3')
  # bearer:expected ruby_pqc_prestandard_algorithm
  third = OpenSSL::PKey.generate_key('p256_kyber768')
  # bearer:expected ruby_pqc_prestandard_algorithm
  fourth = OpenSSL::PKey.generate_key('falcon512')
  [first, second, third, fourth]
end

def not_reported(configured)
  first = OpenSSL::PKey.generate_key('ML-KEM-768')
  second = OpenSSL::PKey.generate_key('ML-DSA-65')
  third = OpenSSL::PKey.generate_key('SLH-DSA-SHA2-128s')
  fourth = OpenSSL::PKey.generate_key(configured)
  [first, second, third, fourth]
end
