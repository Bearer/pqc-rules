require 'openssl'
require 'ed25519'
require 'rbnacl'

def openssl_keys
  # bearer:expected ruby_pqc_key_generation
  first = OpenSSL::PKey::RSA.new(3072)
  # bearer:expected ruby_pqc_key_generation
  second = OpenSSL::PKey::RSA.generate(2048)
  # bearer:expected ruby_pqc_key_generation
  third = OpenSSL::PKey::EC.generate('prime256v1')
  # bearer:expected ruby_pqc_key_generation
  fourth = OpenSSL::PKey::EC.new('secp384r1')
  # bearer:expected ruby_pqc_key_generation
  fifth = OpenSSL::PKey::DH.new(2048)
  # bearer:expected ruby_pqc_key_generation
  sixth = OpenSSL::PKey.generate_key('RSA', rsa_keygen_bits: 4096)
  # bearer:expected ruby_pqc_key_generation
  seventh = OpenSSL::PKey.generate_key('ED25519')
  [first, second, third, fourth, fifth, sixth, seventh]
end

def gems
  # bearer:expected ruby_pqc_key_generation
  first = Ed25519::SigningKey.generate
  # bearer:expected ruby_pqc_key_generation
  second = RbNaCl::PrivateKey.generate
  # bearer:expected ruby_pqc_key_generation
  third = RbNaCl::SigningKey.generate
  [first, second, third]
end

def not_reported(pem, configured, report)
  loaded = OpenSSL::PKey::RSA.new(pem)
  from_file = OpenSSL::PKey::RSA.new(File.read('config/keys/app.pem'))
  generic = OpenSSL::PKey.read(pem)
  kem_key = OpenSSL::PKey.generate_key('ML-KEM-768')
  signing_key = OpenSSL::PKey.generate_key('ML-DSA-65')
  chosen = OpenSSL::PKey.generate_key(configured)
  random = OpenSSL::Random.random_bytes(32)
  document = Report.generate(report)
  [loaded, from_file, generic, kem_key, signing_key, chosen, random, document]
end
