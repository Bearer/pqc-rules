require 'openssl'
require 'rbnacl'
require 'x25519'

def ecdh_secret(peer_public_point)
  # bearer:expected ruby_pqc_key_generation
  ec = OpenSSL::PKey::EC.generate('prime256v1')
  # bearer:expected ruby_pqc_key_agreement
  ec.dh_compute_key(peer_public_point)
end

def finite_field(dh, peer_public)
  # bearer:expected ruby_pqc_key_agreement
  dh.compute_key(peer_public)
end

def modern_api(peer_key)
  # bearer:expected ruby_pqc_key_generation
  key = OpenSSL::PKey.generate_key('X25519')
  # bearer:expected ruby_pqc_key_agreement
  key.derive(peer_key)
end

def gems(my_private, their_public, scalar)
  # bearer:expected ruby_pqc_key_agreement
  box = RbNaCl::Box.new(their_public, my_private)
  # bearer:expected ruby_pqc_key_agreement
  shared = scalar.diffie_hellman(their_public)
  [box, shared]
end

def not_reported(password, salt, deck, secret_key)
  derived = OpenSSL::KDF.pbkdf2_hmac(password, salt: salt, iterations: 600_000, length: 32, hash: 'sha256')
  child = deck.derive(password)
  kem_key = OpenSSL::PKey.generate_key('ML-KEM-768')
  secret_box = RbNaCl::SecretBox.new(secret_key)
  [derived, child, kem_key, secret_box]
end
