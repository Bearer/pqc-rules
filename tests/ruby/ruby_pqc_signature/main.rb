require 'openssl'
require 'ed25519'

def sign_payload(private_key, payload)
  # bearer:expected ruby_pqc_signature
  private_key.sign(OpenSSL::Digest.new('SHA256'), payload)
end

def variants(private_key, public_key, payload, signature, ec_key, digest)
  # bearer:expected ruby_pqc_signature
  first = private_key.sign('SHA256', payload)
  # bearer:expected ruby_pqc_signature
  second = public_key.verify(OpenSSL::Digest::SHA256.new, signature, payload)
  # bearer:expected ruby_pqc_signature
  third = private_key.sign_pss('SHA256', payload, salt_length: :max, mgf1_hash: 'SHA256')
  # bearer:expected ruby_pqc_signature
  fourth = public_key.verify_pss('SHA256', signature, payload, salt_length: :auto, mgf1_hash: 'SHA256')
  # bearer:expected ruby_pqc_signature
  fifth = ec_key.dsa_sign_asn1(digest)
  # bearer:expected ruby_pqc_signature
  sixth = private_key.private_encrypt(digest)
  [first, second, third, fourth, fifth, sixth]
end

def edwards(payload, seed)
  # bearer:expected ruby_pqc_key_generation
  signing_key = Ed25519::SigningKey.generate
  # bearer:expected ruby_pqc_signature
  first = signing_key.sign(payload)
  loaded = Ed25519::SigningKey.new(seed)
  # bearer:expected ruby_pqc_signature
  second = loaded.sign(payload)
  # bearer:expected ruby_pqc_key_generation
  native = OpenSSL::PKey.generate_key('ED25519')
  # bearer:expected ruby_pqc_signature
  third = native.sign(nil, payload)
  [first, second, third]
end

def not_reported(payload, secret, request, signature)
  pq_key = OpenSSL::PKey.generate_key('ML-DSA-65')
  pq_signature = pq_key.sign(nil, payload)
  valid = pq_key.verify(nil, pq_signature, payload)
  mac = OpenSSL::HMAC.digest('SHA256', secret, payload)
  signed = request.sign(payload)
  checked = request.verify(signature)
  [pq_signature, valid, mac, signed, checked]
end
