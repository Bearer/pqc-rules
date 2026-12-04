require 'aws-sdk-kms'
require 'google/cloud/kms'

def aws(kms, key_id, message, settings)
  # bearer:expected ruby_pqc_kms_algorithm
  kms.create_key(key_spec: 'RSA_2048', key_usage: 'SIGN_VERIFY')
  # bearer:expected ruby_pqc_kms_algorithm
  kms.sign(key_id: key_id, message: message, signing_algorithm: 'ECDSA_SHA_256')
  # bearer:expected ruby_pqc_kms_algorithm
  params = { key_id: key_id, plaintext: message, encryption_algorithm: 'RSAES_OAEP_SHA_256' }
  kms.create_key(key_spec: 'SYMMETRIC_DEFAULT')
  kms.create_key(key_spec: 'ML_DSA_65', key_usage: 'SIGN_VERIFY')
  kms.create_key(key_spec: settings.key_spec, key_usage: 'SIGN_VERIFY')
  params
end

def google
  # bearer:expected ruby_pqc_kms_algorithm
  template = { algorithm: :RSA_SIGN_PSS_2048_SHA256 }
  symmetric = { algorithm: :GOOGLE_SYMMETRIC_ENCRYPTION }
  [template, symmetric]
end
