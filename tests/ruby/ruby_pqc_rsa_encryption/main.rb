require 'openssl'

def wrap(recipient_key, content_key)
  # bearer:expected ruby_pqc_rsa_encryption
  recipient_key.public_encrypt(content_key, OpenSSL::PKey::RSA::PKCS1_OAEP_PADDING)
end

def unwrap(private_key, wrapped)
  # bearer:expected ruby_pqc_rsa_encryption
  private_key.private_decrypt(wrapped, OpenSSL::PKey::RSA::PKCS1_OAEP_PADDING)
end

def not_reported(key, iv, data, vault)
  cipher = OpenSSL::Cipher.new('aes-256-gcm').encrypt
  cipher.key = key
  cipher.iv = iv
  sealed = cipher.update(data) + cipher.final
  stored = vault.encrypt(data)
  [sealed, stored]
end
