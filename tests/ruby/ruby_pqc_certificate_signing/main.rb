require 'openssl'

def issue(key, ca_key, subject)
  certificate = OpenSSL::X509::Certificate.new
  certificate.subject = subject
  certificate.public_key = key.public_key
  certificate.not_after = Time.now + (10 * 365 * 24 * 60 * 60)
  # bearer:expected ruby_pqc_certificate_signing
  certificate.sign(ca_key, OpenSSL::Digest.new('SHA256'))
  certificate
end

def request(key, subject)
  csr = OpenSSL::X509::Request.new
  csr.subject = subject
  csr.public_key = key.public_key
  # bearer:expected ruby_pqc_certificate_signing
  csr.sign(key, OpenSSL::Digest::SHA256.new)
end

def not_reported(certificate, mldsa_key, pem, request, payload, key)
  certificate.sign(mldsa_key, nil)
  loaded = OpenSSL::X509::Certificate.new(pem)
  signed = request.sign(payload, key)
  [loaded, signed]
end
