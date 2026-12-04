require 'openssl'

def classical_curves
  context = OpenSSL::SSL::SSLContext.new
  # bearer:expected ruby_pqc_tls_classical_groups
  context.ecdh_curves = 'prime256v1:secp384r1'
  context
end

def classical_groups
  context = OpenSSL::SSL::SSLContext.new
  # bearer:expected ruby_pqc_tls_classical_groups
  context.groups = 'X25519:P-256'
  context
end

def not_reported(user, configured)
  context = OpenSSL::SSL::SSLContext.new
  context.groups = 'X25519MLKEM768:X25519'
  context.ecdh_curves = configured
  user.groups = 'admins'
  context
end
