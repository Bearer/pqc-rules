require 'net/ssh'

def legacy(host, user)
  # bearer:expected ruby_pqc_ssh_classical_kex
  Net::SSH.start(host, user, kex: ['ecdh-sha2-nistp256', 'diffie-hellman-group14-sha256'])
end

# bearer:expected ruby_pqc_ssh_classical_kex
SSH_OPTIONS = { kex: %w[curve25519-sha256 ecdh-sha2-nistp384], keepalive: true }.freeze

def not_reported(host, user, configured)
  Net::SSH.start(host, user)
  Net::SSH.start(host, user, kex: ['mlkem768x25519-sha256', 'curve25519-sha256'])
  Net::SSH.start(host, user, kex: configured)
  Net::SSH.start(host, user, encryption: ['aes256-gcm@openssh.com'])
end
