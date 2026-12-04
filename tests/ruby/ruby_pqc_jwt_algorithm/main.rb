require 'jwt'
require 'json/jwt'

def issue(payload, private_key)
  # bearer:expected ruby_pqc_jwt_algorithm
  JWT.encode(payload, private_key, 'RS256')
end

def check(token, public_key)
  # bearer:expected ruby_pqc_jwt_algorithm
  JWT.decode(token, public_key, true, { algorithm: 'RS256' })
end

def check_many(token, public_key)
  # bearer:expected ruby_pqc_jwt_algorithm
  JWT.decode(token, public_key, true, algorithms: ['ES256', 'ES384'])
end

def check_keyword(token, public_key)
  # bearer:expected ruby_pqc_jwt_algorithm
  JWT.decode(token, public_key, true, algorithm: 'PS256', verify_iat: true)
end

def json_jwt(claims, private_key)
  # bearer:expected ruby_pqc_jwt_algorithm
  JSON::JWT.new(claims).sign(private_key, :RS256)
end

Devise.setup do |config|
  config.jwt do |jwt|
    # bearer:expected ruby_pqc_jwt_algorithm
    jwt.algorithm = 'RS512'
  end
end

def encrypted(payload, recipient_key, shared_key)
  # bearer:expected ruby_pqc_jwt_algorithm
  first = JWE.encrypt(payload, recipient_key, alg: 'RSA-OAEP', enc: 'A256GCM')
  second = JWE.encrypt(payload, shared_key, alg: 'dir', enc: 'A256GCM')
  [first, second]
end

def not_reported(payload, secret, token, settings, sorter)
  first = JWT.encode(payload, secret, 'HS256')
  second = JWT.decode(token, secret, true, { algorithm: 'HS256' })
  third = JWT.decode(token, secret, true, algorithms: ['HS256', 'HS512'])
  fourth = JWT.encode(payload, secret, settings.signing_algorithm)
  fifth = JWT.decode(token, secret, true, algorithms: settings.accepted_algorithms)
  sorter.algorithm = 'quicksort'
  [first, second, third, fourth, fifth]
end
