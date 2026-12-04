require 'net/http'
require 'openssl'
require 'faraday'

def capped_http(uri)
  http = Net::HTTP.new(uri.host, uri.port)
  http.use_ssl = true
  # bearer:expected ruby_pqc_tls_max_version
  http.max_version = OpenSSL::SSL::TLS1_2_VERSION
  http
end

def pinned_context
  context = OpenSSL::SSL::SSLContext.new
  # bearer:expected ruby_pqc_tls_max_version
  context.ssl_version = :TLSv1_2
  context
end

def symbol_form(context)
  # bearer:expected ruby_pqc_tls_max_version
  context.max_version = :TLS1_1
end

def faraday_client(url)
  # bearer:expected ruby_pqc_tls_max_version
  Faraday.new(url, ssl: { max_version: :TLS1_2 })
end

def keyword_form(uri)
  # bearer:expected ruby_pqc_tls_max_version
  Net::HTTP.start(uri.host, uri.port, use_ssl: true, ssl_version: :TLSv1_2)
end

def not_reported(uri, configured)
  http = Net::HTTP.new(uri.host, uri.port)
  http.min_version = OpenSSL::SSL::TLS1_2_VERSION
  http.max_version = OpenSSL::SSL::TLS1_3_VERSION
  http.max_version = configured
  context = OpenSSL::SSL::SSLContext.new
  context.min_version = :TLS1_2
  Faraday.new(uri.to_s, ssl: { min_version: :TLS1_2 })
  release = { max_version: '2.1', label: 'TLS1_2 rollout' }
  [http, context, release]
end
