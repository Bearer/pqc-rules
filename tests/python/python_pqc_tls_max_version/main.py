import ssl

import urllib3
from OpenSSL import SSL
from requests.adapters import HTTPAdapter


def pinned_context():
    # bearer:expected python_pqc_tls_max_version
    return ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)


def capped_context():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # bearer:expected python_pqc_tls_max_version
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    return context


def no_tls13_context():
    context = ssl.create_default_context()
    # bearer:expected python_pqc_tls_max_version
    context.options |= ssl.OP_NO_TLSv1_3
    return context


class LegacyAdapter(HTTPAdapter):
    def init_poolmanager(self, *args, **kwargs):
        # bearer:expected python_pqc_tls_max_version
        kwargs["ssl_version"] = ssl.PROTOCOL_TLSv1_1
        return super().init_poolmanager(*args, **kwargs)


def pool():
    # bearer:expected python_pqc_tls_max_version
    return urllib3.PoolManager(ssl_maximum_version=ssl.TLSVersion.TLSv1_2)


def pyopenssl_context():
    # bearer:expected python_pqc_tls_max_version
    return SSL.Context(SSL.TLSv1_2_METHOD)


def not_reported(configured):
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = configured
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.options |= ssl.OP_NO_TLSv1_1
    modern = SSL.Context(SSL.TLS_METHOD)
    return context, client, modern, urllib3.PoolManager(ssl_minimum_version=ssl.TLSVersion.TLSv1_2)
