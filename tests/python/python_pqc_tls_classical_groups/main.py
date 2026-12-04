import ssl


def pinned_curve():
    context = ssl.create_default_context()
    # bearer:expected python_pqc_tls_classical_groups
    context.set_ecdh_curve("prime256v1")
    return context


def pinned_groups():
    context = ssl.create_default_context()
    # bearer:expected python_pqc_tls_classical_groups
    context.set_groups("X25519:P-256:P-384")
    return context


def not_reported(configured):
    context = ssl.create_default_context()
    context.set_groups("X25519MLKEM768:X25519")
    context.set_groups(configured)
    context.set_ciphers("ECDHE+AESGCM")
    return context
