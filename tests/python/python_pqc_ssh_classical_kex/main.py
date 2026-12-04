import asyncssh
import paramiko


async def legacy_asyncssh(host):
    # bearer:expected python_pqc_ssh_classical_kex
    return await asyncssh.connect(host, kex_algs=["ecdh-sha2-nistp256", "diffie-hellman-group14-sha256"])


def legacy_paramiko(sock):
    transport = paramiko.Transport(sock)
    options = transport.get_security_options()
    # bearer:expected python_pqc_ssh_classical_kex
    options.kex = ("curve25519-sha256@libssh.org", "ecdh-sha2-nistp256")
    return transport


async def not_reported(host, configured, sock):
    first = await asyncssh.connect(host)
    second = await asyncssh.connect(host, kex_algs=["mlkem768x25519-sha256", "curve25519-sha256"])
    third = await asyncssh.connect(host, kex_algs=configured)
    transport = paramiko.Transport(sock)
    transport.get_security_options().ciphers = ("aes256-gcm@openssh.com",)
    return first, second, third, transport
