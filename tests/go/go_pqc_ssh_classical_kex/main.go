package remote

import (
	"golang.org/x/crypto/ssh"
)

func dial(addr, user string, auth []ssh.AuthMethod, hostKeyCallback ssh.HostKeyCallback) (*ssh.Client, error) {
	config := &ssh.ClientConfig{
		User: user,
		// bearer:expected go_pqc_ssh_classical_kex
		Config: ssh.Config{
			KeyExchanges: []string{"curve25519-sha256", "ecdh-sha2-nistp256"},
		},
		Auth:            auth,
		HostKeyCallback: hostKeyCallback,
	}
	return ssh.Dial("tcp", addr, config)
}

func serverConfig() *ssh.ServerConfig {
	// bearer:expected go_pqc_ssh_classical_kex
	base := ssh.Config{KeyExchanges: []string{ssh.KeyExchangeECDHP256, ssh.KeyExchangeDH14SHA256}}
	return &ssh.ServerConfig{Config: base}
}

func assigned(config *ssh.ClientConfig, server *ssh.ServerConfig) {
	// bearer:expected go_pqc_ssh_classical_kex
	config.KeyExchanges = []string{"diffie-hellman-group14-sha256", "diffie-hellman-group16-sha512"}
	// bearer:expected go_pqc_ssh_classical_kex
	server.Config.KeyExchanges = []string{ssh.KeyExchangeCurve25519, ssh.InsecureKeyExchangeDH14SHA1}
}

func notReported(config *ssh.ClientConfig, user string, auth []ssh.AuthMethod, configured []string, peer *Peer) {
	// A hybrid algorithm is listed.
	hybridFirst := ssh.Config{
		KeyExchanges: []string{"mlkem768x25519-sha256", "curve25519-sha256"},
	}
	byConstant := ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519, ssh.KeyExchangeCurve25519}}
	config.KeyExchanges = []string{"sntrup761x25519-sha512", "curve25519-sha256"}

	// Library defaults.
	defaults := &ssh.ClientConfig{User: user, Auth: auth}

	// The list comes from configuration.
	fromSettings := ssh.Config{KeyExchanges: configured}
	config.KeyExchanges = configured

	// Other settings and unrelated fields.
	ciphers := ssh.Config{Ciphers: []string{"aes256-gcm@openssh.com"}}
	peer.KeyExchanges = 3
	use(hybridFirst, byConstant, defaults, fromSettings, ciphers)
}
