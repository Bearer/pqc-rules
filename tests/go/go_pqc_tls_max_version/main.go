package server

import (
	"crypto/tls"
	"net/http"
)

func pinned() *tls.Config {
	// bearer:expected go_pqc_tls_max_version
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS12,
	}
	return cfg
}

func client() *http.Client {
	transport := &http.Transport{
		// bearer:expected go_pqc_tls_max_version
		TLSClientConfig: &tls.Config{MaxVersion: tls.VersionTLS11},
	}
	return &http.Client{Transport: transport}
}

func assigned(cfg *tls.Config, srv *http.Server) {
	// bearer:expected go_pqc_tls_max_version
	cfg.MaxVersion = tls.VersionTLS12
	// bearer:expected go_pqc_tls_max_version
	srv.TLSConfig.MaxVersion = tls.VersionTLS10
	// bearer:expected go_pqc_tls_max_version
	cfg.MaxVersion = 0x0303
	// bearer:expected go_pqc_tls_max_version
	old := tls.Config{MaxVersion: tls.VersionSSL30}
	use(old)
}

func notReported(cfg *tls.Config, settings Settings, pool *Pool) {
	modern := &tls.Config{MinVersion: tls.VersionTLS12}
	strict := &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS13,
	}
	cfg.MinVersion = tls.VersionTLS12
	cfg.MaxVersion = tls.VersionTLS13
	cfg.MaxVersion = settings.MaxTLSVersion
	pool.MaxVersion = 12
	limits := Limits{MaxVersion: 3}
	use(modern, strict, limits)
}
