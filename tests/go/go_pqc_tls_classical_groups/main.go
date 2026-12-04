package server

import (
	"crypto/tls"
	"os"
)

func pinned() *tls.Config {
	// bearer:expected go_pqc_tls_classical_groups
	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	}
	return cfg
}

func multiLine() *tls.Config {
	// bearer:expected go_pqc_tls_classical_groups
	return &tls.Config{
		CurvePreferences: []tls.CurveID{
			tls.CurveP384,
			tls.CurveP521,
		},
	}
}

func assigned(cfg *tls.Config) {
	// bearer:expected go_pqc_tls_classical_groups
	cfg.CurvePreferences = []tls.CurveID{tls.CurveP256}
}

func disabledByDebugSetting() {
	// bearer:expected go_pqc_tls_classical_groups
	os.Setenv("GODEBUG", "tlsmlkem=0")
}

func notReported(cfg *tls.Config, configured []tls.CurveID) {
	hybridFirst := &tls.Config{
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	}
	cnsa := &tls.Config{
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.CurveP384},
	}
	defaults := &tls.Config{MinVersion: tls.VersionTLS13}
	fromConfig := &tls.Config{CurvePreferences: configured}
	cfg.CurvePreferences = nil
	cfg.CurvePreferences = configured
	cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256}
	os.Setenv("GODEBUG", "http2debug=1")
	os.Setenv("GODEBUG", "tlssecpmlkem=0")
	use(hybridFirst, cnsa, defaults, fromConfig)
}
