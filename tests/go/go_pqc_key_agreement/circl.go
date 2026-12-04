package exchange

import (
	"github.com/cloudflare/circl/dh/x25519"
	"github.com/cloudflare/circl/hpke"
)

func circl(secret, peer *x25519.Key) {
	var shared x25519.Key
	// bearer:expected go_pqc_key_agreement
	ok := x25519.Shared(&shared, secret, peer)

	// bearer:expected go_pqc_key_agreement
	suite := hpke.NewSuite(hpke.KEM_X25519_HKDF_SHA256, hpke.KDF_HKDF_SHA256, hpke.AEAD_AES256GCM)
	use(ok, suite)
}

func circlNotReported() {
	// X-Wing combines X25519 with ML-KEM-768.
	suite := hpke.NewSuite(hpke.KEM_XWING, hpke.KDF_HKDF_SHA256, hpke.AEAD_AES256GCM)
	use(suite)
}
