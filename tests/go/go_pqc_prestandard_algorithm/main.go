package pq

import (
	"crypto/mlkem"
	"crypto/rand"

	"github.com/cloudflare/circl/hpke"
	"github.com/cloudflare/circl/kem/frodo/frodo640shake"
	"github.com/cloudflare/circl/kem/hybrid"
	"github.com/cloudflare/circl/kem/kyber/kyber768"
	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"github.com/cloudflare/circl/kem/schemes"
	"github.com/cloudflare/circl/sign/dilithium/mode3"
	"github.com/cloudflare/circl/sign/eddilithium3"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/open-quantum-safe/liboqs-go/oqs"
)

func circlKyber() error {
	// bearer:expected go_pqc_prestandard_algorithm
	publicKey, privateKey, err := kyber768.GenerateKeyPair(rand.Reader)
	if err != nil {
		return err
	}
	// bearer:expected go_pqc_prestandard_algorithm
	scheme := kyber768.Scheme()
	// bearer:expected go_pqc_prestandard_algorithm
	byName := schemes.ByName("Kyber768")
	// bearer:expected go_pqc_prestandard_algorithm
	hybridScheme := hybrid.Kyber768X25519()
	// bearer:expected go_pqc_prestandard_algorithm
	suite := hpke.NewSuite(hpke.KEM_X25519_KYBER768_DRAFT00, hpke.KDF_HKDF_SHA256, hpke.AEAD_AES256GCM)
	// bearer:expected go_pqc_prestandard_algorithm
	frodo := frodo640shake.Scheme()
	use(publicKey, privateKey, scheme, byName, hybridScheme, suite, frodo)
	return nil
}

func circlDilithium(message []byte) {
	// bearer:expected go_pqc_prestandard_algorithm
	pk, sk, _ := mode3.GenerateKey(rand.Reader)
	signature := make([]byte, mode3.SignatureSize)
	// bearer:expected go_pqc_prestandard_algorithm
	mode3.SignTo(sk, message, signature)
	// bearer:expected go_pqc_prestandard_algorithm
	ok := mode3.Verify(pk, message, signature)
	// bearer:expected go_pqc_prestandard_algorithm
	hybridPublic, hybridPrivate, _ := eddilithium3.GenerateKey(rand.Reader)
	use(ok, hybridPublic, hybridPrivate)
}

func liboqs() error {
	kem := oqs.KeyEncapsulation{}
	defer kem.Clean()
	// bearer:expected go_pqc_prestandard_algorithm
	if err := kem.Init("Kyber768", nil); err != nil {
		return err
	}
	signer := oqs.Signature{}
	defer signer.Clean()
	// bearer:expected go_pqc_prestandard_algorithm
	if err := signer.Init("Dilithium3", nil); err != nil {
		return err
	}
	falcon := oqs.Signature{}
	// bearer:expected go_pqc_prestandard_algorithm
	return falcon.Init("Falcon-512", nil)
}

func notReported(name string, db *Database, mode3Enabled bool) {
	// Final standards.
	dk, _ := mlkem.GenerateKey768()
	circlPublic, circlPrivate, _ := mlkem768.GenerateKeyPair(rand.Reader)
	sigPublic, sigPrivate, _ := mldsa65.GenerateKey(rand.Reader)
	standard := schemes.ByName("ML-KEM-768")
	hybridScheme := hybrid.X25519MLKEM768()
	xwing := hpke.NewSuite(hpke.KEM_XWING, hpke.KDF_HKDF_SHA256, hpke.AEAD_AES256GCM)

	kem := oqs.KeyEncapsulation{}
	_ = kem.Init("ML-KEM-768", nil)
	signer := oqs.Signature{}
	_ = signer.Init("ML-DSA-65", nil)

	// The name comes from configuration.
	configured := schemes.ByName(name)
	_ = kem.Init(name, nil)

	// Unrelated functions with similar names.
	_ = db.Init("primary", nil)
	use(dk, circlPublic, circlPrivate, sigPublic, sigPrivate, standard, hybridScheme, xwing, configured, mode3Enabled)
}
