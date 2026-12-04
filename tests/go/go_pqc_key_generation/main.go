package keys

import (
	"crypto/dsa"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"

	"github.com/cloudflare/circl/dh/x25519"
	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"github.com/cloudflare/circl/sign/ed448"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	eciesgo "github.com/ecies/go/v2"
	"golang.org/x/crypto/nacl/box"
	"golang.org/x/crypto/nacl/sign"
)

func standardLibrary(seed []byte) error {
	// bearer:expected go_pqc_key_generation
	privateKey, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return err
	}
	// bearer:expected go_pqc_key_generation
	legacy, _ := rsa.GenerateMultiPrimeKey(rand.Reader, 3, 4096)
	// bearer:expected go_pqc_key_generation
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	// bearer:expected go_pqc_key_generation
	pub, edKey, _ := ed25519.GenerateKey(rand.Reader)
	// bearer:expected go_pqc_key_generation
	fromSeed := ed25519.NewKeyFromSeed(seed)
	// bearer:expected go_pqc_key_generation
	d, x, y, _ := elliptic.GenerateKey(elliptic.P384(), rand.Reader)

	var dsaKey dsa.PrivateKey
	// bearer:expected go_pqc_key_generation
	if err := dsa.GenerateParameters(&dsaKey.Parameters, rand.Reader, dsa.L2048N256); err != nil {
		return err
	}
	// bearer:expected go_pqc_key_generation
	if err := dsa.GenerateKey(&dsaKey, rand.Reader); err != nil {
		return err
	}
	store(privateKey, legacy, ecKey, pub, edKey, fromSeed, d, x, y)
	return nil
}

func keyExchangeKeys() {
	// bearer:expected go_pqc_key_generation
	chained, _ := ecdh.P256().GenerateKey(rand.Reader)

	curve := ecdh.X25519()
	// bearer:expected go_pqc_key_generation
	viaVariable, _ := curve.GenerateKey(rand.Reader)
	store(chained, viaVariable)
}

func thirdParty() {
	// bearer:expected go_pqc_key_generation
	boxPublic, boxPrivate, _ := box.GenerateKey(rand.Reader)
	// bearer:expected go_pqc_key_generation
	signPublic, signPrivate, _ := sign.GenerateKey(rand.Reader)
	// bearer:expected go_pqc_key_generation
	edPublic, edPrivate, _ := ed448.GenerateKey(rand.Reader)

	var public, secret x25519.Key
	_, _ = rand.Read(secret[:])
	// bearer:expected go_pqc_key_generation
	x25519.KeyGen(&public, &secret)

	// bearer:expected go_pqc_key_generation
	walletKey, _ := secp256k1.GeneratePrivateKey()
	// bearer:expected go_pqc_key_generation
	eciesKey, _ := eciesgo.GenerateKey()
	store(boxPublic, boxPrivate, signPublic, signPrivate, edPublic, edPrivate, walletKey, eciesKey)
}

func callerChoosesCurve(curve ecdh.Curve) (*ecdh.PrivateKey, error) {
	// The curve type is not visible here, so this call is not matched.
	return curve.GenerateKey(rand.Reader)
}

func notReported(session *Session, cache *Cache) {
	// Post-quantum keys.
	kemKey, _ := mlkem.GenerateKey768()
	signKey, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	circlPublic, circlPrivate, _ := mlkem768.GenerateKeyPair(rand.Reader)

	// Symmetric key material.
	aesKey := make([]byte, 32)
	_, _ = rand.Read(aesKey)

	// Unrelated functions with similar names.
	sessionKey := session.GenerateKey(rand.Reader)
	cacheKey := cache.GenerateKey("user", 42)
	apiKey := GenerateKey()
	store(kemKey, signKey, circlPublic, circlPrivate, aesKey, sessionKey, cacheKey, apiKey)
}
