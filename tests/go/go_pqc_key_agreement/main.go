package exchange

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/rand"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/ethereum/go-ethereum/crypto/ecies"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"
	"golang.org/x/crypto/nacl/secretbox"
)

func standardLibrary(peerPublic *ecdh.PublicKey) ([]byte, error) {
	// bearer:expected go_pqc_key_generation
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	// bearer:expected go_pqc_key_agreement
	shared, err := priv.ECDH(peerPublic)
	if err != nil {
		return nil, err
	}
	return shared, nil
}

func legacyCurveMath(priv *ecdsa.PrivateKey, peer *ecdsa.PublicKey, scalar []byte) {
	// bearer:expected go_pqc_key_agreement
	x, _ := priv.Curve.ScalarMult(peer.X, peer.Y, priv.D.Bytes())
	// bearer:expected go_pqc_key_agreement
	x2, _ := elliptic.P256().ScalarMult(peer.X, peer.Y, scalar)

	curve := elliptic.P384()
	// bearer:expected go_pqc_key_agreement
	x3, _ := curve.ScalarMult(peer.X, peer.Y, scalar)
	use(x, x2, x3)
}

func xCrypto(private, peerPublic []byte, nonce *[24]byte, peerKey, ownKey *[32]byte, message []byte) {
	// bearer:expected go_pqc_key_agreement
	shared, _ := curve25519.X25519(private, peerPublic)
	// bearer:expected go_pqc_key_agreement
	public, _ := curve25519.X25519(private, curve25519.Basepoint)

	var dst, in, base [32]byte
	// bearer:expected go_pqc_key_agreement
	curve25519.ScalarMult(&dst, &in, &base)
	// bearer:expected go_pqc_key_agreement
	curve25519.ScalarBaseMult(&dst, &in)

	// bearer:expected go_pqc_key_agreement
	sealed := box.Seal(nil, message, nonce, peerKey, ownKey)
	// bearer:expected go_pqc_key_agreement
	opened, ok := box.Open(nil, sealed, nonce, peerKey, ownKey)

	var sharedKey [32]byte
	// bearer:expected go_pqc_key_agreement
	box.Precompute(&sharedKey, peerKey, ownKey)
	// bearer:expected go_pqc_key_agreement
	anonymous, _ := box.SealAnonymous(nil, message, peerKey, nil)
	// bearer:expected go_pqc_key_agreement
	plain, _ := box.OpenAnonymous(nil, anonymous, peerKey, ownKey)
	use(shared, public, opened, ok, plain)
}

func hybridPublicKeyEncryption(recipient *ecdh.PublicKey) {
	// bearer:expected go_pqc_key_agreement
	kem := hpke.DHKEM(ecdh.X25519())
	// bearer:expected go_pqc_key_agreement
	pk, _ := hpke.NewDHKEMPublicKey(recipient)
	use(kem, pk)
}

func secp(priv *secp256k1.PrivateKey, pub *secp256k1.PublicKey) []byte {
	// bearer:expected go_pqc_key_agreement
	return secp256k1.GenerateSharedSecret(priv, pub)
}

func ethereumECIES(key *ecies.PrivateKey, peer *ecies.PublicKey) ([]byte, error) {
	// bearer:expected go_pqc_key_agreement
	return key.GenerateShared(peer, 16, 16)
}

func notReported(dk *mlkem.DecapsulationKey768, ciphertext []byte, key *ecdsa.PrivateKey, lid *Lid, payload []byte) {
	// Post-quantum key encapsulation.
	sharedSender, ct := dk.EncapsulationKey().Encapsulate()
	sharedRecipient, _ := dk.Decapsulate(ciphertext)
	pqKEM := hpke.MLKEM768X25519()

	// Symmetric encryption.
	var secretKey [32]byte
	var nonce [24]byte
	sealed := secretbox.Seal(nil, payload, &nonce, &secretKey)

	// Key conversion, not an exchange.
	converted, _ := key.ECDH()

	// Unrelated functions with similar names.
	storage := box.Open()
	label := box.Seal(payload)
	scaled := matrix.ScalarMult(2.5)
	lid.Open(payload)
	use(sharedSender, ct, sharedRecipient, pqKEM, converted, storage, label, scaled, sealed)
}
