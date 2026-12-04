package signing

import (
	"crypto"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"math/big"

	"github.com/cloudflare/circl/sign/ed448"
	"golang.org/x/crypto/nacl/sign"
)

func signRelease(privateKey *ecdsa.PrivateKey, message []byte) ([]byte, error) {
	digest := sha256.Sum256(message)
	// bearer:expected go_pqc_signature
	signature, err := ecdsa.SignASN1(rand.Reader, privateKey, digest[:])
	if err != nil {
		return nil, err
	}
	return signature, nil
}

func rsaSignatures(priv *rsa.PrivateKey, digest, sig []byte) error {
	// bearer:expected go_pqc_signature
	pkcs, _ := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest)
	// bearer:expected go_pqc_signature
	pss, _ := rsa.SignPSS(rand.Reader, priv, crypto.SHA256, digest, nil)
	// bearer:expected go_pqc_signature
	if err := rsa.VerifyPKCS1v15(&priv.PublicKey, crypto.SHA256, digest, pkcs); err != nil {
		return err
	}
	// bearer:expected go_pqc_signature
	return rsa.VerifyPSS(&priv.PublicKey, crypto.SHA256, digest, pss, nil)
}

func ellipticCurve(priv *ecdsa.PrivateKey, edKey ed25519.PrivateKey, message, digest, sig []byte, r, s *big.Int) bool {
	// bearer:expected go_pqc_signature
	r2, s2, _ := ecdsa.Sign(rand.Reader, priv, digest)
	// bearer:expected go_pqc_signature
	if !ecdsa.Verify(&priv.PublicKey, digest, r, s) {
		return false
	}
	// bearer:expected go_pqc_signature
	if !ecdsa.VerifyASN1(&priv.PublicKey, digest, sig) {
		return false
	}
	// bearer:expected go_pqc_signature
	edSig := ed25519.Sign(edKey, message)
	// bearer:expected go_pqc_signature
	err := ed25519.VerifyWithOptions(edKey.Public().(ed25519.PublicKey), message, edSig, &ed25519.Options{})
	use(r2, s2, err)
	// bearer:expected go_pqc_signature
	return ed25519.Verify(edKey.Public().(ed25519.PublicKey), message, edSig)
}

func legacyDSA(priv *dsa.PrivateKey, digest []byte) bool {
	// bearer:expected go_pqc_signature
	r, s, _ := dsa.Sign(rand.Reader, priv, digest)
	// bearer:expected go_pqc_signature
	return dsa.Verify(&priv.PublicKey, digest, r, s)
}

func signerInterface(key crypto.Signer, digest, message []byte) {
	// bearer:expected go_pqc_signature
	pss, _ := key.Sign(rand.Reader, digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256})
	// bearer:expected go_pqc_signature
	ctx, _ := key.Sign(nil, message, &ed25519.Options{Context: "release"})
	use(pss, ctx)
}

func thirdParty(naclKey *[64]byte, naclPublic *[32]byte, edKey ed448.PrivateKey, message []byte) {
	// bearer:expected go_pqc_signature
	signed := sign.Sign(nil, message, naclKey)
	// bearer:expected go_pqc_signature
	opened, ok := sign.Open(nil, signed, naclPublic)
	// bearer:expected go_pqc_signature
	sig := ed448.Sign(edKey, message, "")
	use(opened, ok, sig)
}

func notReported(sk *mldsa.PrivateKey, key crypto.Signer, secret, msg, digest []byte, doc *Document, opts *Options) {
	// Post-quantum signatures.
	sig, _ := sk.Sign(nil, msg, &mldsa.Options{})
	err := mldsa.Verify(sk.PublicKey(), msg, sig, &mldsa.Options{})

	// Symmetric authentication.
	mac := hmac.New(sha256.New, secret)
	mac.Write(msg)
	tag := mac.Sum(nil)

	// The key type is not known here.
	generic, _ := key.Sign(rand.Reader, digest, crypto.SHA256)

	// Unrelated functions with similar names.
	approved := doc.Sign(user, msg, opts)
	valid := doc.Verify(msg)
	banner := sign.Open()
	use(err, tag, generic, approved, valid, banner)
}
