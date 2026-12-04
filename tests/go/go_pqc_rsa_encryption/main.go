package wrap

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"

	ecies "github.com/ecies/go/v2"
	"golang.org/x/crypto/openpgp/elgamal"
)

func wrapKey(recipientKey *rsa.PublicKey, contentKey []byte) ([]byte, error) {
	// bearer:expected go_pqc_rsa_encryption
	wrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, recipientKey, contentKey, nil)
	if err != nil {
		return nil, err
	}
	return wrapped, nil
}

func legacy(pub *rsa.PublicKey, priv *rsa.PrivateKey, data, sessionKey []byte) {
	// bearer:expected go_pqc_rsa_encryption
	ciphertext, _ := rsa.EncryptPKCS1v15(rand.Reader, pub, data)
	// bearer:expected go_pqc_rsa_encryption
	plain, _ := rsa.DecryptOAEP(sha256.New(), rand.Reader, priv, ciphertext, nil)
	// bearer:expected go_pqc_rsa_encryption
	plain2, _ := rsa.DecryptPKCS1v15(rand.Reader, priv, ciphertext)
	// bearer:expected go_pqc_rsa_encryption
	_ = rsa.DecryptPKCS1v15SessionKey(rand.Reader, priv, ciphertext, sessionKey)
	// bearer:expected go_pqc_rsa_encryption
	wrapped, _ := rsa.EncryptOAEPWithOptions(rand.Reader, pub, data, &rsa.OAEPOptions{Hash: crypto.SHA256})
	use(plain, plain2, wrapped)
}

func decrypter(key crypto.Decrypter, ciphertext []byte) {
	// bearer:expected go_pqc_rsa_encryption
	plain, _ := key.Decrypt(rand.Reader, ciphertext, &rsa.OAEPOptions{Hash: crypto.SHA256})
	// bearer:expected go_pqc_rsa_encryption
	plain2, _ := key.Decrypt(nil, ciphertext, &rsa.PKCS1v15DecryptOptions{SessionKeyLen: 32})
	use(plain, plain2)
}

func otherPublicKeyEncryption(pub *ecies.PublicKey, priv *ecies.PrivateKey, elgamalKey *elgamal.PublicKey, data []byte) {
	// bearer:expected go_pqc_rsa_encryption
	sealed, _ := ecies.Encrypt(pub, data)
	// bearer:expected go_pqc_rsa_encryption
	opened, _ := ecies.Decrypt(priv, sealed)
	// bearer:expected go_pqc_rsa_encryption
	c1, c2, _ := elgamal.Encrypt(rand.Reader, elgamalKey, data)
	use(opened, c1, c2)
}

func notReported(dk *mlkem.DecapsulationKey768, key, nonce, data []byte, vault *Vault, opts *Options) {
	// Post-quantum key transport.
	sharedKey, ciphertext := dk.EncapsulationKey().Encapsulate()
	recovered, _ := dk.Decapsulate(ciphertext)

	// Symmetric encryption.
	block, _ := aes.NewCipher(sharedKey)
	gcm, _ := cipher.NewGCM(block)
	sealed := gcm.Seal(nil, nonce, data, nil)

	// Unrelated functions with similar names.
	plain, _ := vault.Decrypt(key, data, opts)
	secret := vault.Encrypt(data)
	use(recovered, sealed, plain, secret)
}
