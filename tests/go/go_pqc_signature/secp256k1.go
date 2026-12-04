package signing

import (
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

func signTransaction(key *secp256k1.PrivateKey, hash []byte) []byte {
	// bearer:expected go_pqc_signature
	compact := ecdsa.SignCompact(key, hash, true)
	// bearer:expected go_pqc_signature
	signer, _, _ := ecdsa.RecoverCompact(compact, hash)
	use(signer)
	// bearer:expected go_pqc_signature
	return ecdsa.Sign(key, hash).Serialize()
}
