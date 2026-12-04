package keys

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

func createSigningKey(ctx context.Context, client *kms.Client) (*kms.CreateKeyOutput, error) {
	input := &kms.CreateKeyInput{
		// bearer:expected go_pqc_kms_algorithm
		KeySpec:  types.KeySpecRsa2048,
		KeyUsage: types.KeyUsageTypeSignVerify,
	}
	return client.CreateKey(ctx, input)
}

func typedConstants(ctx context.Context, client *kms.Client, keyID string, digest, plaintext, peerKey []byte) {
	sign := &kms.SignInput{
		KeyId:   aws.String(keyID),
		Message: digest,
		// bearer:expected go_pqc_kms_algorithm
		SigningAlgorithm: types.SigningAlgorithmSpecEcdsaSha256,
	}
	encrypt := &kms.EncryptInput{
		KeyId:     aws.String(keyID),
		Plaintext: plaintext,
		// bearer:expected go_pqc_kms_algorithm
		EncryptionAlgorithm: types.EncryptionAlgorithmSpecRsaesOaepSha256,
	}
	// bearer:expected go_pqc_kms_algorithm
	pair := &kms.GenerateDataKeyPairInput{KeyId: aws.String(keyID), KeyPairSpec: types.DataKeyPairSpecEccNistP256}
	derive := &kms.DeriveSharedSecretInput{
		KeyId:     aws.String(keyID),
		PublicKey: peerKey,
		// bearer:expected go_pqc_kms_algorithm
		KeyAgreementAlgorithm: types.KeyAgreementAlgorithmSpecEcdh,
	}
	use(sign, encrypt, pair, derive)
}

func stringValues(keyID string, digest []byte) {
	// bearer:expected go_pqc_kms_algorithm
	create := &kms.CreateKeyInput{KeySpec: types.KeySpec("ECC_NIST_P384")}
	// bearer:expected go_pqc_kms_algorithm
	sign := &kms.SignInput{
		KeyId:            aws.String(keyID),
		Message:          digest,
		SigningAlgorithm: "RSASSA_PSS_SHA_256",
	}
	use(create, sign)
}

func notReported(keyID string, plaintext []byte, settings Settings, order *Order) {
	// Symmetric keys.
	symmetric := &kms.CreateKeyInput{KeySpec: types.KeySpecSymmetricDefault}
	mac := &kms.CreateKeyInput{KeySpec: types.KeySpecHmac256, KeyUsage: types.KeyUsageTypeGenerateVerifyMac}
	encrypt := &kms.EncryptInput{
		KeyId:               aws.String(keyID),
		Plaintext:           plaintext,
		EncryptionAlgorithm: types.EncryptionAlgorithmSpecSymmetricDefault,
	}
	byName := &kms.CreateKeyInput{KeySpec: types.KeySpec("SYMMETRIC_DEFAULT")}

	// Post-quantum signing key.
	pq := &kms.CreateKeyInput{KeySpec: types.KeySpecMlDsa65, KeyUsage: types.KeyUsageTypeSignVerify}
	pqSign := &kms.SignInput{KeyId: aws.String(keyID), SigningAlgorithm: types.SigningAlgorithmSpecMlDsaShake256}

	// The key type comes from configuration.
	configured := &kms.CreateKeyInput{KeySpec: types.KeySpec(settings.KMSKeySpec)}

	// Unrelated names.
	shipping := Parcel{KeySpec: "RSA_LARGE"}
	status := types.KeyStateEnabled
	kind := order.KeySpecRsa
	use(symmetric, mac, encrypt, byName, pq, pqSign, configured, shipping, status, kind)
}
