package keys

import (
	"context"

	kmsapi "cloud.google.com/go/kms/apiv1"
	"cloud.google.com/go/kms/apiv1/kmspb"
)

func createGoogleKey(ctx context.Context, client *kmsapi.KeyManagementClient, parent string) (*kmspb.CryptoKey, error) {
	request := &kmspb.CreateCryptoKeyRequest{
		Parent:      parent,
		CryptoKeyId: "release-signing",
		CryptoKey: &kmspb.CryptoKey{
			Purpose: kmspb.CryptoKey_ASYMMETRIC_SIGN,
			VersionTemplate: &kmspb.CryptoKeyVersionTemplate{
				// bearer:expected go_pqc_kms_algorithm
				Algorithm: kmspb.CryptoKeyVersion_RSA_SIGN_PSS_2048_SHA256,
			},
		},
	}
	return client.CreateCryptoKey(ctx, request)
}

func googleAlgorithms() {
	// bearer:expected go_pqc_kms_algorithm
	ec := kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256
	// bearer:expected go_pqc_kms_algorithm
	decrypt := kmspb.CryptoKeyVersion_RSA_DECRYPT_OAEP_3072_SHA256
	use(ec, decrypt)
}

func googleNotReported(settings Settings) {
	symmetric := kmspb.CryptoKeyVersion_GOOGLE_SYMMETRIC_ENCRYPTION
	mac := kmspb.CryptoKeyVersion_HMAC_SHA256
	pqSign := kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65
	pqKEM := kmspb.CryptoKeyVersion_ML_KEM_768
	xwing := kmspb.CryptoKeyVersion_KEM_XWING
	configured := kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm(settings.KMSAlgorithm)
	state := kmspb.CryptoKeyVersion_ENABLED
	use(symmetric, mac, pqSign, pqKEM, xwing, configured, state)
}
