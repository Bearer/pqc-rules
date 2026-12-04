package keys

import (
	"context"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
)

func createVaultKeys(ctx context.Context, client *azkeys.Client) error {
	rsaParams := azkeys.CreateKeyParameters{
		// bearer:expected go_pqc_kms_algorithm
		Kty:     to.Ptr(azkeys.KeyTypeRSA),
		KeySize: to.Ptr(int32(3072)),
	}
	if _, err := client.CreateKey(ctx, "signing-key", rsaParams, nil); err != nil {
		return err
	}
	ecParams := azkeys.CreateKeyParameters{
		// bearer:expected go_pqc_kms_algorithm
		Kty: to.Ptr(azkeys.KeyTypeECHSM),
		// bearer:expected go_pqc_kms_algorithm
		Curve: to.Ptr(azkeys.CurveNameP256),
	}
	_, err := client.CreateKey(ctx, "agreement-key", ecParams, nil)
	return err
}

func vaultOperations(ctx context.Context, client *azkeys.Client, digest, contentKey []byte) {
	// bearer:expected go_pqc_kms_algorithm
	sign := azkeys.SignParameters{Algorithm: to.Ptr(azkeys.SignatureAlgorithmES256), Value: digest}
	// bearer:expected go_pqc_kms_algorithm
	wrap := azkeys.KeyOperationParameters{Algorithm: to.Ptr(azkeys.EncryptionAlgorithmRSAOAEP256), Value: contentKey}
	use(sign, wrap)
}

func vaultNotReported(digest, contentKey []byte, settings Settings) {
	symmetricKey := azkeys.CreateKeyParameters{Kty: to.Ptr(azkeys.KeyTypeOct), KeySize: to.Ptr(int32(256))}
	aesWrap := azkeys.KeyOperationParameters{Algorithm: to.Ptr(azkeys.EncryptionAlgorithmA256KW), Value: contentKey}
	hmacSign := azkeys.SignParameters{Algorithm: to.Ptr(azkeys.SignatureAlgorithmHS256), Value: digest}
	configured := azkeys.CreateKeyParameters{Kty: to.Ptr(azkeys.KeyType(settings.VaultKeyType))}
	use(symmetricKey, aesWrap, hmacSign, configured)
}
