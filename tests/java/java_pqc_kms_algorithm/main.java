class KmsCases {
    void aws(KmsClient kms, String keyId, SdkBytes message) {
        // bearer:expected java_pqc_kms_algorithm
        CreateKeyRequest create = CreateKeyRequest.builder()
            .keySpec(KeySpec.RSA_2048)
            .keyUsage(KeyUsageType.SIGN_VERIFY)
            .build();
        // bearer:expected java_pqc_kms_algorithm
        SignRequest sign = SignRequest.builder().keyId(keyId).message(message).signingAlgorithm(SigningAlgorithmSpec.ECDSA_SHA_256).build();
        // bearer:expected java_pqc_kms_algorithm
        EncryptRequest encrypt = EncryptRequest.builder().keyId(keyId).encryptionAlgorithm("RSAES_OAEP_SHA_256").build();
        // bearer:expected java_pqc_kms_algorithm
        DataKeyPairSpec pairSpec = DataKeyPairSpec.ECC_NIST_P256;
    }

    void google() {
        // bearer:expected java_pqc_kms_algorithm
        CryptoKeyVersionTemplate template = CryptoKeyVersionTemplate.newBuilder()
            .setAlgorithm(CryptoKeyVersionAlgorithm.RSA_SIGN_PSS_2048_SHA256)
            .build();
    }

    void azure(KeyClient keyClient, CryptographyClient cryptoClient, byte[] contentKey) {
        // bearer:expected java_pqc_kms_algorithm
        KeyVaultKey rsa = keyClient.createRsaKey(new CreateRsaKeyOptions("signing-key").setKeySize(3072));
        // bearer:expected java_pqc_kms_algorithm
        KeyVaultKey ec = keyClient.createEcKey(new CreateEcKeyOptions("agreement-key"));
        // bearer:expected java_pqc_kms_algorithm
        WrapResult wrapped = cryptoClient.wrapKey(KeyWrapAlgorithm.RSA_OAEP, contentKey);
        // bearer:expected java_pqc_kms_algorithm
        CreateKeyOptions hsmKey = new CreateKeyOptions("hsm-key", KeyType.RSA_HSM);
    }

    void notReported(KmsClient kms, KmsSettings kmsSettings, KeyClient keyClient, CryptographyClient cryptoClient, byte[] contentKey) {
        CreateKeyRequest symmetric = CreateKeyRequest.builder().keySpec(KeySpec.SYMMETRIC_DEFAULT).build();
        CreateKeyRequest postQuantum = CreateKeyRequest.builder().keySpec(KeySpec.ML_DSA_65).build();
        CreateKeyRequest configured = CreateKeyRequest.builder().keySpec(kmsSettings.keySpec()).build();
        CryptoKeyVersionAlgorithm google = CryptoKeyVersionAlgorithm.GOOGLE_SYMMETRIC_ENCRYPTION;
        KeyVaultKey oct = keyClient.createOctKey(new CreateOctKeyOptions("data-key"));
        WrapResult aes = cryptoClient.wrapKey(KeyWrapAlgorithm.A256KW, contentKey);
        boolean isRsaJwk = KeyType.RSA.equals(jwk.getKeyType());
    }
}
