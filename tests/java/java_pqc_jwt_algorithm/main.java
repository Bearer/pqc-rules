class JwtCases {
    void nimbus() {
        // bearer:expected java_pqc_jwt_algorithm
        JWSHeader header = new JWSHeader(JWSAlgorithm.RS256);
        // bearer:expected java_pqc_jwt_algorithm
        JWSHeader built = new JWSHeader.Builder(JWSAlgorithm.ES384).keyID("k1").build();
        // bearer:expected java_pqc_jwt_algorithm
        JWSAlgorithm algorithm = JWSAlgorithm.PS256;
        // bearer:expected java_pqc_jwt_algorithm
        JWSAlgorithm ed = com.nimbusds.jose.JWSAlgorithm.EdDSA;
    }

    String jjwt(java.security.PrivateKey privateKey, String userId) {
        // bearer:expected java_pqc_jwt_algorithm
        return Jwts.builder()
            .subject(userId)
            .signWith(privateKey, Jwts.SIG.RS256)
            .compact();
    }

    String jjwtLegacy(java.security.PrivateKey privateKey) {
        // bearer:expected java_pqc_jwt_algorithm
        return Jwts.builder().signWith(privateKey, SignatureAlgorithm.ES256).compact();
    }

    void auth0(java.security.interfaces.RSAPublicKey pub, java.security.interfaces.RSAPrivateKey priv) {
        // bearer:expected java_pqc_jwt_algorithm
        Algorithm rsa = Algorithm.RSA256(pub, priv);
        // bearer:expected java_pqc_jwt_algorithm
        Algorithm ec = Algorithm.ECDSA384(ecPub, ecPriv);
    }

    void spring(String jwksUri, java.security.interfaces.RSAPublicKey key) {
        // bearer:expected java_pqc_jwt_algorithm
        NimbusJwtDecoder.withJwkSetUri(jwksUri).build();
        // bearer:expected java_pqc_jwt_algorithm
        NimbusJwtDecoder.withPublicKey(key).build();
        // bearer:expected java_pqc_jwt_algorithm
        NimbusJwtDecoder.withJwkSetUri(jwksUri).jwsAlgorithm(SignatureAlgorithm.RS512).build();
        // bearer:expected java_pqc_jwt_algorithm
        JwkProvider provider = new JwkProviderBuilder(jwksUri).cached(10, 24, TimeUnit.HOURS).build();
    }

    void encryption(java.security.PublicKey recipient) {
        // bearer:expected java_pqc_jwt_algorithm
        JWEHeader header = new JWEHeader(JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM);
        // bearer:expected java_pqc_jwt_algorithm
        String token = Jwts.builder().encryptWith(recipient, Jwts.KEY.ECDH_ES_A256KW, Jwts.ENC.A256GCM).compact();
        JWEHeader direct = new JWEHeader(JWEAlgorithm.DIR, EncryptionMethod.A256GCM);
        JWEHeader wrapped = new JWEHeader(JWEAlgorithm.A256KW, EncryptionMethod.A256GCM);
    }

    String projectConstants(TokenSigner signer, ClientRepresentation client) {
        // bearer:expected java_pqc_jwt_algorithm
        signer.sign(claims, Algorithm.RS256);
        // bearer:expected java_pqc_jwt_algorithm
        client.setTokenSignatureAlg(OidcAlg.PS256);
        // bearer:expected java_pqc_jwt_algorithm
        client.setAlgorithm("ES256");
        // bearer:expected java_pqc_jwt_algorithm
        String configured = "RSA-OAEP-256";
        // bearer:expected java_pqc_jwt_algorithm
        return Algorithm.ES384;
    }

    void notReported(javax.crypto.SecretKey secret, String configured) {
        JWSHeader header = new JWSHeader(JWSAlgorithm.HS256);
        Jwts.builder().signWith(secret, Jwts.SIG.HS512).compact();
        Algorithm hmac = Algorithm.HMAC256("secret");
        JWSAlgorithm parsed = JWSAlgorithm.parse(configured);
        NimbusJwtDecoder.withSecretKey(secret).build();
        Object other = report.format(Layout.RS256);
        client.setAlgorithm("HS256");
        String label = "RS256 keys";
        signer.sign(claims, Algorithm.HS256);
    }
}
