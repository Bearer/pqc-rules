package auth

import (
	"errors"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
	"github.com/lestrrat-go/jwx/v3/jwa"
	jwxjwt "github.com/lestrrat-go/jwx/v3/jwt"
)

func issue(claims jwt.Claims, privateKey any) (string, error) {
	// bearer:expected go_pqc_jwt_algorithm
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	signed, err := token.SignedString(privateKey)
	return signed, err
}

func otherMethods(claims jwt.Claims) {
	// bearer:expected go_pqc_jwt_algorithm
	ec := jwt.NewWithClaims(jwt.SigningMethodES384, claims)
	// bearer:expected go_pqc_jwt_algorithm
	pss := jwt.SigningMethodPS512
	// bearer:expected go_pqc_jwt_algorithm
	ed := jwt.New(jwt.SigningMethodEdDSA)
	// bearer:expected go_pqc_jwt_algorithm
	byName := jwt.GetSigningMethod("ES256")
	use(ec, pss, ed, byName)
}

func verify(raw string, publicKey any) (*jwt.Token, error) {
	// bearer:expected go_pqc_jwt_algorithm
	parser := jwt.NewParser(jwt.WithValidMethods([]string{"RS256", "RS512"}))
	return parser.Parse(raw, func(token *jwt.Token) (any, error) {
		// bearer:expected go_pqc_jwt_algorithm
		if _, ok := token.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, errors.New("unexpected signing method")
		}
		return publicKey, nil
	})
}

func goJose(key, recipientKey any) {
	// bearer:expected go_pqc_jwt_algorithm
	signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.PS256, Key: key}, nil)
	// bearer:expected go_pqc_jwt_algorithm
	allowed := []jose.SignatureAlgorithm{jose.RS256, jose.ES256}
	// bearer:expected go_pqc_jwt_algorithm
	encrypter, _ := jose.NewEncrypter(jose.A256GCM, jose.Recipient{Algorithm: jose.RSA_OAEP_256, Key: recipientKey}, nil)
	// bearer:expected go_pqc_jwt_algorithm
	agreement := jose.ECDH_ES_A256KW
	use(signer, allowed, encrypter, agreement)
}

func jwx(token jwxjwt.Token, key any) {
	// bearer:expected go_pqc_jwt_algorithm
	signed, _ := jwxjwt.Sign(token, jwxjwt.WithKey(jwa.RS256(), key))
	// bearer:expected go_pqc_jwt_algorithm
	legacy, _ := jwxjwt.Sign(token, jwxjwt.WithKey(jwa.ES256, key))
	use(signed, legacy)
}

func byName() {
	// bearer:expected go_pqc_jwt_algorithm
	keyWrap := jose.KeyAlgorithm("RSA-OAEP-256")
	// bearer:expected go_pqc_jwt_algorithm
	agreement, _ := jwa.LookupKeyEncryptionAlgorithm("ECDH-ES+A256KW")
	// bearer:expected go_pqc_jwt_algorithm
	signature := jose.SignatureAlgorithm("ES256")
	// bearer:expected go_pqc_jwt_algorithm
	legacy := jose.KeyAlgorithm("RSA1_5")

	// Symmetric key management is not reported.
	direct := jose.KeyAlgorithm("dir")
	aesWrap := jose.KeyAlgorithm("A256GCMKW")
	password, _ := jwa.LookupKeyEncryptionAlgorithm("PBES2-HS256+A128KW")
	use(keyWrap, agreement, signature, legacy, direct, aesWrap, password)
}

func notReported(claims jwt.Claims, secret []byte, settings Settings, report *Report) {
	// HMAC is not quantum-vulnerable.
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	hmacMethod := jwt.GetSigningMethod("HS512")
	parser := jwt.NewParser(jwt.WithValidMethods([]string{"HS256"}))
	signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: secret}, nil)
	direct := jose.DIRECT
	wrap := jose.A256KW
	symmetric := jwa.HS256()

	// The algorithm comes from configuration.
	method := jwt.GetSigningMethod(settings.JWTAlgorithm)
	configured := jwt.NewParser(jwt.WithValidMethods(settings.JWTAllowedAlgorithms))

	// Unrelated names.
	layout := report.RS256
	code := paper.ES256
	use(token, hmacMethod, parser, signer, direct, wrap, symmetric, method, configured, layout, code)
}
