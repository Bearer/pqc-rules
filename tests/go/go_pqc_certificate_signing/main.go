package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"time"
)

func caTemplate(serial *big.Int, subject pkix.Name, now time.Time) *x509.Certificate {
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      subject,
		NotAfter:     now.AddDate(10, 0, 0),
		// bearer:expected go_pqc_certificate_signing
		SignatureAlgorithm: x509.SHA256WithRSA,
	}
	return template
}

func otherAlgorithms(template *x509.Certificate, request *x509.CertificateRequest, cert *x509.Certificate) bool {
	// bearer:expected go_pqc_certificate_signing
	template.SignatureAlgorithm = x509.ECDSAWithSHA384
	// bearer:expected go_pqc_certificate_signing
	request.SignatureAlgorithm = x509.SHA512WithRSAPSS
	// bearer:expected go_pqc_certificate_signing
	return cert.SignatureAlgorithm == x509.PureEd25519
}

func selfSigned(template *x509.Certificate, now time.Time) ([]byte, error) {
	// bearer:expected go_pqc_key_generation
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return nil, err
	}
	template.NotAfter = now.AddDate(10, 0, 0)
	// bearer:expected go_pqc_certificate_signing
	template.SignatureAlgorithm = x509.SHA256WithRSA
	// bearer:expected go_pqc_certificate_signing
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	return der, err
}

func request(template *x509.CertificateRequest) ([]byte, error) {
	// bearer:expected go_pqc_key_generation
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	// bearer:expected go_pqc_certificate_signing
	return x509.CreateCertificateRequest(rand.Reader, template, key)
}

func revocationList(list *x509.RevocationList, issuer *x509.Certificate, der []byte) ([]byte, error) {
	key, err := x509.ParseECPrivateKey(der)
	if err != nil {
		return nil, err
	}
	// bearer:expected go_pqc_certificate_signing
	return x509.CreateRevocationList(rand.Reader, list, issuer, key)
}

func notReported(template *x509.Certificate, parent *x509.Certificate, public crypto.PublicKey, signer crypto.Signer, settings Settings, now time.Time, pool *x509.CertPool) {
	// The key type is not visible here, so the call is not matched.
	der, _ := x509.CreateCertificate(rand.Reader, template, parent, public, signer)

	// The algorithm comes from configuration.
	template.SignatureAlgorithm = settings.SignatureAlgorithm
	unknown := x509.UnknownSignatureAlgorithm

	// A short lifetime.
	template.NotBefore = now
	template.NotAfter = now.AddDate(0, 0, 90)

	// Other x509 use.
	parsed, _ := x509.ParseCertificate(der)
	pool.AddCert(parsed)
	usage := x509.KeyUsageDigitalSignature
	hash := crypto.SHA256
	use(unknown, usage, hash)
}
