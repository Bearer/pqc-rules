const jwt = require('jsonwebtoken');
const jose = require('jose');
const { expressjwt } = require('express-jwt');
const jwksRsa = require('jwks-rsa');

function issue(claims, privateKey) {
  // bearer:expected javascript_pqc_jwt_algorithm
  return jwt.sign(claims, privateKey, { algorithm: 'RS256', expiresIn: '15m' });
}

function check(token, publicKey) {
  // bearer:expected javascript_pqc_jwt_algorithm
  return jwt.verify(token, publicKey, { algorithms: ['RS256', 'ES256'] });
}

async function withJose(claims, privateKey, publicKey, token, pem) {
  const signed = await new jose.SignJWT(claims)
    // bearer:expected javascript_pqc_jwt_algorithm
    .setProtectedHeader({ alg: 'ES256' })
    .sign(privateKey);
  // bearer:expected javascript_pqc_jwt_algorithm
  const verified = await jose.jwtVerify(token, publicKey, { algorithms: ['EdDSA'] });
  // bearer:expected javascript_pqc_jwt_algorithm
  const key = await jose.importSPKI(pem, 'PS256');
  // bearer:expected javascript_pqc_jwt_algorithm
  const keys = jose.createRemoteJWKSet(new URL('https://issuer.example/.well-known/jwks.json'));
  return signed;
}

// bearer:expected javascript_pqc_jwt_algorithm
const middleware = expressjwt({
  // bearer:expected javascript_pqc_jwt_algorithm
  secret: jwksRsa.expressJwtSecret({ jwksUri: 'https://issuer.example/.well-known/jwks.json' }),
  algorithms: ['RS256'],
});

async function encrypted(plaintext, recipientPublicKey, sharedKey) {
  const first = await new jose.CompactEncrypt(plaintext)
    // bearer:expected javascript_pqc_jwt_algorithm
    .setProtectedHeader({ alg: 'RSA-OAEP-256', enc: 'A256GCM' })
    .encrypt(recipientPublicKey);
  const second = await new jose.CompactEncrypt(plaintext)
    .setProtectedHeader({ alg: 'dir', enc: 'A256GCM' })
    .encrypt(sharedKey);
  return [first, second];
}

function notReported(claims, secret, token, config, privateKey) {
  const a = jwt.sign(claims, secret, { algorithm: 'HS256' });
  const b = jwt.verify(token, secret, { algorithms: ['HS256', 'HS512'] });
  const c = jwt.sign(claims, privateKey, { algorithm: config.jwt.algorithm });
  const d = jwt.verify(token, secret, { algorithms: config.jwt.accepted });
  const e = new jose.SignJWT(claims).setProtectedHeader({ alg: 'ML-DSA-65' });
  const sorting = { algorithm: 'quicksort', alg: 'none' };
  return [a, b, c, d, e, sorting];
}
