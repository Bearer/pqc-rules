const tls = require('node:tls');
const https = require('node:https');

// bearer:expected javascript_pqc_tls_classical_groups
const server = tls.createServer({ key, cert, ecdhCurve: 'prime256v1:secp384r1' });

// bearer:expected javascript_pqc_tls_classical_groups
const agent = new https.Agent({ ecdhCurve: 'X25519' });

const hybrid = tls.createServer({ key, cert, ecdhCurve: 'X25519MLKEM768:X25519:prime256v1' });
const automatic = tls.createServer({ key, cert, ecdhCurve: 'auto' });
const configured = tls.createServer({ key, cert, ecdhCurve: process.env.TLS_GROUPS });
const defaults = tls.createServer({ key, cert });
