const https = require('node:https');
const tls = require('node:tls');

// bearer:expected javascript_pqc_tls_max_version
const agent = new https.Agent({ keepAlive: true, maxVersion: 'TLSv1.2' });

// bearer:expected javascript_pqc_tls_max_version
const socket = tls.connect(443, { host: 'internal.example', maxVersion: 'TLSv1.1' });

// bearer:expected javascript_pqc_tls_max_version
const context = tls.createSecureContext({ secureProtocol: 'TLSv1_2_method' });

// bearer:expected javascript_pqc_tls_max_version
const legacyOptions = {
  minVersion: 'TLSv1.2',
  maxVersion: 'TLSv1.2',
};

// bearer:expected javascript_pqc_tls_max_version
tls.DEFAULT_MAX_VERSION = 'TLSv1.2';

const fine = new https.Agent({ minVersion: 'TLSv1.2' });
const alsoFine = tls.connect(443, { host: 'internal.example', maxVersion: 'TLSv1.3', minVersion: 'TLSv1.2' });
const configured = tls.createSecureContext({ maxVersion: process.env.TLS_MAX_VERSION });
const chart = { maxVersion: '2.1', title: 'TLSv1.2 adoption' };
tls.DEFAULT_MIN_VERSION = 'TLSv1.2';
