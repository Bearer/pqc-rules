import https from 'node:https';
import axios, { AxiosInstance } from 'axios';

export function buildClient(baseURL: string): AxiosInstance {
  // bearer:expected javascript_pqc_tls_max_version
  const httpsAgent = new https.Agent({ maxVersion: 'TLSv1.2', rejectUnauthorized: true });
  return axios.create({ baseURL, httpsAgent });
}

export function buildModernClient(baseURL: string): AxiosInstance {
  const httpsAgent = new https.Agent({ minVersion: 'TLSv1.2', rejectUnauthorized: true });
  return axios.create({ baseURL, httpsAgent });
}
