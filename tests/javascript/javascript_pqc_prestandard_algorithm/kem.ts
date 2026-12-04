// bearer:expected javascript_pqc_prestandard_algorithm
import { Kyber768 } from 'crystals-kyber-js';
import { MlKem768 } from 'mlkem';

export async function legacyKeys(): Promise<[Uint8Array, Uint8Array]> {
  // bearer:expected javascript_pqc_prestandard_algorithm
  const recipient = new Kyber768();
  return recipient.generateKeyPair();
}

export async function standardKeys(): Promise<[Uint8Array, Uint8Array]> {
  const recipient = new MlKem768();
  return recipient.generateKeyPair();
}
