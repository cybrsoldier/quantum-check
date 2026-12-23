import { randomBytes, createCipheriv, createDecipheriv } from "node:crypto";
import { DefaultAzureCredential } from "@azure/identity";
import { CryptographyClient, KeyClient } from "@azure/keyvault-keys";

const credential = new DefaultAzureCredential();

/** Makes the keys of one clinic. The caller hands in the client of its vault. */
export async function createClinicKeys(keyClient, clinic) {
  const wrapping = await keyClient.createRsaKey(`${clinic}-records`, {
    keyOps: ["wrapKey", "unwrapKey"],
    expiresOn: new Date(Date.now() + 365 * 24 * 3600 * 1000),
    keySize: 3072,
  });
  const signing = await keyClient.createEcKey(`${clinic}-prescriptions`, { curve: "P-256" });
  const inbox = await keyClient.createKey(`${clinic}-inbox`, "RSA");
  return { wrapping, signing, inbox };
}

export async function openVault(vaultUrl) {
  const keyClient = new KeyClient(vaultUrl, credential);
  const names = [];
  for await (const properties of keyClient.listPropertiesOfKeys()) {
    names.push(properties.name);
  }
  return { keyClient, names };
}

export async function encryptRecord(keyClient, clinic, record) {
  const key = await keyClient.getKey(`${clinic}-records`);
  const crypto = new CryptographyClient(key, credential);

  const contentKey = randomBytes(32);
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", contentKey, iv);
  const body = Buffer.concat([cipher.update(JSON.stringify(record), "utf8"), cipher.final()]);

  const { result } = await crypto.wrapKey("RSA-OAEP-256", contentKey);
  return { keyId: key.id, wrappedKey: result, iv, tag: cipher.getAuthTag(), body };
}

export async function decryptRecord(sealed) {
  const crypto = new CryptographyClient(sealed.keyId, credential);
  const { result: contentKey } = await crypto.unwrapKey("RSA-OAEP-256", sealed.wrappedKey);
  const decipher = createDecipheriv("aes-256-gcm", contentKey, sealed.iv);
  decipher.setAuthTag(sealed.tag);
  return JSON.parse(Buffer.concat([decipher.update(sealed.body), decipher.final()]).toString("utf8"));
}

export async function sendToInbox(inboxKey, note) {
  const crypto = new CryptographyClient(inboxKey, credential);
  const encrypted = await crypto.encrypt({
    algorithm: "RSA-OAEP",
    plaintext: Buffer.from(note),
  });
  return encrypted.result;
}

export async function signPrescription(signingKey, prescription) {
  const crypto = new CryptographyClient(signingKey, credential);
  const { result } = await crypto.signData("ES256", Buffer.from(prescription));
  return result;
}
