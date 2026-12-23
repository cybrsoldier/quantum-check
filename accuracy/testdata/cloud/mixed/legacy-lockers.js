'use strict';

const AWS = require('aws-sdk');
const LockerClient = require('./locker-client');

const kms = new AWS.KMS({ apiVersion: '2014-11-01', region: process.env.AWS_REGION });
const lockers = new LockerClient(process.env.LOCKER_API);

const PIN_ALIAS = 'alias/locker-pins';
const UPLOAD_ALIAS = 'alias/locker-uploads';

async function setup() {
  const pins = await kms.createKey({ Description: 'Locker pins' }).promise();
  await kms.createAlias({ AliasName: PIN_ALIAS, TargetKeyId: pins.KeyMetadata.KeyId }).promise();

  const params = {
    Description: 'Uploads from locker stations',
    CustomerMasterKeySpec: 'RSA_4096',
    KeyUsage: 'ENCRYPT_DECRYPT',
  };
  const uploads = await kms.createKey(params).promise();
  await kms.createAlias({ AliasName: UPLOAD_ALIAS, TargetKeyId: uploads.KeyMetadata.KeyId }).promise();
}

async function openLocker(parcel) {
  const { doorKey } = await lockers.createKey({ station: parcel.station, size: parcel.size });
  const sealed = await kms
    .encrypt({ KeyId: PIN_ALIAS, Plaintext: doorKey, EncryptionContext: { parcel: parcel.id } })
    .promise();
  return sealed.CiphertextBlob.toString('base64');
}

function readPin(parcel, blob, callback) {
  const request = {
    CiphertextBlob: Buffer.from(blob, 'base64'),
    EncryptionContext: { parcel: parcel.id },
  };
  kms.decrypt(request, (err, data) => {
    if (err) return callback(err);
    return callback(null, data.Plaintext.toString());
  });
}

async function readUpload(body) {
  const result = await kms.decrypt({
    KeyId: UPLOAD_ALIAS,
    CiphertextBlob: body,
    EncryptionAlgorithm: 'RSAES_OAEP_SHA_1',
  }).promise();
  return result.Plaintext;
}

async function publicUploadKey() {
  const { PublicKey, CustomerMasterKeySpec } = await kms.getPublicKey({ KeyId: UPLOAD_ALIAS }).promise();
  if (CustomerMasterKeySpec !== 'RSA_4096') {
    console.warn(`expected an RSA_4096 key behind ${UPLOAD_ALIAS}`);
  }
  return PublicKey;
}

async function names() {
  const { Aliases } = await kms.listAliases({ Limit: 100 }).promise();
  return Aliases.map((alias) => alias.AliasName);
}

module.exports = { setup, openLocker, readPin, readUpload, publicUploadKey, names };
