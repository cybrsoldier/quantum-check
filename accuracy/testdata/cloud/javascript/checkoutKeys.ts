import {
  CreateAliasCommand,
  CreateKeyCommand,
  GetPublicKeyCommand,
  KMSClient,
  KeySpec,
  SignCommand,
  VerifyCommand,
  type SigningAlgorithmSpec,
} from "@aws-sdk/client-kms";

export type Purpose = "receipts" | "vouchers" | "contracts";

function keySpecFor(purpose: Purpose): KeySpec {
  switch (purpose) {
    case "receipts":
      return KeySpec.ECC_NIST_P256;
    case "vouchers":
      return "RSA_2048";
    case "contracts":
      return "ML_DSA_65";
  }
}

const algorithms: Record<Purpose, SigningAlgorithmSpec> = {
  receipts: "ECDSA_SHA_256",
  vouchers: "RSASSA_PKCS1_V1_5_SHA_256",
  contracts: "ML_DSA_SHAKE_256",
};

export class CheckoutKeys {
  private readonly kms: KMSClient;

  constructor(region: string) {
    this.kms = new KMSClient({ region });
  }

  async create(purpose: Purpose): Promise<string> {
    const { KeyMetadata } = await this.kms.send(
      new CreateKeyCommand({
        Description: `checkout ${purpose}`,
        KeySpec: keySpecFor(purpose),
        KeyUsage: "SIGN_VERIFY",
      }),
    );
    const keyId = KeyMetadata!.KeyId!;
    await this.kms.send(new CreateAliasCommand({ AliasName: `alias/${purpose}`, TargetKeyId: keyId }));
    return keyId;
  }

  async signReceipt(receipt: Uint8Array): Promise<Uint8Array> {
    const command = new SignCommand({
      KeyId: "alias/receipts",
      Message: receipt,
      MessageType: "RAW",
      SigningAlgorithm: algorithms.receipts,
    });
    const { Signature } = await this.kms.send(command);
    return Signature!;
  }

  async signContract(contract: Uint8Array) {
    return this.kms.send(new SignCommand({ KeyId: "alias/contracts", Message: contract, SigningAlgorithm: "ML_DSA_SHAKE_256" }));
  }

  async verify(purpose: Purpose, message: Uint8Array, signature: Uint8Array): Promise<boolean> {
    const result = await this.kms.send(
      new VerifyCommand({
        KeyId: `alias/${purpose}`,
        Message: message,
        Signature: signature,
        SigningAlgorithm: algorithms[purpose],
      }),
    );
    return result.SignatureValid ?? false;
  }

  async publicKey(purpose: Purpose) {
    const { PublicKey, KeySpec: spec } = await this.kms.send(new GetPublicKeyCommand({ KeyId: `alias/${purpose}` }));
    return { der: PublicKey, spec };
  }
}
