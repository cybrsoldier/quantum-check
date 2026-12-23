import { CfnOutput, Duration, RemovalPolicy, Stack, StackProps } from "aws-cdk-lib";
import * as iam from "aws-cdk-lib/aws-iam";
import * as kms from "aws-cdk-lib/aws-kms";
import { Construct } from "constructs";

export interface KeysStackProps extends StackProps {
  stage: "staging" | "live";
  signerRole: iam.IRole;
}

export class KeysStack extends Stack {
  readonly dataKey: kms.Key;
  readonly tokenKey: kms.IKey;

  constructor(scope: Construct, id: string, props: KeysStackProps) {
    super(scope, id, props);

    this.dataKey = new kms.Key(this, "DataKey", {
      alias: `northquay/${props.stage}/data`,
      enableKeyRotation: true,
      pendingWindow: Duration.days(14),
    });

    const tokenKey = new kms.Key(this, "TokenKey", {
      description: "Signs access tokens",
      keySpec: kms.KeySpec.RSA_2048,
      keyUsage: kms.KeyUsage.SIGN_VERIFY,
      removalPolicy: RemovalPolicy.RETAIN,
    });
    this.tokenKey = tokenKey;

    const webhookKey = new kms.Key(this, "WebhookKey", {
      description: "Webhook codes",
      removalPolicy: RemovalPolicy.DESTROY,
      keyUsage: kms.KeyUsage.GENERATE_VERIFY_MAC,
      keySpec: kms.KeySpec.HMAC_512,
    });

    const firmwareSpec = props.stage === "live" ? kms.KeySpec.ML_DSA_87 : kms.KeySpec.ECC_NIST_P384;
    const firmwareKey = new kms.Key(this, "FirmwareKey", {
      keySpec: firmwareSpec,
      keyUsage: kms.KeyUsage.SIGN_VERIFY,
    });

    new kms.CfnKey(this, "PartnerKey", { keySpec: "ECC_SECG_P256K1", keyUsage: "SIGN_VERIFY" });

    new kms.Alias(this, "TokenAlias", { aliasName: "alias/access-tokens", targetKey: tokenKey });
    tokenKey.grant(props.signerRole, "kms:Sign", "kms:GetPublicKey");
    firmwareKey.addToResourcePolicy(
      new iam.PolicyStatement({
        actions: ["kms:Sign"],
        principals: [new iam.AccountRootPrincipal()],
        resources: ["*"],
      }),
    );

    const sharedKey = kms.Key.fromLookup(this, "SharedKey", { aliasName: "alias/shared" });
    new CfnOutput(this, "SharedKeyArn", { value: sharedKey.keyArn });
    new CfnOutput(this, "WebhookKeyArn", { value: webhookKey.keyArn });
  }
}
