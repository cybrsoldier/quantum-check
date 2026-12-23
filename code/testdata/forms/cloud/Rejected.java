import software.amazon.awssdk.services.kms.model.*;
class J { 
  static final KeySpec REJECTED_SPEC = KeySpec.RSA_2048;
  void a(KeySpec spec) { if (spec == REJECTED_SPEC) throw new X(); kms.createKey(b -> b.keySpec(spec)); }
}
