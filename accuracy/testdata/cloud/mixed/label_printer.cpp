#include <aws/core/Aws.h>
#include <aws/core/utils/Outcome.h>
#include <aws/kms/KMSClient.h>
#include <aws/kms/model/CreateKeyRequest.h>
#include <aws/kms/model/DeleteAliasRequest.h>
#include <aws/kms/model/GenerateDataKeyRequest.h>
#include <aws/kms/model/SignRequest.h>
#include <aws/kms/model/VerifyMacRequest.h>

#include <iostream>
#include <stdexcept>

namespace northquay {

using namespace Aws::KMS::Model;

class LabelPrinter {
public:
    explicit LabelPrinter(const Aws::Client::ClientConfiguration& config) : kms_(config) {}

    Aws::String createLabelKey() const {
        CreateKeyRequest request;
        request.SetDescription("Codes on parcel labels");
        request.SetKeyUsage(KeyUsageType::SIGN_VERIFY);
        request.SetKeySpec(KeySpec::ECC_NIST_P256);
        const auto outcome = kms_.CreateKey(request);
        if (!outcome.IsSuccess()) {
            throw std::runtime_error(outcome.GetError().GetMessage().c_str());
        }
        return outcome.GetResult().GetKeyMetadata().GetKeyId();
    }

    Aws::Utils::ByteBuffer signLabel(const Aws::String& keyId, const Aws::Utils::ByteBuffer& digest) const {
        const auto request = SignRequest()
                                 .WithKeyId(keyId)
                                 .WithMessage(digest)
                                 .WithMessageType(MessageType::DIGEST)
                                 .WithSigningAlgorithm(SigningAlgorithmSpec::ECDSA_SHA_256);
        const auto outcome = kms_.Sign(request);
        return outcome.IsSuccess() ? outcome.GetResult().GetSignature() : Aws::Utils::ByteBuffer();
    }

    bool isScannerCode(const Aws::String& keyId, const Aws::Utils::ByteBuffer& code, const Aws::Utils::ByteBuffer& mac) {
        VerifyMacRequest request;
        request.SetKeyId(keyId);
        request.SetMessage(code);
        request.SetMac(mac);
        request.SetMacAlgorithm(MacAlgorithmSpec::HMAC_SHA_256);
        const auto outcome = kms_.VerifyMac(request);
        return outcome.IsSuccess() && outcome.GetResult().GetMacValid();
    }

    GenerateDataKeyResult spoolKey(const Aws::String& keyId) const {
        GenerateDataKeyRequest request;
        request.SetKeyId(keyId);
        request.SetNumberOfBytes(32);
        auto outcome = kms_.GenerateDataKey(request);
        if (!outcome.IsSuccess()) {
            std::cerr << "no spool key: " << outcome.GetError().GetExceptionName() << std::endl;
        }
        return outcome.GetResultWithOwnership();
    }

    void forgetAlias(const Aws::String& alias) const {
        kms_.DeleteAlias(DeleteAliasRequest().WithAliasName(alias));
    }

private:
    Aws::KMS::KMSClient kms_;
};

}  // namespace northquay
