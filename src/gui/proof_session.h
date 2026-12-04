#pragma once

#include "wallet_session.h"

namespace quietproof::gui {
struct SignatureJob {
  uint64_t revision;
  std::shared_ptr<const LoadedRequest> request;
  std::filesystem::path receipt_path;
};
using ProofProgress = std::function<void(const ProofEvent&)>;
WalletSessionResult RunSignatureSession(const SignatureJob&, const std::function<bool()>& canceled,
    const std::function<int64_t()>& clock, const ProofProgress& progress = {});
}  // namespace quietproof::gui
