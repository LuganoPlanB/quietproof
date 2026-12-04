#pragma once

#include "node_probe.h"
#include "request_review.h"
#include "proof_output.h"

#include <functional>
#include <span>

namespace quietproof::gui {
enum class WalletSessionStatus { Failed, Canceled, Proved };
struct WalletSessionResult {
  uint64_t revision = 0;
  WalletSessionStatus status = WalletSessionStatus::Failed;
  proofs::BitcoinRpcError error;
  std::shared_ptr<const VerifiedProof> verified;
  std::string Message() const;
};
}  // namespace quietproof::gui
