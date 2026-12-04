#include "wallet_session.h"

namespace quietproof::gui {
std::string WalletSessionResult::Message() const {
  if (status == WalletSessionStatus::Canceled) return "Proof generation canceled.";
  if (status == WalletSessionStatus::Proved) return "Proof cryptographically verified against the exact reviewed request. Current chain state has not been checked.";
  return error.message;
}
std::unique_ptr<WalletSessionResult> NodeProbeWorker::PollWallet() {
  std::lock_guard lock(mutex_);
  if (wallet_result_ && canceled_.load() && wallet_result_->verified) {
    wallet_result_->verified.reset(); wallet_result_->status = WalletSessionStatus::Canceled;
  }
  return std::move(wallet_result_);
}
}  // namespace quietproof::gui
