#include "proof_session.h"
namespace quietproof::gui {
const char* ProofStageName(ProofStage stage) {
  switch (stage) {
    case ProofStage::Preflight: return "Rechecking request and wallet";
    case ProofStage::Unlock: return "Unlocking selected wallet";
    case ProofStage::Validation: return "Validating request-matching key";
    case ProofStage::Prove: return "Generating proof";
    case ProofStage::Completion: return "Proof cryptographically verified";
    case ProofStage::Verify: return "Verifying exact reviewed request and proof";
  }
  return "Proof work";
}
const char* ProofPhaseName(ProofPhase phase) {
  switch (phase) {
    case ProofPhase::None: return "";
    case ProofPhase::Circuit: return "building circuit";
    case ProofPhase::Inputs: return "preparing proof inputs";
    case ProofPhase::Commitment: return "computing commitment";
    case ProofPhase::Generation: return "generating proof";
    case ProofPhase::Serialization: return "serializing proof";
  }
  return "";
}
std::optional<ProofEvent> NodeProbeWorker::PollProgress() {
  std::lock_guard lock(mutex_);
  auto value = progress_; progress_.reset(); return value;
}
}  // namespace quietproof::gui
