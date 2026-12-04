// Copyright (C) 2026 Plan-B Foundation
// designed, written and maintained by Denis Roio
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published
// by the Free Software Foundation, either version 3 of the License,
// or (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.
#ifndef PRIVACY_PROOFS_ZK_LIB_QUIETPROOF_VERIFIER_H_
#define PRIVACY_PROOFS_ZK_LIB_QUIETPROOF_VERIFIER_H_
#include <limits>
#include "quietproof/chain_state.h"
#include <functional>
namespace proofs {
struct QuietProofReplayPolicy { uint64_t now = 0; uint64_t max_lifetime = 0; std::string verifier; std::string purpose; std::function<bool(const std::array<uint8_t, 32>&)> nonce_seen; std::function<bool(const std::array<uint8_t, 32>&)> consume_nonce; };
enum class QuietProofVerifyResult : uint8_t { kInvalidProof, kMalformedStatement, kUnsupported, kStateInconclusive, kSpentAtSnapshot, kStaleSnapshot, kBridgeRejected, kValidHistorical, kValidCurrent };
inline const char* QuietProofVerifyResultName(QuietProofVerifyResult r) { switch(r) { case QuietProofVerifyResult::kInvalidProof:return "invalid_proof"; case QuietProofVerifyResult::kMalformedStatement:return "malformed_statement"; case QuietProofVerifyResult::kUnsupported:return "unsupported"; case QuietProofVerifyResult::kStateInconclusive:return "state_inconclusive"; case QuietProofVerifyResult::kSpentAtSnapshot:return "spent_at_snapshot"; case QuietProofVerifyResult::kStaleSnapshot:return "stale_snapshot"; case QuietProofVerifyResult::kBridgeRejected:return "bridge_rejected"; case QuietProofVerifyResult::kValidHistorical:return "valid_historical"; case QuietProofVerifyResult::kValidCurrent:return "valid_current"; } return "invalid_proof"; }
inline int QuietProofVerifyExitCode(QuietProofVerifyResult r) { switch(r) { case QuietProofVerifyResult::kValidCurrent: return 0; case QuietProofVerifyResult::kValidHistorical: return 1; case QuietProofVerifyResult::kSpentAtSnapshot: return 3; case QuietProofVerifyResult::kStaleSnapshot: return 4; case QuietProofVerifyResult::kStateInconclusive: return 5; case QuietProofVerifyResult::kBridgeRejected: return 6; case QuietProofVerifyResult::kMalformedStatement: return 65; case QuietProofVerifyResult::kUnsupported: return 66; case QuietProofVerifyResult::kInvalidProof: return 67; } return 67; }
struct QuietProofVerification { QuietProofVerifyResult result = QuietProofVerifyResult::kMalformedStatement; std::vector<QuietProofChainEvidence> claims; uint64_t total_sats = 0; };
}  // namespace proofs
#endif
