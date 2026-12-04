// Copyright (C) 2026 Plan-B Foundation
// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef PRIVACY_PROOFS_ZK_LIB_QUIETPROOF_CHALLENGE_H_
#define PRIVACY_PROOFS_ZK_LIB_QUIETPROOF_CHALLENGE_H_

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <limits>
#include <string>
#include <utility>
#include <vector>

#include "quietproof/statement.h"
#include "util/randombytes.h"

namespace proofs {

struct QuietProofChallengeOptions {
  // Callers must select a network explicitly; this is not a v1 network ID.
  QuietProofNetwork network = static_cast<QuietProofNetwork>(0xff);
  std::string verifier;
  std::string purpose;
  std::string message;
  uint64_t lifetime_seconds = 300;
};
}  // namespace proofs
#endif
