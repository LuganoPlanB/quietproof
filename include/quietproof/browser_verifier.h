// Copyright (C) 2026 Plan-B Foundation
// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef QUIETPROOF_BROWSER_VERIFIER_H_
#define QUIETPROOF_BROWSER_VERIFIER_H_

#include "poksig/verifier.h"
#include "quietproof/browser.h"
#include "quietproof/chain_state.h"

namespace proofs {
// Browser policy is independent input. Proof metadata never fills these fields.
struct QuietProofBrowserPolicy {
  QuietProofNetwork network = static_cast<QuietProofNetwork>(255);
  std::string verifier, purpose, provider;
  std::array<uint8_t, 32> message_hash{};
  std::vector<uint8_t> expected_request;
  uint64_t max_lifetime = 0, min_confirmations = 0, minimum_total = 0;
  uint64_t max_observation_age = 0;
  // Keep original aggregate field order for existing source consumers.
  bool allow_signature_possession = false;
};
inline bool DecodeQuietProofBrowserPolicy(const std::vector<uint8_t>& bytes,
                                         QuietProofBrowserPolicy* output) {
  if (!output || bytes.size() > 8192) return false;
  QuietProofReader r(bytes); uint8_t magic[4], mode, selected;
  QuietProofBrowserPolicy p;
  if (!r.bytes(magic, 4) || std::memcmp(magic, "QWP2", 4) ||
      !r.u8(&selected) || selected != 1 || !r.u8(&mode) || mode != 0 ||
      !r.u64(&p.max_lifetime) || !p.max_lifetime || p.max_lifetime > 86400 ||
      !r.u64(&p.min_confirmations) || !r.u64(&p.minimum_total) ||
      p.minimum_total > kQuietProofMaxMoneySats || !r.u64(&p.max_observation_age) ||
      !p.max_observation_age || p.max_observation_age > 300 ||
      !r.text(&p.provider, 256)) return false;
  p.allow_signature_possession = true;
  uint32_t count;
  if (!r.u32(&count) || !count || count > kQuietProofMaxStatementBytes || count != r.left()) return false;
  p.expected_request.resize(count);
  QuietProofSignatureStatementV4 request;
  if (!r.bytes(p.expected_request.data(), count) ||
      !DecodeQuietProofSignatureStatement(p.expected_request, &request)) return false;
  p.network = request.network;
  p.verifier = request.verifier;
  p.purpose = request.purpose;
  p.message_hash = request.bip322_message_hash;
  if (r.left() || (p.network != QuietProofNetwork::kMainnet && p.network != QuietProofNetwork::kSignet)) return false;
  *output = std::move(p); return true;
}

// These outcomes deliberately have no strict valid_current/valid_historical.
enum class QuietProofBrowserCrypto : uint8_t { kNotChecked, kValid, kInvalid };
enum class QuietProofBrowserPolicyResult : uint8_t { kMatched = 1, kRejected, kExpired };
enum class QuietProofExplorerResult : uint8_t { kUnavailable, kReportedUnspent, kReportedSpent, kInconclusive };
struct QuietProofBrowserOutcome {
  QuietProofBrowserCrypto crypto = QuietProofBrowserCrypto::kNotChecked;
  QuietProofBrowserPolicyResult policy = QuietProofBrowserPolicyResult::kMatched;
  QuietProofExplorerResult explorer = QuietProofExplorerResult::kUnavailable;
  uint64_t total_sats = 0;
};

namespace quietproof_detail {
template <class Operation> struct BrowserSignatureBinding;
}

// One immutable proof/policy context, with external linkage for existing
// cross-TU callers. Public operations accept no cryptographic callbacks.
// Signature preparation binds its local implementation once; subsequent
// operations use that binding even when the context crosses a TU boundary.
class QuietProofBrowserVerification {
 public:
  enum class Phase { kEmpty, kPrepared, kVerified, kFinished };
 private:
  template <class Operation> friend struct quietproof_detail::BrowserSignatureBinding;
  bool PrepareSignature(std::vector<uint8_t> bytes, QuietProofBrowserPolicy policy,
                        uint64_t now) {
    phase_ = Phase::kEmpty; outcome_ = {}; error_ = ""; unsupported_ = false;
    signature_bytes_.clear(); metadata_.clear();
    policy_ = std::move(policy); statement_ = {};
    if (!policy_.allow_signature_possession) return Fail("Signature mode not allowed");
    if (!signature_enabled_ || !signature_supported_ || !signature_verify_) {
      unsupported_ = true; return Fail("signature_mode_disabled");
    }
    QuietProofSignatureStatementV4 expected;
    if (policy_.expected_request.empty() ||
        !DecodeQuietProofSignatureStatement(policy_.expected_request, &expected))
      return Fail("Independently retained signature request required");
    QuietProofSignatureEnvelopeMetadataV4 m;
    QuietProofSignatureEnvelopeError error;
    if (!InspectQuietProofSignatureEnvelope(bytes, &m, &error)) {
      unsupported_ = error == QuietProofSignatureEnvelopeError::kUnsupported;
      return Fail(QuietProofSignatureEnvelopeErrorName(error));
    }
    if (m.request != policy_.expected_request) return Fail("Expected request mismatch");
    if (!signature_supported_(bytes, &error)) {
      unsupported_ = true; return Fail(QuietProofSignatureEnvelopeErrorName(error));
    }
    // The common projection is used only for public policy/UTXO evidence.
    // Cryptography and metadata always use the retained canonical v4 bytes.
    statement_ = expected;
    created_at_ = m.proof_created_at;
    if (expected.has_snapshot) {
      unsupported_ = true; return Fail("Unsupported snapshot mode");
    }
    if (!PolicyMatches(now)) return false;
    if (!QuietProofBrowserInspect(bytes, true, &metadata_)) return Fail("Invalid metadata");
    signature_bytes_ = std::move(bytes);
    phase_ = Phase::kPrepared; return true;
  }
 public:
  bool Verify(uint64_t now) {
    if (phase_ != Phase::kPrepared) return Fail("Invalid verification phase");
    phase_ = Phase::kFinished;
    if (!PolicyMatches(now)) return false;
    PoKSigError error;
    const bool valid = signature_verify_(policy_.expected_request,
        PoKSigProofV1{std::move(signature_bytes_)}, now, {true}, &error);
    if (!valid && (error == PoKSigError::kUnsupportedResources ||
        error == PoKSigError::kSignatureModeDisabled || error == PoKSigError::kUnsupported)) {
      unsupported_ = true; return Fail(PoKSigErrorName(error));
    }
    outcome_.crypto = valid ? QuietProofBrowserCrypto::kValid : QuietProofBrowserCrypto::kInvalid;
    if (outcome_.crypto == QuietProofBrowserCrypto::kValid) phase_ = Phase::kVerified;
    return true;
  }
  bool RecheckPolicy(uint64_t now) {
    if (!PolicyMatches(now)) { phase_ = Phase::kFinished; return false; }
    return true;
  }
  bool Evaluate(const std::vector<uint8_t>& bytes, uint64_t now) {
    if (phase_ != Phase::kVerified) return Fail("Invalid evidence phase");
    phase_ = Phase::kFinished; // Every attempt consumes this phase, including malformed evidence.
    if (!PolicyMatches(now)) return false;
    outcome_.explorer = QuietProofExplorerResult::kInconclusive;
    if (bytes.size() > 4096 || policy_.provider.empty()) return Fail("Unavailable or oversized explorer evidence");
    QuietProofReader r(bytes); uint8_t magic[4], network; uint16_t count;
    std::string provider; uint64_t observed, before_height, after_height;
    std::array<uint8_t,32> before{}, after{};
    if (!r.bytes(magic, 4) || std::memcmp(magic, "QWE1", 4) ||
        !r.text(&provider, 256) || !r.u64(&observed) || !r.u8(&network) ||
        !r.bytes(before.data(), 32) || !r.u64(&before_height) ||
        !r.bytes(after.data(), 32) || !r.u64(&after_height) || !r.u16(&count) ||
        count != statement_.claims.size()) return Fail("Malformed explorer evidence");
    bool inconclusive = provider != policy_.provider || network != static_cast<uint8_t>(policy_.network) ||
        observed > now || now - observed > policy_.max_observation_age ||
        QuietProofAllZero(before) || before != after || before_height != after_height;
    bool spent = false; uint64_t total = 0;
    for (const auto& claim : statement_.claims) {
      std::array<uint8_t,32> txid{}; uint32_t vout; uint8_t status, best_chain;
      uint64_t amount, confirmations; uint16_t script_size;
      if (!r.bytes(txid.data(), 32) || !r.u32(&vout) || !r.u8(&status) || status > 4 ||
          !r.u64(&amount) || !r.u16(&script_size) || script_size > 25 || script_size > r.left())
        return Fail("Malformed claim observation");
      std::vector<uint8_t> script(script_size);
      if (!r.bytes(script.data(), script.size()) || !r.u64(&confirmations) ||
          !r.u8(&best_chain) || best_chain > 1) return Fail("Malformed claim observation");
      const bool matches = txid == claim.txid && vout == claim.vout && amount == claim.amount_sats &&
                           QuietProofMatchesScript(claim, script);
      if (!matches || status > 1 || !best_chain) inconclusive = true;
      if (matches && status == 1) spent = true;
      if (matches && status == 0) {
        if (confirmations < policy_.min_confirmations ||
            (before_height != UINT64_MAX && confirmations > before_height + 1)) inconclusive = true;
        total += claim.amount_sats; // Core validation already bounds the aggregate by MAX_MONEY.
      }
    }
    if (r.left()) return Fail("Trailing explorer evidence");
    if (!spent && total < policy_.minimum_total) inconclusive = true;
    outcome_.total_sats = total;
    // Mismatched/stale/network/provider data cannot assert even a spent result.
    outcome_.explorer = inconclusive ? QuietProofExplorerResult::kInconclusive :
        spent ? QuietProofExplorerResult::kReportedSpent : QuietProofExplorerResult::kReportedUnspent;
    return true;
  }
  Phase phase() const { return phase_; }
  const QuietProofBrowserOutcome& outcome() const { return outcome_; }
  const std::vector<uint8_t>& metadata() const { return metadata_; }
  const char* error() const { return error_; }
  bool unsupported() const { return unsupported_; }
 private:
  bool Fail(const char* error) { error_ = error; return false; }
  bool PolicyMatches(uint64_t now) {
    const auto& s = statement_;
    if (policy_.expected_request.empty() ||
        (policy_.network != QuietProofNetwork::kMainnet && policy_.network != QuietProofNetwork::kSignet) ||
        s.network != policy_.network || s.verifier != policy_.verifier || s.purpose != policy_.purpose ||
        s.bip322_message_hash != policy_.message_hash ||
        !policy_.max_lifetime || policy_.max_lifetime > 86400 ||
        s.expires_at - s.not_before > policy_.max_lifetime || created_at_ > now) {
      outcome_.policy = QuietProofBrowserPolicyResult::kRejected;
      return Fail("Expected request or independent policy mismatch");
    }
    if (now < s.not_before || now >= s.expires_at) {
      outcome_.policy = QuietProofBrowserPolicyResult::kExpired;
      return Fail("Request is not active or has expired");
    }
    return true;
  }
  Phase phase_ = Phase::kEmpty;
  QuietProofSignatureStatementV4 statement_;
  uint64_t created_at_ = 0;
  QuietProofBrowserPolicy policy_;
  QuietProofBrowserOutcome outcome_;
  std::vector<uint8_t> metadata_;
  const char* error_ = "";
  bool unsupported_ = false;
  std::vector<uint8_t> signature_bytes_;
  bool signature_enabled_ = false;
  bool (*signature_supported_)(const std::vector<uint8_t>&,
                              QuietProofSignatureEnvelopeError*) = nullptr;
  bool (*signature_verify_)(const std::vector<uint8_t>&, const PoKSigProofV1&,
                           uint64_t, PoKSigOptionsV1, PoKSigError*) = nullptr;
};

namespace quietproof_detail {
// This template has one capability-independent definition. Its Operation type
// has TU-local identity, so enabled and disabled bindings cannot be merged by
// the linker. The context's layout and every non-template member remain equal
// in base-only and signature-enabled consumers.
template <class Operation> struct BrowserSignatureBinding {
  static bool Prepare(QuietProofBrowserVerification& context,
      std::vector<uint8_t> bytes, QuietProofBrowserPolicy policy, uint64_t now) {
    context.signature_enabled_ = Operation::kEnabled;
    context.signature_supported_ = &Operation::Supported;
    context.signature_verify_ = &Operation::Verify;
    return context.PrepareSignature(std::move(bytes), std::move(policy), now);
  }
};
namespace {
struct BrowserLocalSignatureOperation {
  static constexpr bool kEnabled = kQuietProofSignatureModeEnabled;
  static bool Supported(const std::vector<uint8_t>& bytes,
                        QuietProofSignatureEnvelopeError* error) {
    return QuietProofSignatureEnvelopeSupported(bytes, error);
  }
  static bool Verify(const std::vector<uint8_t>& request, const PoKSigProofV1& proof,
                     uint64_t now, PoKSigOptionsV1 options, PoKSigError* error) {
    return PoKSigVerifyProof(request, proof, now, options, error);
  }
};
}  // namespace
}  // namespace quietproof_detail

// Explicit local signature operation; proof metadata never supplies capability.
// The existing context constructor, scalar Prepare and Verify APIs stay intact.
static inline bool PrepareQuietProofBrowserSignature(
    QuietProofBrowserVerification* context, std::vector<uint8_t> bytes,
    QuietProofBrowserPolicy policy, uint64_t now) {
  return context && quietproof_detail::BrowserSignatureBinding<
      quietproof_detail::BrowserLocalSignatureOperation>::Prepare(
          *context, std::move(bytes), std::move(policy), now);
}
}  // namespace proofs
#endif
