// Copyright (C) 2026 Plan-B Foundation
// SPDX-License-Identifier: GPL-3.0-or-later

// libc++ supports customizing its fatal termination handler. In a worker a
// fatal STL precondition/allocation failure traps and discards the instance;
// it must not drag diagnostic FILE operations into the browser import surface.
#define _LIBCPP_VERBOSE_ABORT(...) __builtin_trap()

#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <map>
#include <wasi/api.h>

#include "quietproof/browser.h"
#include "quietproof/browser_verifier.h"
#include "quietproof/acceptance.h"
#include "quietproof/bip322_import.h"
#include "quietproof/bitcoin_message_import.h"
#include "quietproof/signature_address.h"
#include "poksig/prover.h"
#include "util/crypto.h"

// Compiled libc++ routines use the same overridable fatal handler.
namespace std { inline namespace _LIBCPP_ABI_NAMESPACE {
[[noreturn]] void __libcpp_verbose_abort(const char*, ...) noexcept {
  __builtin_trap();
}
} }

// No exceptions are enabled. Exhaustion is a fatal worker failure; replace the
// standard allocator's diagnostic abort path with a WebAssembly trap.
void* operator new(size_t size) {
  if (void* pointer = std::malloc(size ? size : 1)) return pointer;
  __builtin_trap();
}
void* operator new[](size_t size) { return ::operator new(size); }

namespace {
std::map<void*, uint32_t> allocations;
std::vector<uint8_t> result;
const char* last_error = "";
std::unique_ptr<proofs::QuietProofBrowserVerification> verification;
uint32_t context_id = 0;
bool realtime(uint64_t* seconds) {
  __wasi_timestamp_t now;
  if (__wasi_clock_time_get(__WASI_CLOCKID_REALTIME, 1000000, &now)) return false;
  *seconds = now / 1000000000;
  return true;
}
bool owned(const void* pointer, uint32_t size) {
  auto found = allocations.find(const_cast<void*>(pointer));
  return found != allocations.end() && size && size <= found->second;
}
uint32_t fail(const char* message, uint32_t status = 1) {
  result.clear();
  last_error = message;
  return status;
}
uint32_t verification_result() {
  const auto& out = verification->outcome();
  result.assign({'Q','W','R','1'});
  proofs::QuietProofAppendU32(&result, context_id);
  result.push_back(static_cast<uint8_t>(verification->phase()));
  result.push_back(static_cast<uint8_t>(out.crypto));
  result.push_back(static_cast<uint8_t>(out.policy));
  result.push_back(static_cast<uint8_t>(out.explorer));
  proofs::QuietProofAppendU64(&result, out.total_sats);
  // Only a cryptographically valid, policy-bound context exposes a fetchable
  // manifest. Failed/unverified contexts cannot trigger a provider lookup.
  if (verification->phase() == proofs::QuietProofBrowserVerification::Phase::kVerified) {
    const auto& metadata = verification->metadata();
    result.insert(result.end(), metadata.begin(), metadata.end());
  }
  return 0;
}
}  // namespace

extern "C" uint32_t quietproof_wasm_abi_version() { return 3; }
// Bit zero: existing key knowledge; bit one: signature possession. Neither
// inspection nor untrusted proof metadata can enable a compiled-out mode.
extern "C" uint32_t quietproof_wasm_capabilities() {
  return 1u | (proofs::kQuietProofSignatureModeEnabled ? 2u : 0u);
}
extern "C" uint32_t quietproof_wasm_profile_capabilities() {
  last_error = "";
  proofs::QuietProofBrowserProfileCapabilities(&result);
  return 0;
}

extern "C" void* quietproof_wasm_alloc(uint32_t size) {
  if (size == 0 || size > proofs::kQuietProofMaxEnvelopeBytes) return nullptr;
  void* pointer = std::malloc(size);
  if (pointer) allocations.emplace(pointer, size);
  return pointer;
}

extern "C" void quietproof_wasm_free(void* allocation) {
  auto found = allocations.find(allocation);
  if (found == allocations.end()) return;
  allocations.erase(found);
  std::free(allocation);
}

extern "C" const uint8_t* quietproof_wasm_result_data() { return result.data(); }
extern "C" uint32_t quietproof_wasm_result_size() { return result.size(); }
extern "C" const char* quietproof_wasm_error_data() { return last_error; }
extern "C" uint32_t quietproof_wasm_error_size() { return std::strlen(last_error); }

extern "C" void quietproof_wasm_reset() {
  verification.reset(); result.clear(); last_error = "";
}

extern "C" uint32_t quietproof_wasm_prepare(const uint8_t* proof, uint32_t proof_size,
                                           const uint8_t* policy, uint32_t policy_size) {
  quietproof_wasm_reset();
  if (context_id == UINT32_MAX) return fail("Context identifiers exhausted; recreate worker");
  ++context_id; // Invalidates all previous phases even on failed preparation.
  if (!owned(proof, proof_size) || proof_size > proofs::kQuietProofMaxEnvelopeBytes ||
      !owned(policy, policy_size) || policy_size > 8192) return fail("Invalid verification input");
  if (proofs::QuietProofIsPrivateReceiptInput(proof, proof_size)) return fail("private_receipt_input");
  if (proof_size >= 5 && proof[4] == 3)
    return fail("unsupported_posc_v3: issue a fresh v4 request, signature, receipt and proof", 5);
  proofs::QuietProofBrowserPolicy expected;
  if (!proofs::DecodeQuietProofBrowserPolicy(std::vector<uint8_t>(policy, policy + policy_size), &expected))
    return fail("Independent expected policy is required", 4);
  uint64_t now;
  if (!realtime(&now)) return fail("Browser clock unavailable", 3);
  verification = std::make_unique<proofs::QuietProofBrowserVerification>();
  bool prepared;
  if (proof_size >= 5 && proof[4] == proofs::kQuietProofSignatureStatementVersion) {
    prepared = proofs::PrepareQuietProofBrowserSignature(verification.get(),
        std::vector<uint8_t>(proof, proof + proof_size), std::move(expected), now);
  } else {
    proofs::QuietProofEnvelopeV1 envelope;
    if (!proofs::DecodeQuietProofEnvelope(std::vector<uint8_t>(proof, proof + proof_size), &envelope))
      return fail("Malformed or unsupported proof");
    prepared = verification->Prepare(std::move(envelope), std::move(expected), now);
  }
  if (!prepared)
    return fail(verification->error(), verification->unsupported() ? 5 : 4);
  return verification_result();
}

extern "C" uint32_t quietproof_wasm_signing_material(const uint8_t* input, uint32_t size) {
  quietproof_wasm_reset();
  if (!owned(input, size) || size > proofs::kQuietProofMaxStatementBytes) return fail("Invalid request");
  const std::vector<uint8_t> request(input, input + size);
  proofs::QuietProofSignatureStatementV4 statement;
  proofs::QuietProofSignatureInputsV1 inputs;
  if (!proofs::DecodeQuietProofSignatureStatement(request, &statement) ||
      !proofs::DeriveQuietProofSignatureInputs(request, &inputs))
    return fail("A supported v4 signature-custody request is required", 5);
  const auto address = proofs::QuietProofSignatureAddress(statement);
  result.assign(address.begin(), address.end());
  result.push_back('\n');
  const auto& message = inputs.profile.application_message;
  result.insert(result.end(), message.begin(), message.end());
  return 0;
}

// The request selects the signer, digest and circuit. Format selects only the
// wallet transport (0 = detect, 1 = Simple, 2 = Full, 3 = compact message).
extern "C" uint32_t quietproof_wasm_prove(const uint8_t* input, uint32_t size,
                                          const uint8_t* wallet, uint32_t length,
                                          uint32_t format) {
  quietproof_wasm_reset();
  if (!proofs::kQuietProofSignatureModeEnabled) return fail("signature_mode_disabled", 5);
  if (!owned(input, size) || size > proofs::kQuietProofMaxStatementBytes ||
      !owned(wallet, length) || length > 231 || format > 3) return fail("Invalid prover input");
  const std::vector<uint8_t> request(input, input + size);
  proofs::QuietProofSignatureStatementV4 statement;
  if (!proofs::DecodeQuietProofSignatureStatement(request, &statement))
    return fail("A canonical v4 signature-custody request is required");
  uint64_t now;
  const auto current = [&] { return realtime(&now) && now >= statement.not_before && now < statement.expires_at; };
  if (!current()) return fail("Request is outside its validity window", 4);
  const std::string signature(wallet, wallet + length);
  if (!format) {
    if (statement.signing_profile == proofs::QuietProofSigningProfile::kBitcoinMessageEcdsaV1) format = 3;
    else if (signature.starts_with("smp")) format = 1;
    else if (signature.starts_with("ful")) format = 2;
    else {
      std::vector<uint8_t> raw;
      if (!proofs::quietproof_detail::DecodeQuietProofSignatureBase64(signature, &raw) || raw.empty())
        return fail("Invalid wallet signature encoding");
      // The Simple witness starts with a two-item count. Full's fixed
      // transaction starts with version zero. Both importers validate all bytes.
      format = raw.front() == 2 ? 1 : 2;
    }
  }
  std::vector<uint8_t> receipt;
  bool imported = format == 3 ?
      proofs::ImportQuietProofBitcoinMessageSignature(request, signature, &receipt) :
      proofs::ImportQuietProofBip322Signature(request, format == 1 ?
          proofs::QuietProofBip322Format::kSimple : proofs::QuietProofBip322Format::kFull, signature, &receipt);
  if (!imported) return fail("Wallet signature does not authorize this request and signing profile");
  proofs::PoKSigOptionsV1 policy;
  policy.allow_signature_possession = true;
  proofs::PoKSigProofV1 proof;
  proofs::PoKSigError error;
  if (!proofs::PoKSigProveReceipt(request, receipt, &proof, policy, &error))
    return fail(proofs::PoKSigErrorName(error));
  if (!current()) return fail("Request expired during proving", 4);
  result = std::move(proof.bytes);
  return 0;
}

extern "C" uint32_t quietproof_wasm_verify(uint32_t context) {
  result.clear(); last_error = "";
  if (!verification || context != context_id) return fail("Stale verification context");
  if (verification->phase() != proofs::QuietProofBrowserVerification::Phase::kPrepared)
    return fail("Invalid verification phase");
  uint64_t now;
  if (!realtime(&now)) { verification.reset(); return fail("Browser clock unavailable", 3); }
  if (!verification->Verify(now)) return fail(verification->error(), verification->unsupported() ? 5 : 4);
  if (!realtime(&now)) { verification.reset(); return fail("Browser clock unavailable", 3); }
  if (!verification->RecheckPolicy(now)) return fail(verification->error(), 4);
  return verification_result();
}

extern "C" uint32_t quietproof_wasm_evaluate(uint32_t context, const uint8_t* input, uint32_t size) {
  result.clear(); last_error = "";
  if (!verification || context != context_id) return fail("Stale evidence context");
  if (!owned(input, size) || size > 4096) { verification.reset(); return fail("Invalid evidence buffer"); }
  uint64_t now;
  if (!realtime(&now)) { verification.reset(); return fail("Browser clock unavailable", 3); }
  if (!verification->Evaluate(std::vector<uint8_t>(input, input + size), now))
    return fail(verification->error());
  return verification_result();
}

// Input must belong to alloc and remain live for the call. Results/errors are
// borrowed until the next operation; callers copy before freeing input or
// issuing another operation. Failed calls always clear the previous result.
extern "C" uint32_t quietproof_wasm_create_request(const uint8_t* input,
                                                   uint32_t size) {
  result.clear(); last_error = "";
  if (!owned(input, size) || size > proofs::kQuietProofBrowserMaxOptionsBytes)
    return fail("Invalid request options buffer");
  const std::vector<uint8_t> bytes(input, input + size);
  if (bytes.size() >= 4 && !std::memcmp(bytes.data(), "QWC2", 4))
    return fail("Unsupported signature options: select an explicit v4 profile", 5);
  if (bytes.size() >= 4 && !std::memcmp(bytes.data(), "QWC3", 4)) {
    proofs::QuietProofSignatureChallengeOptions options;
    std::vector<proofs::QuietProofClaimV1> claims;
    if (!proofs::DecodeQuietProofBrowserSignatureOptions(bytes, &options, &claims))
      return fail("Malformed signature request options");
    if (!proofs::kQuietProofSignatureModeEnabled) return fail("signature_mode_disabled", 5);
    proofs::QuietProofSignatureStatementV4 statement;
    proofs::QuietProofSignatureChallengeError error;
    if (!proofs::quietproof_detail::CreateQuietProofSignatureChallengeWithSources(
          claims, options, &statement, &error, realtime,
          [](uint8_t* data, size_t count) { return __wasi_random_get(data, count); })) {
      using Error = proofs::QuietProofSignatureChallengeError;
      return fail(proofs::QuietProofSignatureChallengeErrorName(error),
          error == Error::kRandom ? 2 : error == Error::kClock ? 3 : 1);
    }
    if (!proofs::EncodeQuietProofSignatureStatement(statement, &result))
      return fail("Signature request encoding failed");
    return 0;
  }
  proofs::QuietProofChallengeOptions options;
  std::vector<proofs::QuietProofClaimV1> claims;
  if (!proofs::DecodeQuietProofBrowserOptions(bytes, &options, &claims))
    return fail("Malformed request options");
  proofs::QuietProofStatementV1 statement;
  proofs::QuietProofChallengeError error;
  const auto clock = [](uint64_t* seconds) {
    __wasi_timestamp_t now;
    if (__wasi_clock_time_get(__WASI_CLOCKID_REALTIME, 1000000, &now)) return false;
    *seconds = now / 1000000000;
    return true;
  };
  const auto random = [](uint8_t* bytes, size_t count) {
    return __wasi_random_get(bytes, count);
  };
  if (!proofs::quietproof_detail::CreateQuietProofChallengeWithSources(
          claims, options, &statement, &error, clock, random)) {
    if (error == proofs::QuietProofChallengeError::kRandom)
      return fail("Secure randomness unavailable", 2);
    if (error == proofs::QuietProofChallengeError::kClock)
      return fail("Browser clock unavailable", 3);
    return fail("Invalid request options or claims");
  }
  if (!proofs::EncodeQuietProofStatement(statement, &result))
    return fail("Request encoding failed");
  return 0;
}

extern "C" uint32_t quietproof_wasm_inspect(const uint8_t* input, uint32_t size,
                                           uint32_t proof) {
  result.clear(); last_error = "";
  const size_t maximum = proof ? proofs::kQuietProofMaxEnvelopeBytes :
                                proofs::kQuietProofMaxStatementBytes;
  if (proof > 1 || !owned(input, size) || size > maximum)
    return fail("Invalid inspection buffer");
  const std::vector<uint8_t> bytes(input, input + size);
  if (bytes.size() >= 5 && bytes[4] == 3)
    return fail("unsupported_posc_v3: issue a fresh v4 request, signature, receipt and proof", 5);
  if (bytes.size() >= 5 && bytes[4] == proofs::kQuietProofSignatureStatementVersion) {
    proofs::QuietProofSignatureStatementV4 statement;
    proofs::QuietProofDecodeError error;
    bool supported;
    if (proof) {
      proofs::QuietProofSignatureEnvelopeMetadataV4 metadata;
      proofs::QuietProofSignatureEnvelopeError envelope_error;
      supported = proofs::InspectQuietProofSignatureEnvelope(bytes, &metadata, &envelope_error);
      error = envelope_error == proofs::QuietProofSignatureEnvelopeError::kUnsupported ?
          proofs::QuietProofDecodeError::kUnsupported : proofs::QuietProofDecodeError::kMalformed;
    } else supported = proofs::DecodeQuietProofSignatureStatement(bytes, &statement, &error);
    if (!supported && error == proofs::QuietProofDecodeError::kUnsupported)
      return fail("Unsupported v4 signing profile, version or kind", 5);
  }
  if (!proofs::QuietProofBrowserInspect(bytes, proof, &result))
    return fail("Malformed request or proof");
  return 0;
}

// Caller owns a 72-byte allocation: entropy[32], untrusted realtime_ns[8]
// (little endian), then SDK SHA256(entropy || realtime_ns)[32]. Returns
// 0=success, 1=invalid output size, 2=entropy unavailable, 3=clock unavailable.
// Output is cleared on host failure; there is no fallback entropy or clock.
extern "C" uint32_t quietproof_wasm_smoke(uint8_t* output, uint32_t size) {
  result.clear(); last_error = "";
  if (!owned(output, size) || size != 72) return 1;
  std::memset(output, 0, size);
  std::array<uint8_t, 40> input{};
  if (__wasi_random_get(input.data(), 32) != 0) return 2;
  __wasi_timestamp_t now = 0;
  if (__wasi_clock_time_get(__WASI_CLOCKID_REALTIME, 1000000, &now) != 0)
    return 3;
  for (uint32_t i = 0; i < 8; ++i)
    input[32 + i] = static_cast<uint8_t>(now >> (8 * i));
  proofs::SHA256 hash;
  hash.Update(input.data(), input.size());
  hash.DigestData(output + input.size());
  std::memcpy(output, input.data(), input.size());
  return 0;
}
