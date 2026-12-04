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
#ifndef PRIVACY_PROOFS_ZK_LIB_QUIETPROOF_BITCOIN_RPC_H_
#define PRIVACY_PROOFS_ZK_LIB_QUIETPROOF_BITCOIN_RPC_H_

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "quietproof/chain_state.h"

namespace proofs {
enum class BitcoinRpcErrorCode {
  kNone, kConfiguration, kCookie, kAuthentication, kConnection, kTimeout,
  kResponseTooLarge, kHttp, kRpc, kMalformed, kWrongNetwork,
  kInvalidAddress, kUnsupportedScript, kScanBusy, kScanIncomplete,
  kInconclusive, kWalletLocked, kWrongPassphrase, kUnsupportedWallet
};
struct BitcoinRpcError {
  BitcoinRpcErrorCode code = BitcoinRpcErrorCode::kNone;
  int http_status = 0;
  std::optional<int64_t> rpc_code;
  std::string message;  // Bounded, library-authored diagnostic; no server text.
};
struct BitcoinCoreRpcConfig {
  explicit BitcoinCoreRpcConfig(QuietProofNetwork expected) : network(expected) {}
  QuietProofNetwork network;
  std::string rpc_url;
  std::string rpc_cookie;
  std::string rpc_datadir;
  std::chrono::milliseconds connect_timeout{5000};
  std::chrono::milliseconds rpc_timeout{30000};
  std::chrono::milliseconds scan_timeout{600000};
};
// Nonsecret resolved settings. Performs no RPC or cookie reads; the transport
// reopens the cookie for each call so node restarts/rotation remain supported.
struct BitcoinRpcSettings {
  std::string url;
  std::string cookie_path;
};
bool ResolveBitcoinRpcSettings(const BitcoinCoreRpcConfig&, BitcoinRpcSettings*,
                               BitcoinRpcError* = nullptr);
struct BitcoinRpcKeyMatch {
  std::array<uint8_t, 20> program{};
  std::vector<QuietProofScriptKind> script_kinds;
};
struct BitcoinRpcWalletProbe {
  std::string name;
  std::optional<bool> private_keys_enabled;
  std::optional<bool> descriptor_wallet;
  std::optional<bool> external_signer;
  std::optional<bool> request_matches;
  BitcoinRpcError error;
};
struct BitcoinRpcProbe {
  bool authenticated = false;
  std::optional<uint64_t> version;
  std::optional<std::string> chain;
  std::optional<bool> network_matches;
  std::optional<bool> syncing;
  bool wallets_listed = false;
  std::vector<BitcoinRpcWalletProbe> wallets;
};
struct BitcoinUtxoQuery {
  std::string address;
  uint64_t min_confirmations = 1;
  // Explicit loaded wallet name (1..1024 UTF-8 bytes, no controls). Wallet mode
  // reflects tracked outputs and Core's locked/immature-coin exclusions; it is
  // not exhaustive address discovery. Watch-only outputs remain eligible.
  std::optional<std::string> wallet;
};
struct BitcoinUtxo {
  QuietProofClaimV1 claim;
  uint64_t confirmations = 0;
};
struct BitcoinUtxoDiscovery {
  QuietProofNetwork network = static_cast<QuietProofNetwork>(0xff);
  std::vector<BitcoinUtxo> outputs;
  // Current recheck observation when current_rechecked; otherwise scan snapshot
  // or the tip observed before querying the wallet (wallet results are not atomic).
  std::array<uint8_t, 32> observed_block{};
  uint64_t observed_height = 0;
  std::optional<std::array<uint8_t, 32>> scan_block;
  std::optional<uint64_t> scan_height;
  std::size_t excluded_below_min_confirmations = 0;
  bool current_rechecked = false;
  // Empty, excessive, or aggregate-overflow sets are returned without selection
  // and without current rechecks; callers must honor these flags.
  bool challenge_compatible = false;
  std::string incompatibility;
};
// Instances are sequential/non-thread-safe. Construction performs no network I/O.
// On failure Discover leaves output unchanged and sets a redacted error.
class BitcoinCoreRpc final : public QuietProofChainProvider {
 public:
  explicit BitcoinCoreRpc(BitcoinCoreRpcConfig config);
  ~BitcoinCoreRpc() override;
  BitcoinCoreRpc(const BitcoinCoreRpc&) = delete;
  BitcoinCoreRpc& operator=(const BitcoinCoreRpc&) = delete;
  bool Discover(const BitcoinUtxoQuery&, BitcoinUtxoDiscovery*,
                BitcoinRpcError* = nullptr);
  // Nonsecret capability probe: never unlocks or invokes key export.
  // Returns partial observations on failure. Total budget is 1..60000 ms;
  // each call is bounded by remaining time and configured transport timeouts.
  // Inspects at most 16 loaded wallets. Instances remain sequential.
  bool Probe(const std::optional<BitcoinRpcKeyMatch>&, BitcoinRpcProbe*,
             BitcoinRpcError* = nullptr,
             std::chrono::milliseconds budget = std::chrono::milliseconds(10000));
  // Explicit signature-possession operation. wallet is always selected, including
  // the unnamed wallet. Only a canonical request is accepted: no raw transaction,
  // digest, real input, amount or signing options can be supplied by the caller.
  // Returns a private .qpa receipt after strict request-bound preverification.
  // Never exports keys, unlocks, funds or broadcasts. Output is unchanged on
  // failure/cancellation; callbacks are checked between bounded RPC calls.
  bool AuthorizeSignature(const std::string& wallet,
                        const std::vector<uint8_t>& expected_request,
                        std::vector<uint8_t>* private_receipt,
                        BitcoinRpcError* = nullptr,
                        const std::function<bool()>& stop = {});
  QuietProofProviderKind kind() const override;
  QuietProofChainEvidence Lookup(const QuietProofChainRequest&) override;
  QuietProofNodeState ObserveNodeState() override;

 private:
  class Impl;
  std::unique_ptr<Impl> impl_;
};
}  // namespace proofs
#endif
