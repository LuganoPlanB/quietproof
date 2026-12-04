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

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <csignal>
#include <exception>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>
#include <utility>
#include <vector>

#include "proof_progress.h"
#ifdef QUIETPROOF_HAS_RPC
#include "quietproof/bitcoin_rpc.h"
#endif
#include "quietproof/challenge.h"
#include "quietproof/signature_challenge.h"
#include "quietproof/bip322_import.h"
#include "quietproof/bitcoin_message_import.h"
#include "quietproof/signature_address.h"
#include "quietproof/signature_verifier.h"
#include "poksig/prover.h"
#include "quietproof/nonce_store.h"
#include "quietproof/verifier.h"
#include "cli/json.hpp"

namespace {

constexpr int kUsage = 64;
constexpr int kData = 65;
constexpr int kUnsupported = 66;
constexpr int kSoftware = 70;
constexpr int kIoError = 74;
constexpr uint64_t kDefaultLifetimeSeconds = 300;
constexpr uint64_t kMaximumLifetimeSeconds = 86400;
constexpr const char* kDefaultVerifier = "unscoped";
constexpr const char* kDefaultPurpose = "proof-of-funds";

using Options = std::map<std::string, std::vector<std::string>>;

void SecureErase(void* pointer, size_t size) {
  volatile uint8_t* bytes = static_cast<volatile uint8_t*>(pointer);
  while (size-- != 0) *bytes++ = 0;
}

void PrintUsage(std::ostream& output) {
  output
      << "usage:\n"
      << "  quietproof challenge create --network NETWORK [--verifier ID] "
         "[--purpose PURPOSE] [--message TEXT] (--address ADDRESS | --claim "
         "TXID:VOUT:SATOSHIS:PROGRAM [--claim ...]) --output REQUEST\n"
      << "  quietproof utxos --network NETWORK --address ADDRESS [RPC OPTIONS]\n"
      << "  quietproof prove --request REQUEST --output PROOF [--network NETWORK] [RPC OPTIONS] [--rpc-wallet NAME] [--address ADDRESS]\n"
      << "  quietproof verify PROOF [--verifier ID] "
         "[--purpose PURPOSE] --nonce-store FILE [--min-confirmations N] "
         "[--minimum-total-sats N] [--max-lifetime SECONDS] [--network NETWORK]\n"
      << "  quietproof inspect FILE\n"
      << "Proof mode defaults to signature-possession (PoSC). Standard builds include it.\n"
      << "  quietproof challenge create [--signing-kind p2pkh|p2wpkh] [--signing-profile bitcoin-message-ecdsa-v1|bip322-ecdsa-v1] [CHALLENGE OPTIONS]\n"
      << "    PoSC uses v4 only. P2PKH defaults to Bitcoin Signed Message; P2WPKH defaults to BIP322.\n"
      << "    P2PKH BIP322 Full requires explicit --signing-profile bip322-ecdsa-v1.\n"
      << "    Mixed script kinds require both --signing-kind and --signing-profile.\n"
      << "  quietproof authorize --request REQUEST --receipt-output PRIVATE.qpa --rpc-wallet NAME [RPC OPTIONS]\n"
      << "  quietproof signing-material --request REQUEST --output MESSAGE.txt [--network NETWORK] [--address ADDRESS]\n"
      << "  quietproof import-signature --request REQUEST --signature-input PRIVATE --signature-format bitcoin-message|bip322-simple|bip322-full|sparrow-json --receipt-output PRIVATE.qpa [--network NETWORK] [--address ADDRESS]\n"
      << "  quietproof prove --request REQUEST --output PUBLIC.qpf (--receipt-input PRIVATE.qpa | --rpc-wallet NAME [RPC OPTIONS])\n"
      << "  quietproof verify PUBLIC.qpf --expected-request ISSUED.qpr --nonce-store FILE [--max-tip-age SECONDS] [VERIFY OPTIONS]\n"
      << "  Signature mode never exports private keys or unlocks wallets. Unlock separately before signing.\n"
      << "  .qpa is a private authorisation capability: its holder learns the signature/public key and can delegate proving for this request.\n"
      << "  .qpf is public. Signature possession does not establish private-key knowledge, exclusive control, reserved funds or signing time.\n"
      << "  quietproof --version\n"
      << "Claims: TXID:VOUT:SATOSHIS:PROGRAM implies p2wpkh; "
         "TXID:VOUT:SATOSHIS:SCRIPT_KIND:KEY_HASH accepts p2wpkh or p2pkh.\n"
      << "Ownership requires compressed public keys; uncompressed P2PKH is unsupported.\n"
      << "Context defaults: verifier=unscoped (no intended recipient), "
         "purpose=proof-of-funds, message=empty. Verification expects these "
         "defaults unless overridden; it does not accept arbitrary context.\n"
      << "networks: mainnet, testnet3 (alias testnet), testnet4, signet, regtest\n"
      << "RPC OPTIONS: --rpc-url URL --rpc-cookie FILE --rpc-datadir DIR "
         "--rpc-timeout SECONDS --rpc-scan-timeout SECONDS --rpc-wallet NAME\n"
      << "Discovery: --min-confirmations N (default 1); scan timeout defaults "
         "to 600 seconds. Wallet discovery requires an already loaded wallet.\n";
}

int Usage() {
  PrintUsage(std::cerr);
  return kUsage;
}

bool ParseOptions(int argc, char** argv, int begin,
                  const std::set<std::string>& allowed, Options* options) {
  if (options == nullptr) return false;
  options->clear();
  for (int index = begin; index < argc; index += 2) {
    const std::string name = argv[index];
    if (name.rfind("--", 0) != 0 || !allowed.count(name) || index + 1 >= argc)
      return false;
    (*options)[name].emplace_back(argv[index + 1]);
  }
  return true;
}

bool One(const Options& options, const std::string& name, std::string* value,
         bool required = true) {
  const auto found = options.find(name);
  if (found == options.end()) return !required;
  if (value == nullptr || found->second.size() != 1) return false;
  *value = found->second.front();
  return true;
}

bool ParseU64(const std::string& text, uint64_t* value) {
  if (value == nullptr || text.empty()) return false;
  uint64_t parsed = 0;
  for (char digit : text) {
    if (digit < '0' || digit > '9' ||
        parsed > (std::numeric_limits<uint64_t>::max() -
                  static_cast<uint64_t>(digit - '0')) / 10) return false;
    parsed = parsed * 10 + static_cast<uint64_t>(digit - '0');
  }
  *value = parsed;
  return true;
}

int HexNibble(char value) {
  if (value >= '0' && value <= '9') return value - '0';
  if (value >= 'a' && value <= 'f') return value - 'a' + 10;
  if (value >= 'A' && value <= 'F') return value - 'A' + 10;
  return -1;
}

template <size_t N>
bool HexArray(const std::string& hex, std::array<uint8_t, N>* output) {
  if (output == nullptr || hex.size() != N * 2) return false;
  for (size_t index = 0; index < N; ++index) {
    const int high = HexNibble(hex[index * 2]);
    const int low = HexNibble(hex[index * 2 + 1]);
    if (high < 0 || low < 0) return false;
    (*output)[index] = static_cast<uint8_t>((high << 4) | low);
  }
  return true;
}

template <size_t N>
std::string ArrayHex(const std::array<uint8_t, N>& value) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string output;
  output.reserve(N * 2);
  for (uint8_t byte : value) {
    output.push_back(kHex[byte >> 4]);
    output.push_back(kHex[byte & 15]);
  }
  return output;
}

bool ParseClaim(const std::string& text, proofs::QuietProofClaimV1* claim) {
  if (claim == nullptr) return false;
  std::vector<std::string> fields;
  size_t begin = 0;
  while (true) {
    if (fields.size() == 5) return false;
    const size_t separator = text.find(':', begin);
    fields.push_back(text.substr(begin, separator - begin));
    if (separator == std::string::npos) break;
    begin = separator + 1;
  }
  if (fields.size() != 4 && fields.size() != 5) return false;
  uint64_t vout = 0, amount = 0;
  proofs::QuietProofClaimV1 parsed;
  if (fields.size() == 5) {
    if (fields[3] == "p2pkh") parsed.script_kind = proofs::QuietProofScriptKind::kP2pkh;
    else if (fields[3] != "p2wpkh") return false;
  }
  if (!HexArray(fields[0], &parsed.txid) || !ParseU64(fields[1], &vout) ||
      vout > std::numeric_limits<uint32_t>::max() ||
      !ParseU64(fields[2], &amount) || amount == 0 ||
      amount > proofs::kQuietProofMaxMoneySats ||
      !HexArray(fields.back(), &parsed.program)) return false;
  parsed.vout = static_cast<uint32_t>(vout);
  parsed.amount_sats = amount;
  *claim = parsed;
  return true;
}

bool ReadBounded(const std::string& path, size_t maximum,
                 std::vector<uint8_t>* output) {
  if (output == nullptr) return false;
  std::ifstream stream(path, std::ios::binary);
  if (!stream) return false;
  output->clear();
  std::array<char, 8192> buffer{};
  while (stream) {
    stream.read(buffer.data(), buffer.size());
    const std::streamsize count = stream.gcount();
    if (count < 0 || static_cast<size_t>(count) > maximum - output->size()) {
      output->clear();
      return false;
    }
    output->insert(output->end(), buffer.data(), buffer.data() + count);
  }
  return stream.eof();
}

bool CheckNewOutputPath(const std::string& path) {
  struct stat status {};
  if (lstat(path.c_str(), &status) == 0) {
    std::cerr << "Output destination already exists\n";
    return false;
  }
  if (path.empty() || errno != ENOENT) {
    std::cerr << "Cannot inspect output destination\n";
    return false;
  }
  return true;
}

bool WriteAll(int descriptor, const uint8_t* bytes, size_t size) {
  while (size != 0) {
    const ssize_t written = write(descriptor, bytes, size);
    if (written < 0 && errno == EINTR) continue;
    if (written <= 0) return false;
    bytes += written;
    size -= static_cast<size_t>(written);
  }
  return true;
}

bool WriteNewFileAtomic(const std::string& path,
                        const std::vector<uint8_t>& bytes) {
  if (path.empty()) return false;
  std::array<uint8_t, 8> random_suffix{};
  if (randombytes(random_suffix.data(), random_suffix.size()) != 0) return false;
  const std::string temporary = path + ".tmp." + std::to_string(getpid()) + "." +
                                ArrayHex(random_suffix);
  const int descriptor =
      open(temporary.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
  if (descriptor < 0) return false;
  const bool written = WriteAll(descriptor, bytes.data(), bytes.size()) &&
                       fsync(descriptor) == 0;
  const int close_result = close(descriptor);
  if (!written || close_result != 0 || link(temporary.c_str(), path.c_str()) != 0) {
    (void)unlink(temporary.c_str());
    return false;
  }
  (void)unlink(temporary.c_str());
  const size_t separator = path.find_last_of('/');
  const std::string directory = separator == std::string::npos
                                    ? "."
                                    : separator == 0 ? "/" : path.substr(0, separator);
  const int directory_descriptor =
      open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  const bool durable = directory_descriptor >= 0 &&
                       fsync(directory_descriptor) == 0;
  if (directory_descriptor >= 0) (void)close(directory_descriptor);
  if (!durable) (void)unlink(path.c_str());
  return durable;
}

class TerminalEchoGuard {
 public:
  TerminalEchoGuard() {
    if (!isatty(STDIN_FILENO) || tcgetattr(STDIN_FILENO, &original_) != 0) return;
    termios hidden = original_;
    hidden.c_lflag &= static_cast<tcflag_t>(~ECHO);
    active_ = tcsetattr(STDIN_FILENO, TCSAFLUSH, &hidden) == 0;
  }
  ~TerminalEchoGuard() {
    if (active_) (void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &original_);
  }
  TerminalEchoGuard(const TerminalEchoGuard&) = delete;
  TerminalEchoGuard& operator=(const TerminalEchoGuard&) = delete;

 private:
  termios original_{};
  bool active_ = false;
};

int PrintResult(const proofs::QuietProofVerification& verification) {
  nlohmann::json output = {
      {"result", proofs::QuietProofVerifyResultName(verification.result)},
      {"exit_code", proofs::QuietProofVerifyExitCode(verification.result)},
      {"total_sats", verification.total_sats},
      {"claims_checked", verification.claims.size()},
  };
  std::cout << output.dump() << '\n';
  return proofs::QuietProofVerifyExitCode(verification.result);
}

const std::set<std::string> kRpcOptions = {
    "--rpc-url", "--rpc-cookie", "--rpc-datadir", "--rpc-timeout"};
const std::set<std::string> kDiscoveryOptions = {
    "--address", "--min-confirmations", "--rpc-scan-timeout", "--rpc-wallet"};

bool HasDiscoveryOptions(const Options& options) {
  for (const auto& name : kRpcOptions)
    if (options.count(name)) return true;
  for (const auto& name : kDiscoveryOptions)
    if (options.count(name)) return true;
  return false;
}

#ifdef QUIETPROOF_HAS_RPC
// Parse seconds without overflowing the signed milliseconds representation.
bool ParseTimeout(const std::string& text, std::chrono::milliseconds* value) {
  uint64_t seconds = 0;
  if (!ParseU64(text, &seconds) || seconds == 0 ||
      seconds > static_cast<uint64_t>(
                    std::numeric_limits<std::chrono::milliseconds::rep>::max()) /
                    1000) return false;
  *value = std::chrono::milliseconds(seconds * 1000);
  return true;
}

bool ParseRpcOptions(const Options& options, proofs::BitcoinCoreRpcConfig* config) {
  if (!One(options, "--rpc-url", &config->rpc_url, false) ||
      !One(options, "--rpc-cookie", &config->rpc_cookie, false) ||
      !One(options, "--rpc-datadir", &config->rpc_datadir, false)) return false;
  for (const auto& name : kRpcOptions) {
    if (options.count(name) && options.at(name).front().empty()) return false;
  }
  std::string timeout;
  return One(options, "--rpc-timeout", &timeout, false) &&
         (!options.count("--rpc-timeout") || ParseTimeout(timeout, &config->rpc_timeout));
}

const char* RpcErrorName(proofs::BitcoinRpcErrorCode code) {
  using E = proofs::BitcoinRpcErrorCode;
  switch (code) {
    case E::kNone: return "none";
    case E::kConfiguration: return "configuration";
    case E::kCookie: return "cookie";
    case E::kAuthentication: return "authentication";
    case E::kConnection: return "connection";
    case E::kTimeout: return "timeout";
    case E::kResponseTooLarge: return "response_too_large";
    case E::kHttp: return "http";
    case E::kRpc: return "rpc";
    case E::kMalformed: return "malformed";
    case E::kWrongNetwork: return "wrong_network";
    case E::kInvalidAddress: return "invalid_address";
    case E::kUnsupportedScript: return "unsupported_script";
    case E::kScanBusy: return "scan_busy";
    case E::kScanIncomplete: return "scan_incomplete";
    case E::kInconclusive: return "inconclusive";
  }
  return "unknown";
}

int Discover(const Options& options, proofs::QuietProofNetwork network,
             proofs::BitcoinUtxoDiscovery* found) {
  proofs::BitcoinCoreRpcConfig config(network);
  proofs::BitcoinUtxoQuery query;
  std::string confirmations, scan_timeout, wallet;
  if (!ParseRpcOptions(options, &config) ||
      !One(options, "--address", &query.address) || query.address.empty() ||
      !One(options, "--min-confirmations", &confirmations, false) ||
      !One(options, "--rpc-scan-timeout", &scan_timeout, false) ||
      !One(options, "--rpc-wallet", &wallet, false) ||
      (options.count("--min-confirmations") &&
       (!ParseU64(confirmations, &query.min_confirmations) || query.min_confirmations == 0)) ||
      (options.count("--rpc-scan-timeout") && !ParseTimeout(scan_timeout, &config.scan_timeout)))
    return Usage();
  if (options.count("--rpc-wallet")) {
    if (wallet.empty()) return Usage();
    query.wallet = wallet;
  } else {
    std::cerr << "Scanning Core's whole UTXO set; this may take minutes and "
                 "uses the node-global scan. A timeout may leave it running; "
                 "QuietProof does not retry or abort scans.\n";
  }
  proofs::BitcoinCoreRpc bitcoin(std::move(config));
  proofs::BitcoinRpcError error;
  if (bitcoin.Discover(query, found, &error)) return 0;
  std::cerr << nlohmann::json({{"error", RpcErrorName(error.code)},
                              {"message", error.message}}).dump() << '\n';
  using E = proofs::BitcoinRpcErrorCode;
  if (error.code == E::kConfiguration) return kUsage;
  if (error.code == E::kInvalidAddress || error.code == E::kUnsupportedScript ||
      error.code == E::kMalformed || error.code == E::kWrongNetwork) return kData;
  return kIoError;
}
#endif

#ifndef QUIETPROOF_HAS_RPC
int NativeUnavailable() {
  std::cerr << "{\"error\":\"native_unavailable\",\"message\":\"Native Bitcoin Core RPC "
               "support is unavailable in this build\"}\n";
  return kUsage;
}
#endif

int Utxos(int argc, char** argv) {
  auto allowed = kRpcOptions;
  allowed.insert(kDiscoveryOptions.begin(), kDiscoveryOptions.end());
  allowed.insert("--network");
  Options options;
  std::string network_name;
  proofs::QuietProofNetwork network;
  if (!ParseOptions(argc, argv, 2, allowed, &options) ||
      !One(options, "--network", &network_name) ||
      !proofs::QuietProofParseNetwork(network_name, &network)) return Usage();
#ifdef QUIETPROOF_HAS_RPC
  proofs::BitcoinUtxoDiscovery found;
  const int status = Discover(options, network, &found);
  if (status != 0) return status;
  nlohmann::json outputs = nlohmann::json::array();
  for (const auto& output : found.outputs) {
    outputs.push_back({{"txid", ArrayHex(output.claim.txid)},
                       {"vout", output.claim.vout},
                       {"amount_sats", output.claim.amount_sats},
                       {"script_type", proofs::QuietProofScriptKindName(output.claim.script_kind)},
                       {"key_hash", ArrayHex(output.claim.program)},
                       {"program", ArrayHex(output.claim.program)},
                       {"confirmations", output.confirmations}});
  }
  nlohmann::json result = {
      {"network", proofs::QuietProofNetworkName(found.network)},
      {"source", options.count("--rpc-wallet") ? "wallet" : "scan"},
      {"outputs", outputs}, {"count", found.outputs.size()},
      {"excluded_below_min_confirmations", found.excluded_below_min_confirmations},
      {"observed_block", ArrayHex(found.observed_block)},
      {"observed_height", found.observed_height},
      {"scan_block", found.scan_block ? nlohmann::json(ArrayHex(*found.scan_block)) : nlohmann::json(nullptr)},
      {"scan_height", found.scan_height ? nlohmann::json(*found.scan_height) : nlohmann::json(nullptr)},
      {"current_rechecked", found.current_rechecked},
      {"challenge_compatible", found.challenge_compatible},
      {"incompatibility", found.incompatibility}};
  std::cout << result.dump() << '\n';
  return 0;
#else
  return NativeUnavailable();
#endif
}

#include "signature_cli.h"

int ChallengeCreate(int argc, char** argv) {
  std::set<std::string> allowed = {
      "--network", "--verifier", "--purpose", "--message", "--claim",
      "--output", "--expires-in", "--proof-mode", "--signing-kind", "--signing-profile"};
  allowed.insert(kRpcOptions.begin(), kRpcOptions.end());
  allowed.insert(kDiscoveryOptions.begin(), kDiscoveryOptions.end());
  Options options;
  if (!ParseOptions(argc, argv, 3, allowed, &options)) return Usage();
  std::string mode = "signature-possession", signing_kind, signing_profile;
  if (!One(options, "--proof-mode", &mode, false) ||
      mode != "signature-possession" ||
      !One(options, "--signing-kind", &signing_kind, false) ||
      !One(options, "--signing-profile", &signing_profile, false)) return Usage();
  if (options.count("--signing-kind") && signing_kind != "p2pkh" && signing_kind != "p2wpkh") return Usage();
  if (!proofs::kQuietProofSignatureModeEnabled) return SignatureUnavailable();
  std::string network_name, verifier, purpose, message, output_path,
      lifetime_text;
  verifier = kDefaultVerifier;
  purpose = kDefaultPurpose;
  if (!One(options, "--network", &network_name) ||
      !One(options, "--verifier", &verifier, false) ||
      !One(options, "--purpose", &purpose, false) ||
      !One(options, "--message", &message, false) ||
      !One(options, "--output", &output_path) ||
      !One(options, "--expires-in", &lifetime_text, false)) return Usage();
  if (!CheckNewOutputPath(output_path)) return kIoError;
  uint64_t lifetime = kDefaultLifetimeSeconds;
  if (!lifetime_text.empty() && !ParseU64(lifetime_text, &lifetime)) return Usage();
  if (lifetime == 0 || lifetime > kMaximumLifetimeSeconds) return Usage();
  const auto claims = options.find("--claim");
  const bool address_mode = options.count("--address") != 0;
  if (address_mode == (claims != options.end())) return Usage();
  if (!address_mode && (HasDiscoveryOptions(options) || claims->second.empty() ||
      claims->second.size() > proofs::kQuietProofMaxClaims)) return Usage();

  proofs::QuietProofChallengeOptions challenge_options;
  if (!proofs::QuietProofParseNetwork(network_name, &challenge_options.network))
    return Usage();
  challenge_options.verifier = verifier;
  challenge_options.purpose = purpose;
  challenge_options.message = message;
  challenge_options.lifetime_seconds = lifetime;
  std::vector<proofs::QuietProofClaimV1> parsed_claims;
  if (address_mode) {
#ifdef QUIETPROOF_HAS_RPC
    proofs::BitcoinUtxoDiscovery found;
    const int status = Discover(options, challenge_options.network, &found);
    if (status != 0) return status;
    if (!found.challenge_compatible || !found.current_rechecked) {
      const char* category = found.outputs.empty() ? "no_eligible_outputs"
                                                   : "incompatible_discovery";
      std::cerr << nlohmann::json({{"error", category},
                                  {"message", found.incompatibility}}).dump() << '\n';
      return kData;
    }
    for (const auto& output : found.outputs) parsed_claims.push_back(output.claim);
#else
    return NativeUnavailable();
#endif
  } else {
    for (const auto& encoded_claim : claims->second) {
      proofs::QuietProofClaimV1 claim;
      if (!ParseClaim(encoded_claim, &claim)) return Usage();
      parsed_claims.push_back(claim);
    }
  }
  const bool mixed = std::any_of(parsed_claims.begin(), parsed_claims.end(),
      [kind = parsed_claims.front().script_kind](const auto& claim) { return claim.script_kind != kind; });
  if (mixed && (!options.count("--signing-kind") || !options.count("--signing-profile"))) {
    std::cerr << "mixed script kinds require --signing-kind and --signing-profile\n";
    return kUsage;
  }
  if (!options.count("--signing-kind")) {
    const auto kind = parsed_claims.front().script_kind;
    if (std::any_of(parsed_claims.begin(), parsed_claims.end(), [kind](const auto& claim) {
          return claim.script_kind != kind;
        })) {
      std::cerr << "mixed script kinds require --signing-kind p2pkh|p2wpkh\n";
      return kUsage;
    }
    signing_kind = proofs::QuietProofScriptKindName(kind);
  }
  proofs::QuietProofSignatureChallengeOptions selected;
  selected.request = challenge_options;
  selected.signing_kind = signing_kind == "p2pkh" ? proofs::QuietProofScriptKind::kP2pkh
                                                   : proofs::QuietProofScriptKind::kP2wpkh;
  if (options.count("--signing-profile")) {
    if (!proofs::QuietProofParseSigningProfile(signing_profile, &selected.signing_profile)) {
      std::cerr << "unknown signing profile\n"; return kUnsupported;
    }
  } else if (!proofs::QuietProofDefaultSigningProfile(selected.signing_kind, &selected.signing_profile)) {
    std::cerr << "unsupported signing kind\n"; return kUnsupported;
  }
  if (!proofs::QuietProofSigningProfileCompatible(selected.signing_profile, 1, selected.signing_kind)) {
    std::cerr << "unsupported signing profile and signing kind combination\n"; return kUnsupported;
  }
  proofs::QuietProofSignatureStatementV4 statement;
  std::vector<uint8_t> request;
  if (!proofs::CreateQuietProofSignatureChallenge(parsed_claims, selected, &statement) ||
      !proofs::EncodeQuietProofSignatureStatement(statement, &request)) {
    std::cerr << "invalid signature challenge options or claims\n";
    return kData;
  }
  ShowSignatureRequest(statement);
  if (!WriteSignatureFile(output_path, request)) return kIoError;
  auto result = SignatureRequestSummary(statement);
  result["result"] = "challenge_created";
  result["request"] = output_path;
  result["proof_mode"] = "signature-possession";
  std::cout << result.dump() << '\n';
  return 0;
}

int Prove(int argc, char** argv) {
  Options options;
  auto allowed = kRpcOptions;
  allowed.insert({"--request", "--output", "--rpc-wallet", "--address", "--network", "--proof-mode", "--receipt-input"});
  if (!ParseOptions(argc, argv, 2, allowed, &options))
    return Usage();
  std::string mode = "signature-possession";
  if (!One(options, "--proof-mode", &mode, false) ||
      mode != "signature-possession") return Usage();
  return SignatureOperation(options, false);
}

int Verify(int argc, char** argv) {
  if (argc < 3) return Usage();
  const std::string proof_path = argv[2];
  Options options;
  auto allowed = kRpcOptions;
  allowed.insert({"--verifier", "--purpose", "--nonce-store",
                  "--min-confirmations", "--minimum-total-sats",
                  "--max-lifetime", "--network", "--proof-mode", "--expected-request", "--max-tip-age"});
  if (!ParseOptions(argc, argv, 3, allowed, &options)) return Usage();
  std::string mode = "signature-possession", expected_path;
  if (!One(options, "--proof-mode", &mode, false) ||
      mode != "signature-possession" ||
      !One(options, "--expected-request", &expected_path, false)) return Usage();
  std::string verifier, purpose, nonce_store, confirmations_text,
      minimum_text, lifetime_text, network_name;
  verifier = kDefaultVerifier;
  purpose = kDefaultPurpose;
  if (!One(options, "--verifier", &verifier, false) ||
      !One(options, "--purpose", &purpose, false) ||
      !One(options, "--nonce-store", &nonce_store) ||
      !One(options, "--min-confirmations", &confirmations_text, false) ||
      !One(options, "--minimum-total-sats", &minimum_text, false) ||
      !One(options, "--max-lifetime", &lifetime_text, false) ||
      !One(options, "--network", &network_name, false)) return Usage();
  proofs::QuietProofNetwork asserted_network;
  if (options.count("--network") &&
      !proofs::QuietProofParseNetwork(network_name, &asserted_network)) return Usage();
  uint64_t min_confirmations = 1, minimum_total = 0,
           max_lifetime = kMaximumLifetimeSeconds;
  if ((!confirmations_text.empty() &&
       !ParseU64(confirmations_text, &min_confirmations)) ||
      (!minimum_text.empty() && !ParseU64(minimum_text, &minimum_total)) ||
      (!lifetime_text.empty() && !ParseU64(lifetime_text, &max_lifetime)) ||
      minimum_total > proofs::kQuietProofMaxMoneySats || max_lifetime == 0 ||
      max_lifetime > kMaximumLifetimeSeconds) return Usage();

  if (!proofs::kQuietProofSignatureModeEnabled) return SignatureUnavailable();
  std::vector<uint8_t> expected, bytes;
  if (options.count("--expected-request") &&
      !ReadSignatureFile(expected_path, proofs::kQuietProofMaxStatementBytes, false, &expected)) {
    std::cerr << "invalid_expected_request\n";
    return PrintResult({proofs::QuietProofVerifyResult::kMalformedStatement, {}});
  }
  if (!ReadSignatureFile(proof_path, proofs::kQuietProofSignatureMaxEnvelopeBytes, false, &bytes))
    return PrintResult({proofs::QuietProofVerifyResult::kMalformedStatement, {}});
  if ((expected.size() >= 5 && std::memcmp(expected.data(), "QPS1", 4) == 0 && expected[4] == 3) ||
      (bytes.size() >= 5 && std::memcmp(bytes.data(), "QPE1", 4) == 0 && bytes[4] == 3)) {
    std::cerr << "superseded PoSC v3 artifact; reissue a v4 request/signature/receipt/proof\n";
    return PrintResult({proofs::QuietProofVerifyResult::kUnsupported, {}});
  }
  proofs::QuietProofSignatureStatementV4 statement;
  if (options.count("--network") &&
      proofs::DecodeQuietProofSignatureStatement(expected, &statement) &&
      statement.network != asserted_network) {
    std::cerr << "wrong_network\n";
    return PrintResult({proofs::QuietProofVerifyResult::kInvalidProof, {}});
  }
  const auto now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
  if (now < 0) return kIoError;
  proofs::QuietProofSignatureVerifierConfig config;
  config.modes.allow_signature_possession = true; // Selected CLI mode; never inferred from input.
  config.policy.now = static_cast<uint64_t>(now);
  config.policy.verifier = verifier;
  config.policy.purpose = purpose;
  config.policy.max_lifetime = max_lifetime;
  proofs::QuietProofNonceFileAcceptanceStore acceptance_store(nonce_store);
  config.final_acceptance_store = &acceptance_store;
  config.min_confirmations = min_confirmations;
  config.minimum_total_sats = minimum_total;
  std::string tip_age;
  if (!One(options, "--max-tip-age", &tip_age, false) ||
      (options.count("--max-tip-age") &&
       (!ParseU64(tip_age, &config.max_tip_age_seconds) || !config.max_tip_age_seconds))) return Usage();
  std::unique_ptr<proofs::QuietProofChainProvider> signature_provider;
#ifdef QUIETPROOF_HAS_RPC
  if (proofs::DecodeQuietProofSignatureStatement(expected, &statement)) {
    proofs::BitcoinCoreRpcConfig rpc_config(statement.network);
    if (!ParseRpcOptions(options, &rpc_config)) return Usage();
    signature_provider = std::make_unique<proofs::BitcoinCoreRpc>(std::move(rpc_config));
    config.provider = signature_provider.get();
  }
#endif
  const char* reason = nullptr;
  proofs::QuietProofSignatureVerificationTimes times;
  const auto verification = proofs::VerifyQuietProofSignatureDetailed(expected, bytes, config, &times, &reason);
  if (reason) std::cerr << reason << '\n';
  std::cout << nlohmann::json({
      {"result", proofs::QuietProofVerifyResultName(verification.result)},
      {"exit_code", proofs::QuietProofVerifyExitCode(verification.result)},
      {"total_sats", verification.total_sats}, {"claims_checked", verification.claims.size()},
      {"quantity_label", "unspent_quantity"},
      {"coinbase_maturity", proofs::QuietProofQuantityMaturityLabel(verification.claims)},
      {"verification_started_at", times.verification_started_at ? nlohmann::json(*times.verification_started_at) : nlohmann::json(nullptr)},
      {"proof_checked_at", times.proof_checked_at ? nlohmann::json(*times.proof_checked_at) : nlohmann::json(nullptr)},
      {"chain_observed_at", times.chain_observed_at ? nlohmann::json(*times.chain_observed_at) : nlohmann::json(nullptr)},
      {"accepted_at", times.accepted_at ? nlohmann::json(*times.accepted_at) : nlohmann::json(nullptr)}}).dump() << '\n';
  return proofs::QuietProofVerifyExitCode(verification.result);
}

int Inspect(const std::string& path) {
  std::vector<uint8_t> bytes;
  if (!ReadBounded(path, proofs::kQuietProofSignatureMaxEnvelopeBytes, &bytes)) return kData;
  if (proofs::QuietProofIsPrivateReceiptInput(bytes.data(), bytes.size())) {
    std::cerr << "private_receipt_input: receipts are private authorization material\n"; return kData;
  }
  const bool signature_request = bytes.size() >= 5 && std::memcmp(bytes.data(), "QPS1", 4) == 0 && bytes[4] >= 3;
  const bool signature_proof = bytes.size() >= 5 && std::memcmp(bytes.data(), "QPE1", 4) == 0 && bytes[4] >= 3;
  if (signature_request || signature_proof) {
    if (bytes[4] == 3) {
      std::cerr << "superseded PoSC v3 artifact; reissue a v4 request/signature/receipt/proof\n"; return kUnsupported;
    }
    proofs::QuietProofSignatureStatementV4 request;
    proofs::QuietProofSignatureEnvelopeMetadataV4 metadata;
    proofs::QuietProofSignatureEnvelopeError envelope_error;
    proofs::QuietProofDecodeError decode_error;
    if (signature_proof) {
      if (!proofs::InspectQuietProofSignatureEnvelope(bytes, &metadata, &envelope_error)) {
        std::cerr << proofs::QuietProofSignatureEnvelopeErrorName(envelope_error) << '\n';
        return envelope_error == proofs::QuietProofSignatureEnvelopeError::kUnsupported ? kUnsupported : kData;
      }
      if (!DecodeSignatureRequest(metadata.request, &request, &decode_error)) return kData;
    } else if (!DecodeSignatureRequest(bytes, &request, &decode_error))
      return decode_error == proofs::QuietProofDecodeError::kUnsupported ? kUnsupported : kData;
    auto output = SignatureRequestSummary(request);
    output["format"] = signature_proof ? "quietproof-posc-proof-v4" : "quietproof-posc-request-v4";
    output["proof_mode"] = "signature-possession";
    output["proof_verified"] = false;
    output["signature_mode_available"] = proofs::kQuietProofSignatureModeEnabled;
    output["proof_created_at"] = signature_proof ? nlohmann::json(metadata.proof_created_at) : nlohmann::json(nullptr);
    if (signature_proof) {
      output["circuit_digest"] = ArrayHex(metadata.circuit_digest);
      output["circuit_approved"] = proofs::PoKSigCircuitIdentityApproved(metadata.circuit_digest);
      output["proof_bytes"] = metadata.proof_size;
    }
    std::cout << output.dump() << '\n'; return 0;
  }
  if (bytes.size() >= 5 && (std::memcmp(bytes.data(), "QPS1", 4) == 0 ||
                           std::memcmp(bytes.data(), "QPE1", 4) == 0)) {
    std::cerr << "Unsupported artifact version. Create a fresh v4 signature-custody request.\n";
    return kUnsupported;
  }
  std::cerr << "Unrecognized request or proof file.\n";
  return kData;
}

}  // namespace

int QuietProofMain(int argc, char** argv) {
  if (argc == 2 && std::string(argv[1]) == "--version") {
    std::cout << "QuietProof " << QUIETPROOF_VERSION << '\n';
    return 0;
  }
  if (argc == 2 && std::string(argv[1]) == "--help") {
    std::cout << "QuietProof — prove custody of a request-bound wallet signature.\n";
    PrintUsage(std::cout);
    return 0;
  }
  for (int index = 1; index < argc; ++index) {
    const std::string argument = argv[index];
    if (argument == "--secret" || argument.rfind("--secret=", 0) == 0) {
      std::cerr << "a spending key is not a prover input\n";
      return kUsage;
    }
  }
  if (argc >= 3 && std::string(argv[1]) == "challenge" &&
      std::string(argv[2]) == "create") return ChallengeCreate(argc, argv);
  if (argc >= 2 && std::string(argv[1]) == "utxos") return Utxos(argc, argv);
  if (argc >= 2 && std::string(argv[1]) == "prove") return Prove(argc, argv);
  if (argc >= 2 && std::string(argv[1]) == "authorize") return SignatureAuthorize(argc, argv);
  if (argc >= 2 && std::string(argv[1]) == "signing-material") return SignatureExternal(argc, argv, false);
  if (argc >= 2 && std::string(argv[1]) == "import-signature") return SignatureExternal(argc, argv, true);
  if (argc >= 3 && std::string(argv[1]) == "verify") return Verify(argc, argv);
  if (argc == 3 && std::string(argv[1]) == "inspect") return Inspect(argv[2]);
  return Usage();
}

int main(int argc, char** argv) {
  try {
    return QuietProofMain(argc, argv);
  } catch (const std::exception& exception) {
    std::cerr << "fatal QuietProof error: " << exception.what() << '\n';
  } catch (...) {
    std::cerr << "fatal QuietProof error\n";
  }
  return kSoftware;
}
