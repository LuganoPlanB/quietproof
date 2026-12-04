// Copyright (C) 2026 Plan-B Foundation
// SPDX-License-Identifier: GPL-3.0-or-later
#include "quietproof/bitcoin_rpc.h"
#include <iostream>

using namespace proofs;
template <size_t N>
std::string Hex(const std::array<uint8_t, N>& bytes) {
  constexpr char digits[] = "0123456789abcdef";
  std::string text;
  for (auto byte : bytes) {
    text += digits[byte >> 4];
    text += digits[byte & 15];
  }
  return text;
}

int main(int argc, char** argv) {
  QuietProofNetwork network;
  if (argc != 6 || std::string(argv[1]) != "discover" || !QuietProofParseNetwork(argv[2], &network)) return 64;
  BitcoinCoreRpcConfig config(network);
  config.rpc_cookie = argv[4];
  config.rpc_url = argv[5];
  BitcoinCoreRpc bitcoin(config);
  BitcoinUtxoDiscovery found;
  BitcoinRpcError error;
  if (!bitcoin.Discover(BitcoinUtxoQuery{argv[3]}, &found, &error)) return 74;
  std::cout << "outputs=" << found.outputs.size() << " challenge_compatible=" << found.challenge_compatible << '\n';
  for (const auto& output : found.outputs)
    std::cout << Hex(output.claim.txid) << ':' << output.claim.vout << ':'
              << output.claim.amount_sats << ':' << Hex(output.claim.program) << '\n';
  return 0;
}
