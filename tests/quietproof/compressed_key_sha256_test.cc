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

#include <array>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <vector>

#include "circuit/compressed_key_sha256.h"
#include "circuit/compressed_key_sha256_witness.h"
#include "circuit/hash160.h"
#include "circuits/ripemd160/ripemd160.h"
#include "circuits/compiler/compiler.h"
#include "circuits/logic/bit_plucker_encoder.h"
#include "circuits/logic/compiler_backend.h"
#include "circuits/logic/evaluation_backend.h"
#include "circuits/logic/logic.h"
#include "circuits/sha/flatsha256_circuit.h"
#include "circuits/sha/flatsha256_witness.h"
#include "ec/p256k1.h"

namespace proofs {
namespace {
using Field = Fp256k1Base;
using EC = P256k1;
using Backend = EvaluationBackend<Field>;
using Circuit = Logic<Field, Backend>;
using Flat = FlatSHA256Circuit<Circuit, BitPlucker<Circuit, 4>>;

void Require(bool value, const char* message) {
  if (!value) throw std::runtime_error(message);
}

unsigned Nibble(char c) { return c <= '9' ? c - '0' : (c | 32) - 'a' + 10; }

void RequireDigest(const uint32_t words[8], const char* hex) {
  for (size_t byte = 0; byte < 32; ++byte) {
    const unsigned actual = (words[byte / 4] >> (24 - 8 * (byte % 4))) & 0xffu;
    Require(actual == ((Nibble(hex[2 * byte]) << 4) | Nibble(hex[2 * byte + 1])),
            "external SHA-256 vector mismatch");
  }
}

Flat::BlockWitness WireFlat(const Circuit& c,
                            const FlatSHA256Witness::BlockWitness* native) {
  Flat::BlockWitness result;
  BitPluckerEncoder<Field, 4> encoder(p256k1_base);
  for (size_t i = 0; i < 48; ++i) result.outw[i] = c.konst(encoder.mkpacked_v32(native->outw[i]));
  for (size_t i = 0; i < 64; ++i) {
    result.oute[i] = c.konst(encoder.mkpacked_v32(native->oute[i]));
    result.outa[i] = c.konst(encoder.mkpacked_v32(native->outa[i]));
  }
  for (size_t i = 0; i < 8; ++i) result.h1[i] = c.konst(encoder.mkpacked_v32(native->h1[i]));
  return result;
}

void CheckGeneric(size_t length, const char* expected_hex, int mutation) {
  std::vector<uint8_t> message(length);
  for (size_t i = 0; i < message.size(); ++i) message[i] = 0x31 + i;
  uint8_t nb = 0;
  uint8_t padded[128] = {};
  FlatSHA256Witness::BlockWitness native[2];
  FlatSHA256Witness::transform_and_witness_message(message.size(), message.data(), 2,
                                                   nb, padded, native);
  RequireDigest(native[nb - 1].h1, expected_hex);
  const Backend backend(p256k1_base, false);
  const Circuit circuit(&backend, p256k1_base);
  std::array<Circuit::v8, 128> input;
  for (size_t i = 0; i < input.size(); ++i) {
    uint8_t value = padded[i];
    if ((mutation == 1 && i == 0) || (mutation == 2 && i == length) ||
        (mutation == 3 && i == 34) || (mutation == 4 && i == 127)) value ^= 1;
    input[i] = circuit.template vbit<8>(value);
  }
  Circuit::v256 expected;
  const auto& h = native[nb - 1].h1;
  for (size_t byte = 0; byte < 32; ++byte) {
    for (size_t bit = 0; bit < 8; ++bit) {
      expected[(31 - byte) * 8 + bit] = circuit.bit(((h[byte / 4] >>
          (24 - 8 * (byte % 4) + bit)) & 1u) ^ (mutation == 5 && byte == 0 && bit == 0));
    }
  }
  Flat::BlockWitness witnesses[2] = {WireFlat(circuit, &native[0]), WireFlat(circuit, &native[1])};
  Flat flat(circuit);
  flat.assert_message_hash(2, circuit.template vbit<8>(nb + (mutation == 6)), input.data(), expected, witnesses);
  Require(mutation == 0 ? !backend.assertion_failed() : backend.assertion_failed(),
          mutation == 0 ? "valid generic SHA rejected" : "generic SHA mutation accepted");
}

}  // namespace
}  // namespace proofs

int main() {
  try {
    const std::array<std::pair<size_t, const char*>, 5> lengths{{
        {0, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
        {32, "fbc974481bd2003e2d7b74f87e5e7ac36b2ef340492ec827703b415c662b5840"},
        {33, "106701674444f1f73a572f43888034b83ee8c41dc898aca6fe0c409867cc6fa8"},
        {55, "566591d4ce1650deae9a29014979093ff5517ef41be759a7a4b5ecd30b513d63"},
        {56, "94dae2297ccda9d313faa37f66a23e67fed295d146244bfad880eeb5ad6a3c08"},
    }};
    for (const auto& vector : lengths) {
      proofs::CheckGeneric(vector.first, vector.second, 0);
      for (int mutation = 1; mutation <= 6; ++mutation) proofs::CheckGeneric(vector.first, vector.second, mutation);
    }
  } catch (const std::exception& error) {
    std::cerr << "not ok - " << error.what() << '\n';
    return 1;
  }
  std::cout << "compressed key SHA-256 tests passed\n";
}
