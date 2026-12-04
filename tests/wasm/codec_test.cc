// SPDX-License-Identifier: GPL-3.0-or-later
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>

#include "quietproof/browser.h"

using namespace proofs;
#define CHECK(x) do { if (!(x)) { std::cerr << "Failed line " << __LINE__ << ": " #x "\n"; std::exit(1); } } while (0)

struct Fixture {
  const char* name;
  QuietProofScriptKind kind;
  QuietProofSigningProfile profile;
};

std::vector<uint8_t> Options(const Fixture& fixture) {
  std::vector<uint8_t> wire{'Q','W','C','3',1};
  QuietProofAppendU16(&wire, static_cast<uint16_t>(fixture.profile));
  wire.push_back(kQuietProofSigningProfileVersion);
  wire.push_back(static_cast<uint8_t>(fixture.kind));
  wire.push_back(static_cast<uint8_t>(QuietProofNetwork::kSignet));
  QuietProofAppendU64(&wire, 300);
  for (const std::string text : {"golden.example", "proof-of-funds", "public test message"}) {
    QuietProofAppendU16(&wire, text.size());
    wire.insert(wire.end(), text.begin(), text.end());
  }
  QuietProofAppendU16(&wire, 1);
  wire.insert(wire.end(), 32, 1);  // txid
  QuietProofAppendU32(&wire, 0);
  QuietProofAppendU64(&wire, 50000);
  wire.push_back(static_cast<uint8_t>(fixture.kind));
  wire.insert(wire.end(), 20, 3);  // compressed public key hash
  return wire;
}

int main(int argc, char** argv) {
  const bool write = argc == 3 && std::string(argv[1]) == "--write";
  CHECK(argc == 2 || write);
  const std::filesystem::path directory(argv[argc - 1]);
  const auto golden = [&](const std::string& name, const std::vector<uint8_t>& bytes) {
    const auto path = directory / name;
    if (write) {
      std::ofstream out(path, std::ios::binary);
      out.write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
      CHECK(out.good());
    } else {
      std::ifstream in(path, std::ios::binary);
      CHECK(in.is_open());
      const std::vector<uint8_t> expected(std::istreambuf_iterator<char>{in}, {});
      if (expected != bytes) {
        std::cerr << "Fixture mismatch: " << path << '\n';
        std::exit(1);
      }
    }
  };

  std::vector<uint8_t> profiles;
  QuietProofBrowserProfileCapabilities(&profiles);
  golden("signature.profiles", profiles);

  const Fixture fixtures[] = {
    {"signature-p2wpkh", QuietProofScriptKind::kP2wpkh, QuietProofSigningProfile::kBip322EcdsaV1},
    {"signature-p2pkh", QuietProofScriptKind::kP2pkh, QuietProofSigningProfile::kBitcoinMessageEcdsaV1},
    {"signature-p2pkh-bip322", QuietProofScriptKind::kP2pkh, QuietProofSigningProfile::kBip322EcdsaV1},
  };
  for (const auto& fixture : fixtures) {
    const std::string name = fixture.name;
    const auto wire = Options(fixture);
    QuietProofSignatureChallengeOptions options;
    std::vector<QuietProofClaimV1> claims;
    for (const auto& [offset, value] : {std::pair<size_t, uint8_t>{4, 0}, {6, 255}, {7, 2}, {8, 2}}) {
      auto invalid = wire;
      invalid[offset] = value;
      CHECK(!DecodeQuietProofBrowserSignatureOptions(invalid, &options, &claims));
    }
    if (fixture.profile == QuietProofSigningProfile::kBitcoinMessageEcdsaV1) {
      auto incompatible = wire;
      incompatible[8] = static_cast<uint8_t>(QuietProofScriptKind::kP2wpkh);
      CHECK(!DecodeQuietProofBrowserSignatureOptions(incompatible, &options, &claims));
    }
    CHECK(DecodeQuietProofBrowserSignatureOptions(wire, &options, &claims));
    CHECK(options.signing_profile == fixture.profile && options.signing_kind == fixture.kind);
    CHECK(claims.size() == 1 && claims.front().script_kind == fixture.kind);
    golden(name + ".options", wire);

    QuietProofSignatureStatementV4 statement;
    QuietProofSignatureChallengeError error;
    const auto clock = [](uint64_t* now) { *now = 1700000000; return true; };
    const auto random = [](uint8_t* out, size_t size) { std::memset(out, 7, size); return 0; };
    CHECK(quietproof_detail::CreateQuietProofSignatureChallengeWithSources(
        claims, options, &statement, &error, clock, random));

    std::vector<uint8_t> request, proof, inspection;
    CHECK(EncodeQuietProofSignatureStatement(statement, &request));
    CHECK(QuietProofBrowserInspect(request, false, &inspection));
    golden(name + ".qpr", request);
    std::array<uint8_t, 32> digest;
    CHECK(QuietProofSignatureStatementDigest(statement, &digest));
    golden(name + ".digest", {digest.begin(), digest.end()});

    QuietProofSignatureEnvelopeMetadataV4 metadata;
    metadata.request = request;
    metadata.profile = static_cast<uint16_t>(fixture.profile);
    metadata.proof_created_at = 1700000001;
    metadata.circuit_digest = PoKSigExpectedCircuitDigest();
    CHECK(EncodeQuietProofSignatureEnvelope(metadata, {1, 2, 3}, &proof));
    CHECK(QuietProofBrowserInspect(proof, true, &inspection));
    CHECK(inspection.size() == request.size() + 61);
    golden(name + ".qpf", proof);
    proof.push_back(0);
    CHECK(!QuietProofBrowserInspect(proof, true, &inspection));
    request.push_back(0);
    CHECK(!QuietProofBrowserInspect(request, false, &inspection));
  }
}
