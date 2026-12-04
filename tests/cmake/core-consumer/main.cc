#include "quietproof/signature_challenge.h"
#include "quietproof/bitcoin_core.h"
#include "poksig/prover.h"
int main() {
  using namespace proofs;
  PoKSigProofV1 signature_output{{17}};
  if (PoKSigProveReceipt({}, {}, &signature_output, {true}) || signature_output.bytes != std::vector<uint8_t>{17}) return 7;
  QuietProofClaimV1 first;
  first.txid[0] = 1;
  first.amount_sats = 7;
  first.program[0] = 1;
  auto second = first;
  second.txid[0] = 2;
  second.amount_sats = 11;
  first.script_kind = QuietProofScriptKind::kP2pkh;
  QuietProofSignatureStatementV4 statement;
  statement.network = QuietProofNetwork::kRegtest;
  statement.verifier = "installed-consumer";
  statement.purpose = "proof-of-funds";
  statement.signing_kind = QuietProofScriptKind::kP2pkh;
  statement.nonce[0] = 1;
  statement.bip322_message_hash[0] = 2;
  statement.not_before = 1;
  statement.expires_at = 100;
  statement.claims = {first, second};
  std::vector<uint8_t> wire;
  QuietProofSignatureStatementV4 decoded;
  if (!EncodeQuietProofSignatureStatement(statement, &wire) ||
      !DecodeQuietProofSignatureStatement(wire, &decoded) ||
      decoded.statement_version != 4 || decoded.claims.size() != 2) return 4;
  std::vector<uint8_t> script{0x76, 0xa9, 0x14};
  script.insert(script.end(), first.program.begin(), first.program.end());
  script.insert(script.end(), {0x88, 0xac});
  if (!QuietProofMatchesScript(first, script) ||
      QuietProofMatchesScript(second, script)) return 5;
  script.push_back(0);
  return QuietProofMatchesScript(first, script) ? 6 : 0;
}
