---
title: Where QuietProof can help
description: Custody, audit, proof-of-funds, credit, wallet continuity, and collaborative Bitcoin workflows.
---

# Where QuietProof can help

QuietProof is most useful when one party needs request-bound evidence of Bitcoin signature custody **before** it makes sense to move funds, expose a public key, negotiate a contract, or assemble a collaborative transaction.

## Custody and audit

### Custody attestation without key disclosure

A custodian, exchange, fund, broker, or escrow operator can answer:

> We possess a wallet signature for your exact request about these disclosed native P2WPKH or compressed-key P2PKH outputs.

The public proof can be checked without publishing the compressed public keys
or spending the claimed outputs. Native PoSC signing uses fixed synthetic
BIP322 virtual transactions; it does not fund or broadcast a transaction.

Default PoSC permits delegated signature custody and does not prove private-key
knowledge, signing time or exclusive control. Explicit PoKC has a separate
key-knowledge relation. A complete proof of reserves must also address liabilities, asset completeness, valuation, and the possibility of shared or borrowed key access.

### Auditor-to-custodian challenges

An auditor can create a fresh, short-lived request for a known UTXO set. The custodian reviews it and returns a bound proof. The auditor independently checks the output data against Bitcoin and records the challenge as consumed.

This workflow reduces the value of copied historical proofs and cleanly separates signature-custody evidence from the auditor’s chain, confirmation, value, and policy checks.

## Qualification before a deal

### Proof of disclosed funds

An OTC desk, property seller, large merchant, escrow service, or institutional onboarding team can ask a counterparty to demonstrate control of disclosed funds before investing in a negotiation.

The selected coins and values are disclosed and traceable. The proof does not reveal keys or the full wallet balance.

### Collateral preflight

A prospective borrower can demonstrate control of proposed collateral before the parties negotiate a multisig migration, DLC, escrow, or other locking arrangement.

```text
discovery → off-chain proof of control → terms agreed → actual collateral transaction
```

QuietProof does not lock the collateral. It only makes the pre-contract capability check possible.

### Buyer, seller, or operator bonds

A marketplace may ask a seller to prove control of a disclosed bond UTXO, or ask a buyer to demonstrate funding capability, before starting costly legal, KYC, escrow, or fulfillment work.

## Separate proofs in application workflows

Applications checking funds under different keys can request and verify a separate proof for each key. The application must define how those requests and acceptance decisions relate. Neither signature custody nor key knowledge establishes a common person or organization.

## Collaborative Bitcoin protocols

### CoinJoin admission

A coordinator can ask a participant to prove control of a proposed supported input before spending resources on transaction construction. This can deter fake-input registration while avoiding premature public-key disclosure.

### Liquidity and channel qualification

An on-chain funding source or disclosed bond can be checked before channel opening, liquidity leasing, federated-service participation, or another coordinated funding operation begins.

QuietProof itself is not a Lightning protocol and proves no off-chain balance or channel state.

### Escrow and bridge preflight

An application can use key-control evidence as one input to an escrow or bridge decision. A valid QuietProof never proves that bitcoin is locked, that destination-chain state is final, or that one-time issuance occurred. Those remain separate, mandatory controls.

## Voluntary redemption on a post-quantum Bitcoin fork

Suppose a Bitcoin hard fork lets you claim coins at a new address protected by post-quantum signatures. If your old Bitcoin address has only ever revealed a fingerprint of its public key, you have a reason to keep the full key private. Someone who obtains it could use a sufficiently powerful quantum computer to recover the spending key. [Bitcoin’s discussion of quantum key recovery](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki)

To opt in, you would sign a request in your old wallet naming the fork, the snapshot block, your specific coins and your new address. QuietProof would let you send proof that you had a valid wallet signature for that exact request. The claim would link the old coins to the new address while keeping the signature and old public key private. [What QuietProof proves](/what-it-proves)

The fork would have to verify the proof, check the coins and their amounts against its snapshot, and credit the signed destination only once per eligible output. Your original bitcoin would stay in place whether you claimed or did nothing.

This is a proposed use. If the old public key is already exposed, a claim cannot undo that exposure. Before relying on redemption, the fork would need independent review of whether a quantum attacker could forge a claim or learn the hidden key from its proof. [QuietProof’s security assumptions](/security)

## “Skin in the game” and future directions

V1 works with disclosed outputs and disclosed values. It could become one part of a later system that proves richer private statements:

1. Key knowledge for a known compressed-key hash.
2. Key knowledge plus membership in a committed UTXO set.
3. A hidden UTXO controlled by the prover.
4. Hidden aggregate value meeting a threshold.
5. Private solvency or credit credentials.

Those are roadmap directions, not current QuietProof claims. Each would require a new construction and security analysis.

## A quick fit check

QuietProof may fit when:

- The relevant outputs are native P2WPKH or compressed-key P2PKH.
- All outputs share one key hash.
- The verifier already knows which outputs and values it wants to check.
- Avoiding public-key disclosure before spend has practical value.
- The application can issue fresh challenges and verify independent Bitcoin data.

It is not a good fit for a large modern HD wallet in which every UTXO uses a fresh key. Each proof supports one key; different keys require separate proofs.

[Read the current limits in detail →](/limitations)
