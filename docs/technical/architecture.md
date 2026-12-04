# Technical architecture

The verifier creates a v4 request naming the Bitcoin network, outputs, audience, purpose, signing profile, expiry and nonce. The wallet signs the message derived from that exact request. A native prover may receive the signature in a private receipt. A browser prover takes the wallet’s signature directly.

The circuit checks the ECDSA signature and the HASH160 of the matching compressed public key. The proof contains neither. The public envelope embeds the request, proof creation time, circuit identity, parameters and proof. A verifier must check the request against its own copy and enforce its acceptance policy. Current or historical output status comes from independent Bitcoin evidence.

- [Signing profiles and message derivation](/technical/signature-profiles-v4)
- [ECDSA constraints](/technical/signature-constraints)
- [Verification policy](/guide/signature-possession#verify-with-retained-authority-and-durable-replay-state)
