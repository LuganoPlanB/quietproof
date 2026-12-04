# How a proof works

1. **Request.** The verifier selects specific outputs, states why it is asking, sets an expiry and keeps the original request.
2. **Prove.** The signer checks the request and signs the displayed message in their wallet. The prover uses that signature to build a proof locally. It can be a different person from the signer.
3. **Verify.** The verifier checks the proof against its original request. It checks the amounts and unspent status separately, using a Bitcoin data source it trusts.

Signing leaves the coins in place. The verifier sees the claimed outputs and amounts. The wallet signature and public key stay private. [Try the browser workflow](./browser-tool) or [use the native tools](./signature-possession).
