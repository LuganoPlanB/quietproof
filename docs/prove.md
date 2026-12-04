---
title: Generate a proof
outline: false
---

<script setup>
import ProveForm from '../web/features/prove/ProveForm.vue';
import wasmUrl from 'virtual:quietproof-wasm';
</script>

# Generate a proof

Start with the **request file (`.qpr`)** from the person asking for proof. Choose that file below. Your browser reads it locally, then shows the coins, the exact message to sign and a box for your wallet’s reply.

1. **Check the request.** Review who is asking, why, which coins they listed and when the request expires. If the details look right, select **Copy signing message**.
2. **Sign in your wallet.** In Sparrow, open the wallet for the displayed address and choose **Tools → Sign/Verify Message**. Enter that address, paste the message exactly as copied and use the format shown for the request. For native SegWit choose **BIP322 Simple**. For a legacy Bitcoin Signed Message choose **Standard (Electrum)**. Select **Sign** and copy the resulting signature. In Bitcoin Roots, where the page offers **Copy RPC command**, run that command with your loaded, unlocked wallet and copy the signature it returns. If the request specifies **BIP322 Full for a legacy address**, use the [native signing instructions](./guide/core-signing) or ask the verifier for a new request using the default legacy format.
3. **Make the proof.** Back on this page, paste the wallet’s reply into **Wallet signature or Sparrow signature JSON** and select **Generate proof**. When it’s ready, select **Download .qpf proof** and send that file to the verifier. Keep the signature private. Anyone who has it can make a proof for this request.

Signing a message leaves your bitcoin in place. The prover runs on your computer without a wallet connection, spending key or blockchain lookup. Use a desktop browser with about 2 GiB available for WebAssembly (WASM), plus room for the browser itself. Keep this tab open while it works. Generation can take several minutes. **Cancel** stops the worker and discards its inputs.

<ClientOnly><ProveForm :wasm-url="wasmUrl" /></ClientOnly>

The verifier can [check the proof](./verify) with their original request. To begin a new exchange, [create a request](./request).
