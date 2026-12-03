---
title: Generate a proof
outline: false
---

<script setup>
import ProveForm from '../web/features/prove/ProveForm.vue';
import wasmUrl from 'virtual:quietproof-wasm';
</script>

# Generate a proof

Open the verifier’s request, review its outputs and sign the displayed message in Bitcoin Roots or Sparrow. Paste the signature below. The prover runs locally in a disposable browser worker. It needs no wallet connection, private key or blockchain lookup. Anyone who receives the signature can generate a proof for this request, so share only the resulting proof.

Use a desktop browser with about 2 GiB available for WASM plus room for the browser itself. Generation can take several minutes. Cancel to stop the worker and discard its inputs.

<ClientOnly><ProveForm :wasm-url="wasmUrl" /></ClientOnly>

The verifier can [check the proof](./verify) with their original request. To begin a new exchange, [create a request](./request).
