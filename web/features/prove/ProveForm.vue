<script setup>
import { onUnmounted, ref } from 'vue';
import { loadWasmAsset } from '../../wasm/asset.mjs';
import SigningInstructions from '../request/SigningInstructions.vue';
import { signingMaterial } from '../request/signing.mjs';
const props = defineProps({ wasmUrl: String });
const request = ref(null), signature = ref(''), material = ref(null), metadata = ref(null);
const status = ref(''), error = ref(''), download = ref(''), busy = ref(false);
let controller;
function clearProof() {
  if (download.value) URL.revokeObjectURL(download.value);
  download.value = ''; error.value = ''; status.value = '';
}
function cancel() {
  controller?.abort(); busy.value = false; signature.value = ''; clearProof();
}
onUnmounted(cancel);
async function run(proving) {
  controller?.abort(); clearProof();
  const file = request.value;
  if (!file || !file.size || file.size > 4096) { error.value = 'Choose a .qpr request of at most 4096 bytes.'; return; }
  const owner = new AbortController();
  controller = owner;
  busy.value = true; status.value = proving ? 'Generating proof locally. Keep this tab open.' : 'Reading request…';
  let worker;
  function call(message, transfer) {
    owner.signal.throwIfAborted();
    return new Promise((resolve, reject) => {
      const abort = () => reject(new DOMException('Cancelled', 'AbortError'));
      owner.signal.addEventListener('abort', abort, { once: true });
      const finish = fn => value => { owner.signal.removeEventListener('abort', abort); fn(value); };
      worker.onerror = finish(() => reject(new Error('The proof worker stopped. Check available memory and retry.')));
      worker.onmessage = finish(({ data }) => data.type === 'error' ? reject(new Error(data.message)) : resolve(data));
      worker.postMessage(message, transfer);
    });
  }
  try {
    const wasm = await loadWasmAsset(props.wasmUrl, { fetch: globalThis.fetch, signal: owner.signal,
      check: () => owner.signal.throwIfAborted(), label: 'proving' });
    owner.signal.throwIfAborted();
    worker = new Worker(new URL('../../wasm/worker.mjs', import.meta.url), { type: 'module' });
    owner.signal.addEventListener('abort', () => worker.terminate(), { once: true });
    await call({ id: 1, type: 'initialize', bytes: wasm }, [wasm]);
    const bytes = await file.arrayBuffer();
    if (proving) {
      const response = await call({ id: 2, type: 'prove', request: bytes, signature: signature.value }, [bytes]);
      owner.signal.throwIfAborted();
      download.value = URL.createObjectURL(new Blob([response.bytes], { type: 'application/octet-stream' }));
      signature.value = ''; status.value = 'Proof ready. Give the downloaded .qpf to the verifier.';
    } else {
      const response = await call({ id: 2, type: 'signingMaterial', request: bytes }, [bytes]);
      const info = response.metadata;
      const signer = { scriptKind: info.signingKind, program: info.claims[0].program, address: response.material.address };
      const instructions = await signingMaterial(info.requestBytes, info, [signer]);
      owner.signal.throwIfAborted();
      if (instructions.message !== response.material.message) throw new Error('Inconsistent signing message.');
      metadata.value = info; material.value = instructions; status.value = '';
    }
  } catch (e) {
    if (!owner.signal.aborted) { error.value = e.message; status.value = ''; }
  } finally { worker?.terminate(); if (controller === owner) busy.value = false; }
}
function select(event) {
  cancel(); material.value = null; metadata.value = null;
  request.value = event.target.files[0]; if (request.value) run(false);
}
</script>

<template>
  <section class="qp-prover">
    <label for="prove-request">Request file (.qpr)</label>
    <input id="prove-request" type="file" accept=".qpr" @change="select">
    <template v-if="material">
      <p>Verifier <strong>{{ metadata.verifier }}</strong> · {{ metadata.purpose }} · {{ metadata.network }}.
        Expires {{ new Date(Number(metadata.expiresAt) * 1000).toISOString() }}.</p>
      <details><summary>Review disclosed outputs ({{ metadata.claims.length }})</summary>
        <ul><li v-for="claim in metadata.claims" :key="claim.txid + ':' + claim.vout">{{ claim.txid }}:{{ claim.vout }} · {{ claim.amountSats }} sats · {{ claim.scriptKind }}</li></ul>
      </details>
      <SigningInstructions :material="material" />
      <label for="wallet-signature">Wallet signature or Sparrow signature JSON</label>
      <textarea id="wallet-signature" v-model="signature" :disabled="busy" maxlength="16384" rows="4"
        autocomplete="off" autocapitalize="off" spellcheck="false" @input="clearProof" />
      <button type="button" :disabled="busy || !signature.trim()" @click="run(true)">Generate proof</button>
    </template>
    <button v-if="busy" type="button" @click="cancel">Cancel</button>
    <p role="status">{{ status }}</p>
    <p v-if="error" role="alert">{{ error }}</p>
    <a v-if="download" :href="download" download="quietproof.qpf">Download .qpf proof</a>
  </section>
</template>

<style scoped>
.qp-prover { overflow-wrap: anywhere; }
label { display: block; font-weight: 600; margin-block: 1rem .25rem; }
textarea { width: 100%; padding: .5rem; border: 1px solid var(--vp-c-divider); }
button { margin: .5rem .5rem .5rem 0; padding: .5rem 1rem; border: 1px solid currentColor; border-radius: .25rem; }
button:disabled { opacity: .6; }
</style>
