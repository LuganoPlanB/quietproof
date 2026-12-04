import { test } from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { decodeInspection } from '../../wasm/codec.mjs';
import { setupHistory, HISTORY_LIMITS } from './history.mjs';
function persistence(initial) {
  let state = initial, queue = Promise.resolve(), failWrite = false;
  return { read: async () => structuredClone(state),
    update(fn) { const work = queue.then(() => { const next = fn(structuredClone(state)); if (failWrite) throw new Error('Quota'); state = structuredClone(next); return structuredClone(state); }); queue = work.catch(() => {}); return work; },
    raw: () => state, fail: () => { failWrite = true; } };
}
function harness(store = persistence(), extra = {}) {
  return { store, history: setupHistory({ store, crypto: webcrypto, channelFactory: () => null, events: {}, now: () => 123, ...extra }) };
}
const template = readFileSync(new URL('../../../tests/wasm/fixtures/signature-p2wpkh.qpr', import.meta.url));
const decode = bytes => {
  const encoded = new Uint8Array(61 + bytes.byteLength); encoded.set(new TextEncoder().encode('QWI1'));
  encoded.set(new Uint8Array(bytes), 61); return decodeInspection(encoded.buffer);
};
const bytes = n => {
  const result = Uint8Array.from(template);let offset = 11;
  for (let i=0;i<2;i++) offset += 2 + result[offset] * 256 + result[offset+1];
  result.fill(0,offset,offset+32);result[offset+31]=n;return result.buffer;
};
const metadata = n => decode(bytes(n));
const outcome = { cryptography: 'valid', policy: 'matched', explorer: 'unavailable' };

test('history starts off and stores nothing without an explicit consent ticket', async () => {
  const { history, store } = harness();
  assert.equal(await history.ticket(), null);
  assert.equal(await history.saveRequest(bytes(1), metadata(1), null), false);
  assert.equal(await history.recordCheck(metadata(1), outcome, null), null);
  assert.equal(store.raw(), undefined); history.dispose();
});
test('consented canonical request bytes survive reload without proof payloads or automatic policy selection', async () => {
  const { history, store } = harness(); await history.enable(true);
  const token = await history.ticket(); assert.equal(await history.saveRequest(bytes(1), metadata(1), token), true);
  const next = harness(store).history; await next.refresh();
  assert.deepEqual(new Uint8Array(next.snapshot().requests[0].bytes), new Uint8Array(bytes(1)));
  assert.equal(next.snapshot().requests[0].proof, undefined); assert.equal(next.snapshot().checks.length, 0);
  history.dispose(); next.dispose();
});
test('repeat markers are scoped to retained request/nonce data and never authorize acceptance', async () => {
  const { history } = harness(); await history.enable(true); const token = await history.ticket();
  assert.equal((await history.recordCheck(metadata(1), outcome, token)).repeat, false);
  assert.equal((await history.recordCheck(metadata(1), outcome, token)).repeat, true);
  const changed = bytes(1);new Uint8Array(changed)[changed.byteLength-1] ^= 1;
  const reusedNonce = decode(changed);
  assert.equal((await history.recordCheck(reusedNonce, outcome, token)).repeat, true);
  assert.equal(history.snapshot().checks[0].authorizes, undefined); history.dispose();
});

test('receipts, renamed receipts and trailing private payloads cannot enter history', async () => {
  for (const privateBytes of [new TextEncoder().encode('QPA1private marker').buffer,
    new Uint8Array([...new Uint8Array(bytes(1)), ...new TextEncoder().encode('private marker')]).buffer]) {
    const { history, store } = harness();await history.enable(true);const token=await history.ticket();
    assert.equal(await history.saveRequest(privateBytes, metadata(1), token),false);
    assert.equal(store.raw().requests.length,0);assert.equal(store.raw().checks.length,0);history.dispose();
  }
});
test('public request bytes supply stored metadata and arbitrary witness fields are discarded', async () => {
  const { history,store }=harness();await history.enable(true);const token=await history.ticket();
  assert.equal(await history.saveRequest(bytes(1),{...metadata(1),receipt:'private marker',signature:'private marker'},token),true);
  await history.recordCheck({...metadata(1),witness:'private marker'},outcome,token);
  assert(!JSON.stringify(store.raw()).includes('private marker'));
  assert.equal(store.raw().requests[0].proofMode,'signature-possession');
  assert.equal(store.raw().checks[0].fundsQualifiedAtCheck,false);history.dispose();
});
test('contradictory claimed metadata cannot label another retained public request', async () => {
  const { history,store }=harness();await history.enable(true);const token=await history.ticket();
  assert.equal(await history.recordCheck({...metadata(1),requestBytes:bytes(2)},outcome,token),null);
  assert.equal(store.raw().checks.length,0);history.dispose();
});
test('old markers without a proof mode or qualification never acquire invented claims on reload', async () => {
  const {history,store}=harness();await history.enable(true);const token=await history.ticket();
  await history.recordCheck(metadata(1),outcome,token);
  const prior=structuredClone(store.raw());delete prior.checks[0].proofMode;delete prior.checks[0].fundsQualifiedAtCheck;
  const reloaded=harness(persistence(prior)).history;await reloaded.refresh();
  assert.equal(reloaded.snapshot().checks[0].proofMode,null);
  assert.equal(reloaded.snapshot().checks[0].fundsQualifiedAtCheck,false);history.dispose();reloaded.dispose();
});
test('two service instances serialize check markers for cross-tab duplicate warnings', async () => {
  const store = persistence(), a = harness(store).history, b = harness(store).history;
  await a.enable(true); const token = await a.ticket();
  const results = await Promise.all([a.recordCheck(metadata(1), outcome, token), b.recordCheck(metadata(1), outcome, token)]);
  assert.deepEqual(results.map(r => r.repeat).sort(), [false, true]); await a.refresh(); assert.equal(a.snapshot().checks.length, 2);
  a.dispose(); b.dispose();
});
test('clear in another tab fences a pending digest and keeps all data off', async () => {
  let entered, release; const ready = new Promise(r => { entered = r; });
  const slowCrypto = { randomUUID: webcrypto.randomUUID.bind(webcrypto), subtle: { digest: async (...args) => { entered(); await new Promise(r => { release = r; }); return webcrypto.subtle.digest(...args); } } };
  const store = persistence(), a = harness(store, { crypto: slowCrypto }).history, b = harness(store).history;
  await a.enable(true); const token = await a.ticket(); const pending = a.saveRequest(bytes(1), metadata(1), token);
  let timer;
  try {
    await Promise.race([ready, new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('Digest gate not reached')), 5000); })]);
    await b.clear(); release(); assert.equal(await pending, false); await a.refresh();
    assert.equal(a.snapshot().enabled, false); assert.equal(a.snapshot().requests.length, 0);
  } finally { clearTimeout(timer); release?.(); await pending; a.dispose(); b.dispose(); }
});
test('delete rotates the fence while retaining other requests and removes linked markers', async () => {
  const { history } = harness(); await history.enable(true); const token = await history.ticket();
  await history.saveRequest(bytes(1), metadata(1), token); await history.saveRequest(bytes(2), metadata(2), token);
  await history.recordCheck(metadata(1), outcome, token); const first = history.snapshot().requests[0];
  await history.remove('requests', first.id);
  assert.equal(history.snapshot().requests.length, 1); assert.equal(history.snapshot().checks.length, 0);
  assert.equal(await history.saveRequest(bytes(1), metadata(1), token), false); history.dispose();
});
test('history is bounded and evicts oldest request/check records', async () => {
  const { history } = harness(); await history.enable(true); const token = await history.ticket();
  for (let i = 0; i < 35; i++) { await history.saveRequest(bytes(i), metadata(i), token); await history.recordCheck(metadata(i), outcome, token); }
  assert.equal(history.snapshot().requests.length, HISTORY_LIMITS.requests);
  assert.equal(history.snapshot().checks.length, HISTORY_LIMITS.checks);
  assert.equal(history.snapshot().requests[0].nonce, metadata(27).nonce);
  assert.equal(await history.saveRequest(new ArrayBuffer(4097), metadata(1), token), false);
  history.dispose();
});
test('quota errors never report a successful save', async () => {
  const { history, store } = harness(); await history.enable(true); const token = await history.ticket(); store.fail();
  assert.equal(await history.saveRequest(bytes(1), metadata(1), token), false);
  assert.equal(await history.recordCheck(metadata(1), outcome, token), null);
  assert.equal(history.snapshot().available, false); assert.equal(store.raw().requests.length, 0); history.dispose();
});
test('unavailable storage and malformed state fail locally and can be cleared without affecting crypto', async () => {
  const unavailable = harness({ read: async () => { throw new Error('Private mode'); }, update: async () => { throw new Error('Private mode'); } }).history;
  assert.equal(await unavailable.ticket(), null); assert.match(unavailable.snapshot().error, /verification still work/); unavailable.dispose();
  const broken = harness(persistence({ version: 9 })).history; await broken.refresh(); assert.equal(broken.snapshot().available, false);
  assert.equal(await broken.clear(), true); assert.equal(broken.snapshot().available, true); assert.equal(broken.snapshot().enabled, false); broken.dispose();
});
test('only completed matching crypto results create markers', async () => {
  const { history } = harness(); await history.enable(true); const token = await history.ticket();
  assert.equal(await history.recordCheck(metadata(1), { ...outcome, cryptography: 'invalid' }, token), null);
  assert.equal(await history.recordCheck(metadata(1), { ...outcome, policy: 'rejected' }, token), null);
  assert.equal(history.snapshot().checks.length, 0); history.dispose();
});
test('focus refresh does not reset unchanged history and dispose fences pending work', async () => {
  let focus; const { history } = harness(undefined, { events: { addEventListener(_, fn) { focus = fn; }, removeEventListener() {} } });
  await history.enable(true); const events = []; history.subscribe((_, kind) => events.push(kind));
  focus(); await history.refresh(); assert.equal(events.includes('reset'), false);
  const token = await history.ticket(); history.dispose(); assert.equal(await history.saveRequest(bytes(1), metadata(1), token), false);
});
test('ticket refresh detects a missed cross-tab deletion before pending work can use the new epoch', async () => {
  const store = persistence(), a = harness(store).history, b = harness(store).history;
  await a.enable(true); const token = await a.ticket();
  await a.saveRequest(bytes(1), metadata(1), token); await b.refresh();
  const events = []; a.subscribe((_, kind) => events.push(kind));
  await b.remove('requests', b.snapshot().requests[0].id);
  assert.notEqual(await a.ticket(), token); assert.equal(events.at(-1), 'reset');
  assert.equal(a.snapshot().requests.length, 0);
  await a.ticket(); assert.equal(events.at(-1), 'entries');
  a.dispose(); b.dispose();
});

test('mixed history keeps current requests available after the upgrade', async () => {
  const { history, store } = harness();
  await history.enable(true);
  await history.saveRequest(bytes(1), metadata(1), await history.ticket());
  const current = store.raw().requests[0];
  const old = readFileSync(new URL('../../../tests/wasm/fixtures/0.qpr', import.meta.url));
  store.raw().requests.unshift({ ...current, bytes: Uint8Array.from(old).buffer, proofMode: 'key-knowledge' });
  const next = harness(store).history;
  await next.refresh();
  assert.equal(next.snapshot().requests.length, 1);
  assert.deepEqual(next.snapshot().requests[0].bytes, current.bytes);
  history.dispose(); next.dispose();
});
