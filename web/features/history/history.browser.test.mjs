import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { openSync, closeSync } from 'node:fs';
import { resolve } from 'node:path';
import { chromium, webkit } from 'playwright';
import { workflows, providerResponse } from '../request/workflow-fixtures.mjs';

const origin = process.env.QUIETPROOF_SITE_ORIGIN || 'http://127.0.0.1:4175';
const cli = process.env.QUIETPROOF_NATIVE_CLI;
const artifacts = process.env.QUIETPROOF_HISTORY_ARTIFACTS;
assert(cli && artifacts, 'Set QUIETPROOF_NATIVE_CLI and QUIETPROOF_HISTORY_ARTIFACTS.');
const directory = resolve(artifacts, `${Date.now()}-${process.pid}`);
const consentName = 'Keep future requests and completed check records locally';
async function ready(page) { await page.waitForFunction(() => { const button = document.querySelector('.quietproof-verify button[type=submit],.quietproof-request button[type=submit]'); return !!button && !button.disabled; }); }
async function manage(page) { const details = page.locator('.quietproof-history details'); if (!await details.evaluate(e => e.open)) await details.locator('summary').click(); }
async function capture(page, engine, state) {
  await mkdir(directory, { recursive: true });
  for (const [width, height] of [[390, 844], [1440, 900]]) for (const scale of [100, 200]) {
    await page.setViewportSize({ width, height });
    await page.evaluate(scale => {
      let style = document.querySelector('#qp-history-scale'); if (!style) { style = document.createElement('style'); style.id = 'qp-history-scale'; document.head.append(style); }
      style.textContent = `html,.quietproof-request,.quietproof-verify {font-size:${16 * scale / 100}px!important;line-height:1.6}`; scrollTo(0, 0);
    }, scale);
    await page.waitForTimeout(350);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false, state+' fits viewport');
    await page.screenshot({ path: resolve(directory, `${engine}-${width}-${scale}-${state}.png`), fullPage: true, animations: 'disabled' });
  }
  await page.setViewportSize({ width: 1440, height: 900 }); await page.evaluate(() => document.querySelector('#qp-history-scale')?.remove());
}
async function requestForm(page, workflow) {
  await page.getByLabel('Bitcoin network', { exact: true }).selectOption(workflow.network);
  await page.getByLabel('Bitcoin addresses').fill(workflow.claims[0].address);
  await page.getByRole('button', { name: 'Look up outputs', exact: true }).click();
  await page.locator('.quietproof-claims').getByRole('checkbox').check();
  await page.getByLabel('Intended verifier').fill('history-roundtrip.example');
  await page.getByLabel('Purpose', { exact: true }).selectOption('proof-of-funds');
  await page.getByLabel('Message (optional').fill('Public disposable local history round trip');
}
async function rawState(page) {
  return page.evaluate(() => new Promise((resolve, reject) => {
    const request = indexedDB.open('quietproof-local-history-v1', 1);
    request.onerror = () => reject(new Error('Cannot inspect test history'));
    request.onsuccess = () => {
      const db = request.result, tx = db.transaction('state', 'readonly'), get = tx.objectStore('state').get('local');
      get.onsuccess = () => resolve(get.result ? { enabled: get.result.enabled, keys: Object.keys(get.result),
        requests: get.result.requests.map(r => ({ hash: r.hash, bytes: r.bytes.byteLength,
          canonicalBytes: [...new Uint8Array(r.bytes)], keys: Object.keys(r) })),
        checks: get.result.checks.map(r => ({ hash: r.hash, keys: Object.keys(r) })) } : null);
      tx.oncomplete = () => db.close(); tx.onerror = () => { db.close(); reject(new Error('Cannot inspect history')); };
    };
  }));
}
for (const [name, engine] of [['chromium', chromium], ['webkit', webkit]].filter(([name]) => !process.env.QUIETPROOF_UI_ENGINE || process.env.QUIETPROOF_UI_ENGINE === name)) {
  const launch = () => engine.launch({ headless: true, ...(name === 'chromium' && process.env.QUIETPROOF_CHROMIUM_EXECUTABLE ? { executablePath: process.env.QUIETPROOF_CHROMIUM_EXECUTABLE } : {}), ...(name === 'webkit' && process.env.QUIETPROOF_WEBKIT_EXECUTABLE ? { executablePath: process.env.QUIETPROOF_WEBKIT_EXECUTABLE } : {}) });
  test(`${name}: storage-only opt-in, reload, explicit selection and cross-tab clear`, { timeout: 60000, skip: process.env.QUIETPROOF_SIGNATURE_MODE === '0' && 'Website request history requires PoSC request creation' }, async () => {
    const browser = await launch(); let context;
    try {
      context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
      const workflow = workflows[0]; await context.route('https://blockstream.info/**', route => route.fulfill(providerResponse(workflow, route.request().url())));
      const page = await context.newPage(); await page.goto(origin+'/request'); await ready(page); await manage(page);
      await page.getByLabel(consentName, { exact: true }).click();
      await page.getByText('0 saved requests; 0 completed check markers.', { exact: true }).waitFor();
      await requestForm(page, workflow); await page.getByRole('button', { name: 'Create request', exact: true }).click();
      await page.getByText('1 saved requests; 0 completed check markers.', { exact: true }).waitFor();
      await page.reload(); await ready(page); await page.getByText('1 saved requests; 0 completed check markers.', { exact: true }).waitFor();
      await page.goto(origin+'/verify'); await ready(page);
      await page.getByRole('button', { name: 'Use saved request as explicit expectation', exact: true }).click();
      assert.equal(await page.getByLabel('Expected policy source').inputValue(), 'request');
      assert.equal(await page.getByLabel('Verification network (chosen independently)').inputValue(), '');
      const second = await context.newPage(); await second.goto(origin+'/verify'); await ready(second);
      await second.getByText('1 saved requests; 0 completed check markers.', { exact: true }).waitFor();
      await second.getByRole('button', { name: 'Clear history and turn off', exact: true }).click();
      await page.getByText('Local history is off. Nothing new is saved.', { exact: true }).waitFor();
      assert.equal(await page.getByText('Using explicitly selected local request:', { exact: false }).count(), 0);
      assert.equal((await rawState(page)).requests.length, 0);
    } finally { await context?.close(); await browser.close(); }
  });
  test(`${name}: missed tab notifications cannot restore a deleted request through manual save`, { timeout: 60000, skip: process.env.QUIETPROOF_SIGNATURE_MODE === '0' && 'Website request history requires PoSC request creation' }, async () => {
    const browser = await launch(); let context;
    try {
      context = await browser.newContext();
      await context.addInitScript(() => {
        window.BroadcastChannel = undefined;
        const listen = window.addEventListener.bind(window);
        window.addEventListener = (kind, ...args) => { if (kind !== 'focus') listen(kind, ...args); };
      });
      const workflow = workflows[0]; await context.route('https://blockstream.info/**', route => route.fulfill(providerResponse(workflow, route.request().url())));
      const page = await context.newPage(); await page.goto(origin+'/request'); await ready(page); await manage(page);
      await page.getByLabel(consentName, { exact: true }).click();
      await page.getByText('0 saved requests; 0 completed check markers.', { exact: true }).waitFor();
      await requestForm(page, workflow); await page.getByRole('button', { name: 'Create request', exact: true }).click();
      await page.getByText('1 saved requests; 0 completed check markers.', { exact: true }).waitFor();
      const second = await context.newPage(); await second.goto(origin+'/verify'); await ready(second);
      await second.getByRole('button', { name: /^Delete saved request / }).click();
      await second.getByText('0 saved requests; 0 completed check markers.', { exact: true }).waitFor();
      // With notifications and focus refresh disabled, this tab still holds its preview.
      await page.getByRole('button', { name: 'Save this request locally (opt-in required)', exact: true }).click();
      await page.getByText('Local history changed or was cleared.', { exact: false }).waitFor();
      assert.equal(await page.getByRole('region', { name: 'Canonical request preview' }).count(), 0);
      assert.equal((await rawState(page)).requests.length, 0);
    } finally { await context?.close(); await browser.close(); }
  });
  test(`${name}: failed writes never claim opt-in or clear success; corrupt history can be cleared`, { timeout: 60000, skip: process.env.QUIETPROOF_SIGNATURE_MODE === '0' && 'Website request history requires PoSC request creation' }, async () => {
    const browser = await launch(); let quota, corrupt;
    try {
      quota = await browser.newContext({ viewport: { width: 1440, height: 900 }, reducedMotion: 'reduce' });
      await quota.addInitScript(() => { const put = IDBObjectStore.prototype.put; IDBObjectStore.prototype.put = function(...args) { if (this.name === 'state') throw new DOMException('Test quota', 'QuotaExceededError'); return put.apply(this,args); }; });
      const page = await quota.newPage(); await page.goto(origin+'/verify'); await ready(page); await manage(page);
      await page.getByLabel(consentName, { exact: true }).click();
      await page.getByRole('alert').filter({ hasText: 'Local history is unavailable.' }).waitFor();
      assert.equal(await page.getByLabel(consentName, { exact: true }).isChecked(), false);
      await page.getByRole('button', { name: 'Clear history and turn off', exact: true }).click();
      assert.equal(await page.getByText('Local history cleared and turned off.', { exact: true }).count(), 0); await capture(page, name, 'quota-failure');
      corrupt = await browser.newContext({ viewport: { width: 1440, height: 900 }, reducedMotion: 'reduce' });
      const broken = await corrupt.newPage(); await broken.goto(origin+'/verify'); await ready(broken);
      await broken.waitForFunction(() => { const checkbox = document.querySelector('.quietproof-history input'); return !!checkbox && !checkbox.disabled; });
      await broken.evaluate(() => new Promise((resolve,reject) => { const open = indexedDB.open('quietproof-local-history-v1',1); open.onerror=reject; open.onsuccess=()=>{const db=open.result,tx=db.transaction('state','readwrite');tx.objectStore('state').put({version:99},'local');tx.oncomplete=()=>{db.close();resolve()};tx.onerror=reject;}; }));
      await broken.reload(); await ready(broken); await broken.getByRole('alert').filter({ hasText: 'Local history is unavailable.' }).waitFor();
      await manage(broken); await broken.getByRole('button', { name: 'Clear history and turn off', exact: true }).click();
      await broken.getByText('Local history cleared and turned off.', { exact: true }).waitFor(); assert.equal((await rawState(broken)).enabled, false);
    } finally { await quota?.close(); await corrupt?.close(); await browser.close(); }
  });
}
