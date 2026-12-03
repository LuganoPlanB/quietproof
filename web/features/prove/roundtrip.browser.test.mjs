import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { chromium } from 'playwright';
import { workflows, providerResponse } from '../request/workflow-fixtures.mjs';

const origin = process.env.QUIETPROOF_SITE_ORIGIN || 'http://127.0.0.1:4174';
for (const [kind, profile] of [['p2wpkh', '1'], ['p2pkh', '2'], ['p2pkh', '1']]) {
  test('browser request, prove and verify ' + kind + ' profile ' + profile, {
    timeout: 900000, skip: process.env.QUIETPROOF_SIGNATURE_MODE === '0',
  }, async () => {
    const browser = await chromium.launch({ executablePath: process.env.QUIETPROOF_CHROMIUM_EXECUTABLE });
    const dir = await mkdtemp(join(tmpdir(), 'posc-web-'));
    try {
      const page = await browser.newPage();
      const fixture = workflows.find(w => w.id === 'mainnet-' + kind);
      await page.route('https://blockstream.info/**', route =>
        route.fulfill(providerResponse(fixture, route.request().url())));
      await page.goto(origin + '/request');
      await page.getByLabel('Bitcoin addresses').fill(fixture.claims[0].address);
      await page.getByRole('button', { name: 'Look up outputs' }).click();
      await page.locator('.quietproof-claims input').check();
      await page.getByLabel('Intended verifier').fill('browser-roundtrip');
      await page.getByLabel('Request lifetime in seconds', { exact: false }).fill('3600');
      await page.getByLabel('Signing procedure', { exact: true }).selectOption(profile);
      await page.getByRole('button', { name: 'Create request', exact: true }).click();
      async function download(label, file) {
        const response = page.waitForEvent('download');
        await page.getByRole('link', { name: label }).click();
        await (await response).saveAs(file);
      }
      const qpr = join(dir, 'expected.qpr'), qpf = join(dir, 'proof.qpf');
      await download('Download .qpr request', qpr);
      const message = await page.getByLabel('Exact message to sign').inputValue();
      const signature = execFileSync('python3', ['tests/wasm/sign_browser_request.py', qpr], { encoding: 'utf8' }).trim();
      const unexpected = [];
      page.on('request', req => {
        if ((!req.url().startsWith(origin + '/') && !req.url().startsWith('blob:')) || req.method() !== 'GET')
          unexpected.push(req.method());
      });
      await page.goto(origin + '/prove');
      await page.getByLabel('Request file (.qpr)', { exact: true }).setInputFiles(qpr);
      assert.equal(await page.getByLabel('Exact message to sign').inputValue(), message);
      const field = page.getByLabel('Wallet signature or Sparrow signature JSON');
      await field.fill('AAAA');
      await page.getByRole('button', { name: 'Generate proof' }).click();
      await page.getByRole('alert').waitFor();
      assert.equal(await page.getByRole('link', { name: 'Download .qpf proof' }).count(), 0);
      let pasted = signature;
      if (kind === 'p2wpkh') {
        // Sparrow's signed-message file contains the unprefixed witness.
        pasted = ['-----BEGIN BITCOIN SIGNED MESSAGE-----', message, '-----BEGIN BITCOIN SIGNATURE-----',
          fixture.claims[0].address, signature.slice(3), '-----END BITCOIN SIGNATURE-----'].join('\n');
      } else if (profile === '2') {
        pasted = JSON.stringify({ network: fixture.network, address: fixture.claims[0].address, scriptKind: kind,
          format: 'standard', signature, messageSha256: createHash('sha256').update(message).digest('hex') });
      }
      await field.fill(pasted);
      await page.getByRole('button', { name: 'Generate proof' }).click();
      await page.getByRole('link', { name: 'Download .qpf proof' }).waitFor({ timeout: 600000 });
      assert.equal(await field.inputValue(), '');
      await download('Download .qpf proof', qpf);
      await page.goto(origin + '/verify');
      await page.getByLabel('Proof file (.qpf)', { exact: true }).setInputFiles(qpf);
      await page.getByLabel('Expected request file (.qpr)', { exact: true }).setInputFiles(qpr);
      await page.getByLabel('Verification network (chosen independently)').selectOption('mainnet');
      await page.getByRole('button', { name: 'Verify offline' }).click();
      const results = page.getByRole('region', { name: 'Verification results' });
      await results.waitFor({ timeout: 300000 });
      assert.equal(await results.locator('[data-result=crypto]').innerText(), 'Valid');
      assert.equal(await results.locator('[data-result=policy]').innerText(), 'Matched at check time');
      assert.deepEqual(unexpected, []);
    } finally { await browser.close(); await rm(dir, { recursive: true, force: true }); }
  });
}
