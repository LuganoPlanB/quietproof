import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { walletSignature } from './signature.mjs';

const material = { message: 'quietproof:signature:v4:' + '12'.repeat(32), address: 'bc1qexample' };
const metadata = { network: 'mainnet', signingKind: 'p2wpkh', signatureProfileName: 'bip322-ecdsa-v1', signatureProfileVersion: 1 };
const wrapper = { network: 'mainnet', address: material.address, scriptKind: 'p2wpkh',
  messageSha256: createHash('sha256').update(material.message).digest('hex'), signingProfile: metadata.signatureProfileName,
  profileVersion: 1, format: 'bip322-simple', signature: 'smpAAAA' };
const decode = text => walletSignature(text, metadata, material);

test('preserves wallet clipboard bytes and selects the declared Sparrow transport', async () => {
  for (const raw of ['smpAAAA', 'fulAAAA', 'AAAA', 'IQ==']) {
    const { signature, format } = await decode(raw + '\n');
    assert.equal(new TextDecoder().decode(signature), raw);
    assert.equal(format, 0);
  }
  for (const [name, id] of [['bip322-simple', 1], ['bip322-full', 2], ['standard', 3], ['bip137', 3]]) {
    const parsed = await decode(JSON.stringify({ ...wrapper, format: name }));
    assert.equal(parsed.format, id);
    assert.equal(new TextDecoder().decode(parsed.signature), wrapper.signature);
  }
});

test('rejects mismatched Sparrow metadata and malformed or oversized signature inputs', async () => {
  for (const [key, value] of Object.entries({ address: 'another', network: 'signet', messageSha256: '00'.repeat(32),
    signingProfile: 'unknown', scriptKind: 'p2pkh', profileVersion: 2, format: 'psbt', signature: [] }))
    await assert.rejects(decode(JSON.stringify({ ...wrapper, [key]: value })));
  for (const value of ['{}', '{', '', 'A A', 'A'.repeat(232), ' '.repeat(16385)]) await assert.rejects(decode(value));
});

test('checks the exact address and signing message in Sparrow signed-message files', async () => {
  const block = ['-----BEGIN BITCOIN SIGNED MESSAGE-----', material.message,
    '-----BEGIN BITCOIN SIGNATURE-----', material.address, wrapper.signature, '-----END BITCOIN SIGNATURE-----'].join('\r\n');
  assert.equal(new TextDecoder().decode((await decode(block)).signature), wrapper.signature);
  await assert.rejects(decode(block.replace(material.address, 'other')));
  await assert.rejects(decode(block.replace(material.message, 'other')));
});
