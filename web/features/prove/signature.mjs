// The canonical request selects the signature profile. A Sparrow export can
// assert public metadata, but never overrides the signed message or signer.
export async function walletSignature(text, metadata, material) {
  if (typeof text !== 'string' || text.length > 16384) throw new Error('Signature input is too large.');
  let signature = text.trim(), format = 0;
  if (signature.startsWith('-----BEGIN BITCOIN SIGNED MESSAGE-----')) {
    const lines = signature.split(/\r?\n/);
    if (lines.length !== 6 || lines[0] !== '-----BEGIN BITCOIN SIGNED MESSAGE-----' ||
        lines[1] !== material.message || lines[2] !== '-----BEGIN BITCOIN SIGNATURE-----' ||
        lines[3] !== material.address || lines[5] !== '-----END BITCOIN SIGNATURE-----')
      throw new Error('Sparrow signed message does not match the request.');
    signature = lines[4];
  } else if (signature.startsWith('{')) {
    let wrapper;
    try { wrapper = JSON.parse(signature); }
    catch { throw new Error('Invalid Sparrow signature JSON.'); }
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(material.message)));
    const hex = Array.from(digest, b => b.toString(16).padStart(2, '0')).join('');
    if (wrapper.network !== metadata.network || wrapper.address !== material.address ||
        wrapper.scriptKind !== metadata.signingKind || wrapper.messageSha256 !== hex ||
        ('signingProfile' in wrapper && wrapper.signingProfile !== metadata.signatureProfileName) ||
        ('profileVersion' in wrapper && wrapper.profileVersion !== metadata.signatureProfileVersion))
      throw new Error('Sparrow export does not match the request.');
    const formats = new Map([['bip322-simple', 1], ['bip322-full', 2], ['bitcoin-message', 3],
      ['standard', 3], ['electrum', 3], ['bip137', 3]]);
    format = formats.get(wrapper.format);
    if (!format) throw new Error('Unsupported Sparrow signature format.');
    signature = wrapper.signature;
  }
  if (typeof signature !== 'string' || signature.length > 231 || !/^[A-Za-z0-9+/]+={0,2}$/.test(signature))
    throw new Error('Paste a wallet signature or a matching Sparrow signature export.');
  return { signature: new TextEncoder().encode(signature).buffer, format };
}
