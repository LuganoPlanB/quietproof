"""Sign a public disposable browser test request using the independent BIP322 oracle."""
import base64
import sys
from pathlib import Path

from signature_fixtures import core, public_request, ref

request = public_request(Path(sys.argv[1]))
kind = request['signing_kind']
key = bytes([2]) + ref.GENERATOR[0].to_bytes(32, 'big')
assert all(c['program'] == ref.hash160(key).hex() for c in request['claims'])
legacy = request['profile'] == 2
derived = ref.bitcoin_message_profile(request) if legacy else ref.virtual_profile(request)
r = ref.GENERATOR[0]
s = (int.from_bytes(derived['z'], 'big') + r) % ref.ORDER
if legacy:
    recovery = (ref.GENERATOR[1] & 1) ^ int(s > ref.ORDER // 2)
    raw = bytes([31 + recovery]) + r.to_bytes(32, 'big') + min(s, ref.ORDER-s).to_bytes(32, 'big')
    prefix = ''
else:
    der = core.encode_signature(r, min(s, ref.ORDER-s))
    assert ref.integer_verify(derived['z'], der, key)
    if kind == 0:
        raw = bytes([2]) + ref.varbytes(der) + ref.varbytes(key)
        prefix = 'smp'
    else:
        raw = ref.serialize(core.replace_unlock(derived['tx'], kind, der, key))
        prefix = 'ful'
print(prefix + base64.b64encode(raw).decode('ascii'))
