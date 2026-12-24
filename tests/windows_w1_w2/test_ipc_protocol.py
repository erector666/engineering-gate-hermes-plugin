import hashlib
import pytest

from engineering_gate_windows.ipc_protocol import (
    challenge_payload, dispatch_payload, digest_content, exact, sign, verify, validate_result,
)


def keys():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    a, b = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    return a, a.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw), b


def test_mutual_auth_and_dispatch_bindings():
    private, public, _ = keys()
    c = challenge_payload('worker.pipe', 'c' * 64, 'a' * 64, 'authority', 'worker')
    sig = sign(private, c); verify(public, c, sig)
    d = dispatch_payload('c' * 64, 'a' * 64, 'permit', 'f' * 128, 'file.txt', 'body')
    verify(public, d, sign(private, d))


def test_wrong_signing_key_rejected():
    _, public, rogue = keys(); c = challenge_payload('pipe', 'c'*64, 'a'*64, 'auth', 'worker')
    with pytest.raises(ValueError): verify(public, c, sign(rogue, c))


def test_authority_nonce_substitution_rejected():
    private, public, _ = keys(); c = challenge_payload('pipe', 'c'*64, 'a'*64, 'auth', 'worker')
    sig = sign(private, c); c['authority_nonce'] = 'b'*64
    with pytest.raises(ValueError): verify(public, c, sig)


@pytest.mark.parametrize('field,value', [('target','other.txt'), ('content','altered')])
def test_altered_dispatch_rejected(field, value):
    private, public, _ = keys(); d = dispatch_payload('c'*64, 'a'*64, 'p', 's'*128, 'x.txt', 'body')
    sig = sign(private, d); d[field] = value
    with pytest.raises(ValueError): verify(public, d, sig)


@pytest.mark.parametrize('field,value', [('client_nonce','x'*64), ('authority_nonce','x'*64), ('permit_id','other'), ('digest','0'*64)])
def test_wrong_response_bindings_rejected(field, value):
    response = {'type':'worker.result','version':1,'client_nonce':'c'*64,'authority_nonce':'a'*64,'permit_id':'p','digest':hashlib.sha256(b'body').hexdigest(),'ok':True,'uncertain':False}
    response[field] = value
    with pytest.raises(ValueError): validate_result(response,'c'*64,'a'*64,'p','body')


def test_replayed_response_nonce_and_exact_schemas():
    assert exact({'type':'worker.hello','version':1,'client_nonce':'c'*64}, {'type','version','client_nonce'})
    assert not exact({'type':'worker.hello','version':1,'client_nonce':'c'*64,'role':'builder'}, {'type','version','client_nonce'})
    assert not exact({'type':'worker.hello','version':1}, {'type','version','client_nonce'})
    replay = {'type':'worker.result','version':1,'client_nonce':'a'*64,'authority_nonce':'a'*64,'permit_id':'p','digest':digest_content('body'),'ok':True,'uncertain':False}
    with pytest.raises(ValueError): validate_result(replay,'b'*64,'a'*64,'p','body')

