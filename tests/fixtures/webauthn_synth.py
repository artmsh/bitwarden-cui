"""Synthetic WebAuthn fixtures for the connector test that needs no server
writes: a software P-256 credential plus a challenge in the shape of
Vaultwarden's provider-7 data, and an independent verifier of the assertion
the connector returns.

  python3 -I tests/fixtures/webauthn_synth.py make <rpId> <dir>
  python3 -I tests/fixtures/webauthn_synth.py verify <dir> <token.json> <origin>
"""
import base64, hashlib, json, os, sys
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

b64 = lambda b: base64.b64encode(b).decode()
b64u = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
unb64u = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def make(rp_id, d):
    key = ec.generate_private_key(ec.SECP256R1())
    cred_id, challenge = os.urandom(32), os.urandom(32)
    pkcs8 = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    pub = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    json.dump({"rpId": rp_id, "credentialId": b64(cred_id), "privateKey": b64(pkcs8)}, open(f"{d}/cred.json", "w"))
    open(f"{d}/pub.pem", "wb").write(pub)
    # webauthn-rs RequestChallengeResponse.publicKey, as Vaultwarden serializes it
    json.dump({"challenge": b64u(challenge), "timeout": 60000, "rpId": rp_id,
               "allowCredentials": [{"type": "public-key", "id": b64u(cred_id)}],
               "userVerification": "discouraged", "extensions": {"appid": f"https://{rp_id}/app-id.json"}},
              open(f"{d}/challenge.json", "w"), separators=(",", ":"))


def verify(d, token_file, origin):
    tok = json.load(open(token_file))
    ch = json.load(open(f"{d}/challenge.json"))
    cred = json.load(open(f"{d}/cred.json"))
    pub = serialization.load_pem_public_key(open(f"{d}/pub.pem", "rb").read())
    cid = base64.b64decode(cred["credentialId"])
    assert tok["type"] == "public-key", tok["type"]
    assert unb64u(tok["id"]) == cid and unb64u(tok["rawId"]) == cid, "credential id"
    r = tok["response"]
    cdj = unb64u(r["clientDataJson"])
    cd = json.loads(cdj)
    assert cd["type"] == "webauthn.get", cd
    assert cd["challenge"] == ch["challenge"], ("challenge", cd["challenge"], ch["challenge"])
    assert cd["origin"] == origin, ("origin", cd["origin"])
    ad = unb64u(r["authenticatorData"])
    assert ad[:32] == hashlib.sha256(ch["rpId"].encode()).digest(), "rpIdHash"
    assert ad[32] & 1, "user presence flag"
    pub.verify(unb64u(r["signature"]), ad + hashlib.sha256(cdj).digest(), ec.ECDSA(hashes.SHA256()))
    print(f"assertion valid: challenge, origin {origin}, rpId {ch['rpId']}, signCount {int.from_bytes(ad[33:37], 'big')}")


if __name__ == "__main__":
    {"make": lambda: make(sys.argv[2], sys.argv[3]),
     "verify": lambda: verify(sys.argv[2], sys.argv[3], sys.argv[4])}[sys.argv[1]]()
