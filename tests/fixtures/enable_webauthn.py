"""Enable WebAuthn two-step login on a test account with a software
authenticator (P-256, "none" attestation), the way a browser would register a
security key. The credential (id + PKCS#8 private key) is printed as JSON so
the E2E test can load it into Chrome's virtual authenticator.

  python3 -I tests/fixtures/enable_webauthn.py <server> <email> <password> > webauthn-cred.json
"""
import base64, hashlib, json, os, struct, sys
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from register import http  # noqa: E402  (same TLS context and headers)

b64 = lambda b: base64.b64encode(b).decode()
b64u = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def cbor(x):
    """Just enough canonical CBOR for an attestation object and a COSE key."""
    def head(major, n):
        if n < 24: return bytes([major << 5 | n])
        if n < 256: return bytes([major << 5 | 24, n])
        if n < 65536: return bytes([major << 5 | 25]) + struct.pack(">H", n)
        return bytes([major << 5 | 26]) + struct.pack(">I", n)
    if isinstance(x, bool): raise TypeError
    if isinstance(x, int): return head(0, x) if x >= 0 else head(1, -1 - x)
    if isinstance(x, bytes): return head(2, len(x)) + x
    if isinstance(x, str): b = x.encode(); return head(3, len(b)) + b
    if isinstance(x, dict):
        return head(5, len(x)) + b"".join(cbor(k) + cbor(v) for k, v in x.items())
    raise TypeError(type(x))


def main():
    server, email, password = sys.argv[1:4]
    # WebAuthn binds credentials to the server's configured DOMAIN (relying
    # party id and origin); with DOMAIN unset Vaultwarden uses http://localhost,
    # which no browser on the real URL can satisfy
    st, raw = http("GET", f"{server}/api/config")
    vault_origin = json.loads(raw)["environment"]["vault"].rstrip("/") if st == 200 else None
    if vault_origin != server.rstrip("/"):
        sys.exit(f"the server's DOMAIN is {vault_origin!r}, not {server!r}: set DOMAIN={server} in Vaultwarden "
                 "first (WebAuthn relying party id and origin come from it)")
    norm = email.strip().lower()
    st, raw = http("POST", f"{server}/identity/accounts/prelogin", {"email": norm})
    pre = json.loads(raw)
    if pre["kdf"] == 0:
        mk = PBKDF2HMAC(hashes.SHA256(), 32, norm.encode(), pre["kdfIterations"]).derive(password.encode())
    else:
        mk = Argon2id(salt=hashlib.sha256(norm.encode()).digest(), length=32, iterations=pre["kdfIterations"],
                      lanes=pre["kdfParallelism"], memory_cost=pre["kdfMemory"] * 1024).derive(password.encode())
    auth = b64(PBKDF2HMAC(hashes.SHA256(), 32, password.encode(), 1).derive(mk))
    st, raw = http("POST", f"{server}/identity/connect/token", form={
        "grant_type": "password", "username": norm, "password": auth, "scope": "api offline_access",
        "client_id": "cli", "deviceType": "8", "deviceIdentifier": "11111111-2222-4333-8444-555555555555",
        "deviceName": "fixture"})
    if st != 200: sys.exit(f"token: HTTP {st} {raw[:200]!r}")
    access = json.loads(raw)["access_token"]

    st, raw = http("POST", f"{server}/api/two-factor/get-webauthn-challenge", {"masterPasswordHash": auth}, token=access)
    if st != 200: sys.exit(f"challenge: HTTP {st} {raw[:300]!r}")
    opts = json.loads(raw)
    rp_id = opts["rp"]["id"]
    origin = server.rstrip("/")

    key = ec.generate_private_key(ec.SECP256R1())
    nums = key.public_key().public_numbers()
    cose = cbor({1: 2, 3: -7, -1: 1, -2: nums.x.to_bytes(32, "big"), -3: nums.y.to_bytes(32, "big")})
    cred_id = os.urandom(32)
    flags = 0x01 | 0x04 | 0x40  # UP, UV, AT
    auth_data = hashlib.sha256(rp_id.encode()).digest() + bytes([flags]) + struct.pack(">I", 0) \
        + bytes(16) + struct.pack(">H", len(cred_id)) + cred_id + cose
    att = cbor({"fmt": "none", "attStmt": {}, "authData": auth_data})
    client_data = json.dumps({"type": "webauthn.create", "challenge": opts["challenge"], "origin": origin,
                              "crossOrigin": False}, separators=(",", ":")).encode()
    st, raw = http("PUT", f"{server}/api/two-factor/webauthn", {
        "id": 1, "name": "BitwardenCUI test key", "masterPasswordHash": auth,
        "deviceResponse": {"id": b64u(cred_id), "rawId": b64u(cred_id), "type": "public-key", "extensions": {},
                           "response": {"attestationObject": b64u(att), "clientDataJson": b64u(client_data)}}},
        token=access)
    if st != 200: sys.exit(f"enable webauthn: HTTP {st} {raw[:400]!r}")
    pkcs8 = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    print(json.dumps({"rpId": rp_id, "credentialId": b64(cred_id), "privateKey": b64(pkcs8)}))


if __name__ == "__main__":
    main()
