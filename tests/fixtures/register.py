"""Register a Vaultwarden test account with real keys, independently of the
Zig code under test (pyca/cryptography does all the crypto).

  python3 -I tests/fixtures/register.py <server> <email> <password> pbkdf2|argon2id [--org NAME]

With --org it also creates an organization (org key wrapped with the user's
RSA public key, OAEP-SHA1 as the official clients do) and a default
collection, then prints the org id and collection id.
"""
import base64, hashlib, hmac, json, os, ssl, sys, urllib.request, urllib.parse
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding as apad
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

HERE = os.path.dirname(os.path.abspath(__file__))
CTX = ssl.create_default_context(cafile=os.path.join(HERE, "home-ca.pem"))
b64 = lambda b: base64.b64encode(b).decode()


def http(method, url, body=None, form=None, token=None):
    headers = {"Accept": "application/json", "Device-Type": "7", "Bitwarden-Client-Name": "cli",
               "Bitwarden-Client-Version": "2026.10.1"}
    data = None
    if body is not None:
        data = json.dumps(body).encode(); headers["Content-Type"] = "application/json"
    if form is not None:
        data = urllib.parse.urlencode(form).encode(); headers["Content-Type"] = "application/x-www-form-urlencoded"
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, context=CTX) as r:
            raw = r.read()
            return r.status, raw
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def enc2(key64, plain: bytes):
    iv = os.urandom(16)
    p = padding.PKCS7(128).padder(); data = p.update(plain) + p.finalize()
    e = Cipher(algorithms.AES(key64[:32]), modes.CBC(iv)).encryptor()
    ct = e.update(data) + e.finalize()
    mac = hmac.new(key64[32:], iv + ct, hashlib.sha256).digest()
    return f"2.{b64(iv)}|{b64(ct)}|{b64(mac)}"


def main():
    server, email, password, kdf = sys.argv[1:5]
    org = sys.argv[sys.argv.index("--org") + 1] if "--org" in sys.argv else None
    norm = email.strip().lower()
    if kdf == "pbkdf2":
        kdf_fields = {"kdf": 0, "kdfIterations": 600000, "kdfMemory": None, "kdfParallelism": None}
        mk = PBKDF2HMAC(hashes.SHA256(), 32, norm.encode(), 600000).derive(password.encode())
    else:
        kdf_fields = {"kdf": 1, "kdfIterations": 3, "kdfMemory": 64, "kdfParallelism": 4}
        mk = Argon2id(salt=hashlib.sha256(norm.encode()).digest(), length=32, iterations=3, lanes=4,
                      memory_cost=64 * 1024).derive(password.encode())
    auth = b64(PBKDF2HMAC(hashes.SHA256(), 32, password.encode(), 1).derive(mk))
    stretched = HKDFExpand(hashes.SHA256(), 32, b"enc").derive(mk) + HKDFExpand(hashes.SHA256(), 32, b"mac").derive(mk)
    user_key = os.urandom(64)
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pkcs8 = priv.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    spki = priv.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

    st, tok = http("POST", f"{server}/identity/accounts/register/send-verification-email",
                   {"email": email, "name": "BitwardenCUI test", "receiveMarketingEmails": False})
    if st != 200:
        sys.exit(f"send-verification-email: HTTP {st} {tok[:300]!r}")
    token = json.loads(tok) if tok.startswith(b'"') else tok.decode()
    body = {"email": email, "emailVerificationToken": token, "masterPasswordHash": auth, "masterPasswordHint": None,
            "userSymmetricKey": enc2(stretched, user_key),
            "userAsymmetricKeys": {"publicKey": b64(spki), "encryptedPrivateKey": enc2(user_key, pkcs8)},
            **kdf_fields}
    st, raw = http("POST", f"{server}/identity/accounts/register/finish", body)
    if st != 200:
        sys.exit(f"register/finish: HTTP {st} {raw[:300]!r}")
    print(f"registered {email} ({kdf})")
    if not org:
        return
    st, raw = http("POST", f"{server}/identity/connect/token", form={
        "grant_type": "password", "username": norm, "password": auth, "scope": "api offline_access",
        "client_id": "cli", "deviceType": "8", "deviceIdentifier": "11111111-2222-4333-8444-555555555555",
        "deviceName": "fixture"})
    if st != 200:
        sys.exit(f"token: HTTP {st} {raw[:300]!r}")
    access = json.loads(raw)["access_token"]
    org_key = os.urandom(64)
    org_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    org_pkcs8 = org_priv.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    org_spki = org_priv.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    wrapped = priv.public_key().encrypt(org_key, apad.OAEP(apad.MGF1(hashes.SHA1()), hashes.SHA1(), None))
    st, raw = http("POST", f"{server}/api/organizations", {
        "name": org, "billingEmail": email, "planType": 0,
        "key": "4." + b64(wrapped),
        "keys": {"publicKey": b64(org_spki), "encryptedPrivateKey": enc2(org_key, org_pkcs8)},
        "collectionName": enc2(org_key, b"Shared logins"),
    }, token=access)
    if st != 200:
        sys.exit(f"create org: HTTP {st} {raw[:300]!r}")
    o = json.loads(raw)
    st, raw = http("GET", f"{server}/api/organizations/{o['id']}/collections", token=access)
    cols = json.loads(raw).get("data", [])
    print(json.dumps({"organizationId": o["id"], "collectionIds": [c["id"] for c in cols]}))


if __name__ == "__main__":
    main()
