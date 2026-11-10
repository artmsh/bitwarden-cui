"""Create N login items (with per-item keys, like the official clients) for
performance and memory measurements.

  python3 -I tests/fixtures/bulk.py <server> <email> <password> <count>
"""
import base64, hashlib, hmac, json, os, sys
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from register import http, enc2  # noqa: E402

b64 = lambda b: base64.b64encode(b).decode()


def dec2(key64, s):
    iv, ct, mac = (base64.b64decode(x) for x in s.split(".", 1)[1].split("|"))
    assert hmac.compare_digest(hmac.new(key64[32:], iv + ct, hashlib.sha256).digest(), mac)
    d = Cipher(algorithms.AES(key64[:32]), modes.CBC(iv)).decryptor()
    p = padding.PKCS7(128).unpadder()
    return p.update(d.update(ct) + d.finalize()) + p.finalize()


def main():
    server, email, password, count = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
    norm = email.strip().lower()
    pre = json.loads(http("POST", f"{server}/identity/accounts/prelogin", {"email": norm})[1])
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
    tok = json.loads(raw)
    # cipher writes must name the user they are encrypted for (Vaultwarden 1.37 requires it)
    claims = tok["access_token"].split(".")[1]
    user_id = json.loads(base64.urlsafe_b64decode(claims + "=" * (-len(claims) % 4)))["sub"]
    stretched = HKDFExpand(hashes.SHA256(), 32, b"enc").derive(mk) + HKDFExpand(hashes.SHA256(), 32, b"mac").derive(mk)
    user_key = dec2(stretched, tok["Key"])
    words = "alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima mike".split()
    for i in range(count):
        item_key = os.urandom(64)
        name = f"{words[i % len(words)].title()} service {i:04d}"
        host = f"{words[i % len(words)]}{i}.example.com"
        body = {"type": 1, "name": enc2(item_key, name.encode()), "notes": None, "favorite": i % 50 == 0,
                "reprompt": 0, "folderId": None, "organizationId": None, "key": enc2(user_key, item_key),
                "login": {"username": enc2(item_key, f"user{i}@{host}".encode()),
                          "password": enc2(item_key, os.urandom(12).hex().encode()),
                          "totp": None,
                          "uris": [{"uri": enc2(item_key, f"https://{host}/login".encode()), "match": None,
                                    "uriChecksum": enc2(item_key, b64(hashlib.sha256(f"https://{host}/login".encode()).digest()).encode())}]},
                "fields": None, "passwordHistory": None, "encryptedFor": user_id}
        st, raw = http("POST", f"{server}/api/ciphers", body, token=tok["access_token"])
        if st != 200: sys.exit(f"create {i}: HTTP {st} {raw[:200]!r}")
    print(f"created {count} items")


if __name__ == "__main__":
    main()
