"""Make an org member with restricted collections, independently of the Zig
code under test (pyca/cryptography does all the crypto).

  python3 -I tests/fixtures/add_member.py <server> <owner-email> <owner-password> <member-email> <member-password>

Registers <member-email> (PBKDF2) if it does not exist, creates two
collections in the owner's first organization, invites the member as a User
with "Read-only" read-only and "Hidden passwords" with passwords hidden, and
confirms it (the org key wrapped with the member's RSA key). Re-running is
safe. Prints {"organizationId", "readOnly", "hidePasswords"} as the last line.
"""
import base64, hashlib, json, os, subprocess, sys
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding as apad
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from register import http, enc2, b64  # noqa: E402  (same TLS context and headers)

OAEP_SHA1 = apad.OAEP(apad.MGF1(hashes.SHA1()), hashes.SHA1(), None)


def dec2(key64, s):
    iv, ct, mac = (base64.b64decode(x) for x in s.split(".", 1)[1].split("|"))
    d = Cipher(algorithms.AES(key64[:32]), modes.CBC(iv)).decryptor()
    u = padding.PKCS7(128).unpadder()
    return u.update(d.update(ct) + d.finalize()) + u.finalize()


def login(server, email, password):
    r = _login(server, email, password)
    return None if r is None else (r[0], r[2])


def login_keys(server, email, password):
    """(access token, user key)"""
    r = _login(server, email, password)
    if r is None:
        sys.exit(f"cannot log in as {email}")
    return r[0], r[1]


def _login(server, email, password):
    norm = email.strip().lower()
    pre = json.loads(http("POST", f"{server}/identity/accounts/prelogin", {"email": norm})[1])
    if pre["kdf"] != 0:
        sys.exit(f"{email}: only PBKDF2 accounts are supported here")
    mk = PBKDF2HMAC(hashes.SHA256(), 32, norm.encode(), pre["kdfIterations"]).derive(password.encode())
    auth = b64(PBKDF2HMAC(hashes.SHA256(), 32, password.encode(), 1).derive(mk))
    st, raw = http("POST", f"{server}/identity/connect/token", form={
        "grant_type": "password", "username": norm, "password": auth, "scope": "api offline_access",
        "client_id": "cli", "deviceType": "8", "deviceIdentifier": "11111111-2222-4333-8444-555555555556",
        "deviceName": "fixture"})
    if st != 200:
        return None
    tok = json.loads(raw)
    stretched = HKDFExpand(hashes.SHA256(), 32, b"enc").derive(mk) + HKDFExpand(hashes.SHA256(), 32, b"mac").derive(mk)
    user_key = dec2(stretched, tok["Key"])
    priv = serialization.load_der_private_key(dec2(user_key, tok["PrivateKey"]), None)
    return tok["access_token"], user_key, priv


def main():
    server, owner, owner_pw, member, member_pw = sys.argv[1:6]
    if not owner_pw or not member_pw:
        sys.exit("add_member.py: empty password")
    if login(server, member, member_pw) is None:
        subprocess.run([sys.executable, "-I", os.path.join(HERE, "register.py"), server, member, member_pw, "pbkdf2"], check=True)
    access, priv = login(server, owner, owner_pw)
    st, raw = http("GET", f"{server}/api/accounts/profile", token=access)
    org = json.loads(raw)["organizations"][0]
    org_id = org["id"]
    org_key = priv.decrypt(base64.b64decode(org["key"].split(".", 1)[1]), OAEP_SHA1)

    st, raw = http("GET", f"{server}/api/organizations/{org_id}/collections", token=access)
    cols = {}
    for c in json.loads(raw).get("data", []):
        cols[dec2(org_key, c["name"]).decode()] = c["id"]
    for name in ("Read-only", "Hidden passwords"):
        if name not in cols:
            st, raw = http("POST", f"{server}/api/organizations/{org_id}/collections",
                           {"name": enc2(org_key, name.encode()), "groups": [], "users": []}, token=access)
            if st != 200:
                sys.exit(f"create collection {name}: HTTP {st} {raw[:300]!r}")
            cols[name] = json.loads(raw)["id"]
    access_list = [{"id": cols["Read-only"], "readOnly": True, "hidePasswords": False, "manage": False},
                   {"id": cols["Hidden passwords"], "readOnly": False, "hidePasswords": True, "manage": False}]

    def members():
        st, raw = http("GET", f"{server}/api/organizations/{org_id}/users", token=access)
        return {u["email"].lower(): u for u in json.loads(raw)["data"]}

    m = members().get(member.lower())
    if m is None:
        st, raw = http("POST", f"{server}/api/organizations/{org_id}/users/invite", {
            "emails": [member], "type": 2, "accessAll": False, "collections": access_list,
            "groups": [], "permissions": {}}, token=access)
        if st != 200:
            sys.exit(f"invite: HTTP {st} {raw[:300]!r}")
        m = members()[member.lower()]
    else:
        st, raw = http("PUT", f"{server}/api/organizations/{org_id}/users/{m['id']}", {
            "type": 2, "accessAll": False, "collections": access_list, "groups": [], "permissions": {}}, token=access)
        if st != 200:
            sys.exit(f"update member: HTTP {st} {raw[:300]!r}")
    if m["status"] == 0:
        sys.exit("the member is invited but not accepted: the server sends invitations by mail")
    if m["status"] == 1:
        st, raw = http("GET", f"{server}/api/users/{m['userId']}/public-key", token=access)
        pub = serialization.load_der_public_key(base64.b64decode(json.loads(raw)["publicKey"]))
        st, raw = http("POST", f"{server}/api/organizations/{org_id}/users/{m['id']}/confirm",
                       {"key": "4." + b64(pub.encrypt(org_key, OAEP_SHA1))}, token=access)
        if st != 200:
            sys.exit(f"confirm: HTTP {st} {raw[:300]!r}")
    print(json.dumps({"organizationId": org_id, "readOnly": cols["Read-only"], "hidePasswords": cols["Hidden passwords"]}))


if __name__ == "__main__":
    main()
