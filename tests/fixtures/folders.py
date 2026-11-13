"""Create or remove many folders on a test account, independently of the Zig
code under test (pyca/cryptography does the crypto).

  python3 -I tests/fixtures/folders.py <server> <email> <password> create <prefix> <count>
  python3 -I tests/fixtures/folders.py <server> <email> <password> remove <prefix>

create names them "<prefix> 000" ... in order, with a long name and
non-Latin names among them; remove deletes every folder whose name starts
with <prefix>.
"""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from register import http, enc2  # noqa: E402
from add_member import dec2, login_keys  # noqa: E402


def main():
    server, email, password, op, prefix = sys.argv[1:6]
    access, user_key = login_keys(server, email, password)
    if op == "create":
        for i in range(int(sys.argv[6])):
            name = f"{prefix} {i:03d}"
            if i == 5: name += " " + "very long folder name " * 6
            if i == 6: name += " Папка עברית 文件夹"
            st, raw = http("POST", f"{server}/api/folders", {"name": enc2(user_key, name.encode())}, token=access)
            if st != 200: sys.exit(f"create {i}: HTTP {st} {raw[:200]!r}")
        print(f"created {sys.argv[6]} folders")
    else:
        st, raw = http("GET", f"{server}/api/folders", token=access)
        n = 0
        for f in json.loads(raw)["data"]:
            if dec2(user_key, f["name"]).decode().startswith(prefix):
                http("DELETE", f"{server}/api/folders/{f['id']}", token=access); n += 1
        print(f"removed {n} folders")


if __name__ == "__main__":
    main()
