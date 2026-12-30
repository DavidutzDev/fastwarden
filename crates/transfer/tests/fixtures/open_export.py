"""Opens a password-protected export without the code under test.

    python3 open_export.py <file> <password>

Prints the inner JSON. Needs openssl, and argon2-cffi for files with Argon2id.
"""
import base64, hashlib, hmac, json, subprocess, sys

head = json.load(open(sys.argv[1]))
assert head["encrypted"] is True and head["passwordProtected"] is True
password, salt = sys.argv[2].encode(), head["salt"].encode()
if head["kdfType"] == 0:
    master = hashlib.pbkdf2_hmac("sha256", password, salt, head["kdfIterations"])
else:
    from argon2.low_level import Type, hash_secret_raw
    master = hash_secret_raw(password, hashlib.sha256(salt).digest(), time_cost=head["kdfIterations"],
                             memory_cost=head["kdfMemory"] * 1024, parallelism=head["kdfParallelism"],
                             hash_len=32, type=Type.ID)
expand = lambda info: hmac.new(master, info + b"\1", hashlib.sha256).digest()


def opened(text):
    kind, rest = text.split(".", 1)
    assert kind == "2"
    iv, data, mac = (base64.b64decode(part, validate=True) for part in rest.split("|"))
    assert hmac.compare_digest(mac, hmac.new(expand(b"mac"), iv + data, hashlib.sha256).digest())
    command = ["openssl", "enc", "-d", "-aes-256-cbc", "-K", expand(b"enc").hex(), "-iv", iv.hex()]
    return subprocess.run(command, input=data, capture_output=True, check=True).stdout.decode()


assert len(opened(head["encKeyValidation_DO_NOT_EDIT"])) == 36
print(opened(head["data"]))
