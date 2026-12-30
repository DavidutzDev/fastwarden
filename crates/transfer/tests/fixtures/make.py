#!/usr/bin/env python3
"""Makes the fixtures that no program at hand writes, with Python's hashlib and
the openssl command instead of the code under test. All values are invented.

    python3 make.py            (needs openssl; argon2-cffi for one file)

The other files come from real programs:
  firefox/{plain,primary}.db   NSS 3.125: certutil -N, then sdrtest for the
                               texts in the .json files beside them
  keepass/{v4,key}.kdbx,       keepassxc-cli 2.8.0: import of source.xml, then export
  keepass/keepassxc.*
  keepass/argon2.kdbx          pykeepass 4.2
"""
import base64, hashlib, hmac, json, os, sqlite3, subprocess, sys
from pathlib import Path

HERE = Path(__file__).parent
b64 = lambda data: base64.b64encode(data).decode()


def openssl(cipher, key, iv, data):
    command = ["openssl", "enc", f"-{cipher}", "-K", key.hex(), "-iv", iv.hex()]
    legacy = ["-provider", "default"]
    return subprocess.run(command + legacy, input=data, capture_output=True, check=True).stdout


def database(path, statements):
    path.unlink(missing_ok=True)
    db = sqlite3.connect(path)
    for sql, rows in statements:
        db.executemany(sql, rows) if rows is not None else db.execute(sql)
    db.commit()
    # What browsers use. The importer must read it without a second file.
    db.execute("PRAGMA journal_mode = WAL")
    db.close()


def chromium():
    key = lambda secret: hashlib.pbkdf2_hmac("sha1", secret, b"saltysalt", 1, 16)
    seal = lambda tag, secret, text: tag + openssl("aes-128-cbc", key(secret), b" " * 16, text.encode())
    created = (1700000000 + 11644473600) * 1000000
    rows = [
        (1, "https://example.com/login", "https://example.com/", "ada", seal(b"v10", b"peanuts", "pässword 1"), created, 0),
        (2, "https://example.org/", "https://example.org/", "bob", seal(b"v11", b"keyring secret", "second"), created, 0),
        (3, "https://never.example/", "https://never.example/", "", b"", created, 1),
        (4, "", "android://hash@com.example.app/", "eve", seal(b"v11", b"", "third"), created, 0),
        (5, "https://other.example/", "https://other.example/", "lost", seal(b"v11", b"another secret", "fourth"), created, 0),
    ]
    database(HERE / "chromium/login-data.db", [
        ("CREATE TABLE logins (origin_url VARCHAR NOT NULL, username_value VARCHAR, password_value BLOB, "
         "signon_realm VARCHAR NOT NULL, date_created INTEGER NOT NULL, blacklisted_by_user INTEGER NOT NULL, "
         "id INTEGER PRIMARY KEY AUTOINCREMENT)", None),
        ("INSERT INTO logins (id, origin_url, signon_realm, username_value, password_value, date_created, "
         "blacklisted_by_user) VALUES (?,?,?,?,?,?,?)", rows),
        ("CREATE TABLE password_notes (id INTEGER PRIMARY KEY AUTOINCREMENT, parent_id INTEGER NOT NULL, "
         "key VARCHAR NOT NULL, value BLOB, date_created INTEGER NOT NULL, confidential INTEGER)", None),
        ("INSERT INTO password_notes (parent_id, key, value, date_created) VALUES (?,?,?,?)",
         [(1, "", seal(b"v10", b"peanuts", "a note"), created)]),
    ])


def der(tag, *parts):
    body = b"".join(parts)
    size = bytes([len(body)]) if len(body) < 128 else bytes([0x81, len(body)])
    return bytes([tag]) + size + body


def old_firefox():
    """As NSS wrote it until 2019: Triple DES, keys from SHA-1."""
    global_salt, password = b"G" * 20, b"old password"
    oid_pbe, oid_des = bytes.fromhex("2a864886f70d010c050103"), bytes.fromhex("2a864886f70d0307")

    def pbe(salt, data):
        mac = lambda message: hmac.new(base, message, hashlib.sha1).digest()
        base = hashlib.sha1(hashlib.sha1(global_salt + password).digest() + salt).digest()
        padded = salt.ljust(20, b"\0")
        key = mac(padded + salt) + mac(mac(padded) + salt)
        sealed = openssl("des-ede3-cbc", key[:24], key[-8:], data)
        algorithm = der(0x30, der(6, oid_pbe), der(0x30, der(4, salt), der(2, b"\1")))
        return der(0x30, algorithm, der(4, sealed))

    key, key_id = bytes(range(1, 25)), bytes.fromhex("f8000000000000000000000000000001")
    database(HERE / "firefox/old.db", [
        ("CREATE TABLE metaData (id PRIMARY KEY UNIQUE ON CONFLICT REPLACE, item1, item2)", None),
        ("INSERT INTO metaData VALUES (?,?,?)", [("password", global_salt, pbe(b"a" * 20, b"password-check"))]),
        ("CREATE TABLE nssPrivate (id PRIMARY KEY UNIQUE ON CONFLICT ABORT, a11, a102)", None),
        ("INSERT INTO nssPrivate VALUES (?,?,?)", [(1, pbe(b"b" * 20, key), key_id)]),
    ])
    def seal(text):
        iv = b"8 bytes!"
        algorithm = der(0x30, der(6, oid_des), der(4, iv))
        return b64(der(0x30, der(4, key_id), algorithm, der(4, openssl("des-ede3-cbc", key, iv, text.encode()))))
    login = {"hostname": "https://old.example", "httpRealm": "Staff", "timeCreated": 1500000000000,
             "encryptedUsername": seal("ada"), "encryptedPassword": seal("from the old days")}
    (HERE / "firefox/old.json").write_text(json.dumps({"logins": [login]}))


def exports():
    """Password-protected exports, by the published description of the format."""
    plain = json.dumps({"encrypted": False, "folders": [], "items": [{
        "id": "5c0a3b1e-0000-4000-8000-000000000001", "type": 1, "name": "Prüfung", "reprompt": 0, "favorite": True,
        "notes": None, "login": {"username": "ada", "password": "s3cret", "uris": [], "totp": None}}]})

    def write(name, master, salt, kdf):
        expand = lambda info: hmac.new(master, info + b"\1", hashlib.sha256).digest()
        def seal(text):
            iv = os.urandom(16)
            data = openssl("aes-256-cbc", expand(b"enc"), iv, text.encode())
            mac = hmac.new(expand(b"mac"), iv + data, hashlib.sha256).digest()
            return f"2.{b64(iv)}|{b64(data)}|{b64(mac)}"
        head = {"encrypted": True, "passwordProtected": True, "salt": salt, **kdf,
                "encKeyValidation_DO_NOT_EDIT": seal("8dbb1c38-0000-4000-8000-000000000000"), "data": seal(plain)}
        (HERE / f"export/{name}.json").write_text(json.dumps(head, indent=2))

    salt, password = "c2FsdCBmb3IgdGVzdHMh", b"file password"
    master = hashlib.pbkdf2_hmac("sha256", password, salt.encode(), 600000)
    write("pbkdf2", master, salt, {"kdfType": 0, "kdfIterations": 600000})
    try:
        from argon2.low_level import Type, hash_secret_raw
    except ImportError:
        return print("argon2-cffi is missing, export/argon2id.json was not made", file=sys.stderr)
    master = hash_secret_raw(password, hashlib.sha256(salt.encode()).digest(), time_cost=3, memory_cost=16 * 1024,
                             parallelism=4, hash_len=32, type=Type.ID)
    write("argon2id", master, salt, {"kdfType": 1, "kdfIterations": 3, "kdfMemory": 16, "kdfParallelism": 4})


chromium()
old_firefox()
exports()
