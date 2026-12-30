#!/usr/bin/env python3
"""tools/seed.py URL [EMAIL] [PASSWORD]   register an account and fill it with
invented items, on a throwaway server only. Uses its own crypto on purpose, so
it also checks that Fastwarden reads what another implementation wrote."""
import base64, hashlib, hmac, json, os, sys, urllib.parse, urllib.request
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

url = sys.argv[1].rstrip("/")
email = (sys.argv[2] if len(sys.argv) > 2 else "alice@example.org").lower()
password = sys.argv[3] if len(sys.argv) > 3 else "correct horse battery"
assert urllib.parse.urlparse(url).hostname in ("localhost", "127.0.0.1"), "throwaway servers only"
ITERATIONS = 600_000
b64 = lambda data: base64.b64encode(data).decode()


def encrypt(key, text):
    data = text.encode() if isinstance(text, str) else text
    iv, pad = os.urandom(16), padding.PKCS7(128).padder()
    aes = Cipher(algorithms.AES(key[:32]), modes.CBC(iv)).encryptor()
    body = aes.update(pad.update(data) + pad.finalize()) + aes.finalize()
    return f"2.{b64(iv)}|{b64(body)}|{b64(hmac.digest(key[32:], iv + body, 'sha256'))}"


def call(path, body=None, token=None, form=False, method=None):
    headers = {"Device-Type": "8", "Bitwarden-Client-Name": "desktop", "Bitwarden-Client-Version": "2026.11.1"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if form:
        data = urllib.parse.urlencode(body).encode()
    else:
        headers["Content-Type"] = "application/json"
        data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url + path, data, headers, method=method)
    try:
        with urllib.request.urlopen(request) as response:
            text = response.read()
    except urllib.error.HTTPError as error:
        sys.exit(f"{path}: {error.code} {error.read().decode()[:500]}")
    if text[:2] == b"ey":  # the registration token comes bare
        return text.decode()
    return json.loads(text) if text else None


master = hashlib.pbkdf2_hmac("sha256", password.encode(), email.encode(), ITERATIONS)
login_hash = b64(hashlib.pbkdf2_hmac("sha256", master, password.encode(), 1))
stretch = lambda info: HKDFExpand(hashes.SHA256(), 32, info).derive(master)
user_key = os.urandom(64)
private = rsa.generate_private_key(65537, 2048)
pkcs8 = private.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
spki = private.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
verification = call("/identity/accounts/register/send-verification-email",
                    {"email": email, "name": "Alice Martin", "receiveMarketingEmails": False})
call("/identity/accounts/register/finish", {
    "emailVerificationToken": verification,
    "email": email, "name": "Alice Martin", "masterPasswordHash": login_hash, "masterPasswordHint": "comic",
    "userSymmetricKey": encrypt(stretch(b"enc") + stretch(b"mac"), user_key), "kdf": 0, "kdfIterations": ITERATIONS,
    "userAsymmetricKeys": {"publicKey": b64(spki), "encryptedPrivateKey": encrypt(user_key, pkcs8)},
})
token = call("/identity/connect/token", {
    "grant_type": "password", "username": email, "password": login_hash, "scope": "api offline_access",
    "client_id": "desktop", "deviceType": "8", "deviceIdentifier": "5b1a8c9e-0000-4000-8000-000000000001",
    "deviceName": "seed"}, form=True)["access_token"]
e = lambda text: None if text is None else encrypt(user_key, text)
folders = {name: call("/api/folders", {"name": e(name)}, token)["id"]
           for name in ("Work", "Work/Servers", "Banking", "Shopping", "Social")}


def add(kind, name, folder=None, notes=None, fields=(), favorite=False, reprompt=0, history=None, **data):
    item = {"type": kind, "name": e(name), "notes": e(notes), "favorite": favorite, "reprompt": reprompt,
            "folderId": folders.get(folder), "organizationId": None, "passwordHistory": history,
            "fields": [{"name": e(n), "value": e(v), "type": t, "linkedId": l} for n, v, t, l in fields]}
    item.update(data)
    return call("/api/ciphers", item, token)["id"]


def login(name, site, user, secret, totp=None, folder=None, **extra):
    uris = [{"uri": e(u), "match": None, "uriChecksum": e(b64(hashlib.sha256(u.encode()).digest()))}
            for u in ([site] if isinstance(site, str) else site)]
    return add(1, name, folder, login={"username": e(user), "password": e(secret), "totp": e(totp), "uris": uris}, **extra)


past = lambda days: (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
login("GitHub", ["https://github.com/login", "https://gist.github.com"], "alice-martin", "vT9#kQ2m!Zr7pLx4", "JBSWY3DPEHPK3PXP", "Work",
      favorite=True, notes="Recovery codes are in the safe.\nWork account since 2021.",
      fields=[("Team", "Platform", 0, None), ("API token", "ghp_example0123456789", 1, None), ("Two-step", "true", 2, None), ("Login name", None, 3, 100)],
      history=[{"password": e("oldPassword1"), "lastUsedDate": past(90)}, {"password": e("evenOlder!"), "lastUsedDate": past(400)}])
login("GitLab", "https://gitlab.com", "alice@example.org", "Yw8$nB3x@Lq6", folder="Work")
login("Hetzner Cloud", "https://console.hetzner.cloud", "alice@example.org", "mR5%tC9v^Hs2", "otpauth://totp/Hetzner:alice?secret=GEZDGNBVGY3TQOJQ&digits=8&period=60", "Work/Servers")
login("Grafana", "http://grafana.internal:3000", "admin", "admin", folder="Work/Servers")
login("Crédit Coopératif", "https://www.credit-cooperatif.coop", "004512389", "482913", folder="Banking", favorite=True, reprompt=1)
login("Wise", "https://wise.com", "alice@example.org", "Pq7&dF1z*Jk8", folder="Banking")
login("Amazon", "https://www.amazon.fr", "alice@example.org", "hunter2", folder="Shopping")
login("Etsy", "https://www.etsy.com", "alice.m", "hunter2", folder="Shopping")
login("Mastodon", "https://mastodon.social", "@alice", "Gb4!wS6y#Nc3", folder="Social")
login("Reddit", "https://www.reddit.com", "alice_m", "Kx2@fV8r$Tj5", folder="Social")
login("Steam", "https://store.steampowered.com", "alicem", "Zh9^gD3u&Ww1", "steam://JBSWY3DPEHPK3PXP")
login("Proton Mail", "https://account.proton.me", "alice@example.org", "Lm6*jH2e(Rv9", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
login("A login with an extremely long name that has to be cut somewhere sensible in every list", "https://example.com/a/very/long/path?with=query", "someone.with.a.very.long.address@subdomain.example.org", "x")
for i in range(40):
    login(f"Service {i + 1:02}", f"https://service{i + 1}.example.com", f"user{i + 1}", f"generated-{i}-{os.urandom(4).hex()}")
add(3, "Visa Débit", "Banking", card={"cardholderName": e("ALICE MARTIN"), "brand": e("Visa"), "number": e("4111111111111111"), "expMonth": e("9"), "expYear": e("2029"), "code": e("123")})
add(3, "Mastercard Pro", "Work", card={"cardholderName": e("ALICE MARTIN"), "brand": e("Mastercard"), "number": e("5555555555554444"), "expMonth": e("11"), "expYear": e("2027"), "code": e("321")})
add(4, "Home address", identity={k: e(v) for k, v in dict(title="Mx", firstName="Alice", lastName="Martin", address1="12 rue des Lilas", city="Lyon", postalCode="69003", country="FR", email="alice@example.org", phone="+33 6 00 00 00 00", ssn="2 85 05 78 006 084 36", passportNumber="12AB34567", licenseNumber="850578300123").items()})
add(2, "Wi-Fi at the office", "Work", notes="Network: Atelier\nPassword: tournesol-2026", secureNote={"type": 0})
add(2, "Door code", notes="4B 1937", favorite=True, secureNote={"type": 0})
key = ed25519.Ed25519PrivateKey.generate()
public = key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
add(5, "Laptop key", "Work/Servers", sshKey={
    "privateKey": e(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption())),
    "publicKey": e(public), "keyFingerprint": e("SHA256:" + b64(hashlib.sha256(base64.b64decode(public.split()[1])).digest()).rstrip("="))})
trashed = login("Old forum", "https://forum.example.net", "alice", "forgotten")
call(f"/api/ciphers/{trashed}/delete", {}, token, method="PUT")
print(json.dumps({"url": url, "email": email, "password": password}))
