"""RFC 3961 / 3962 AES pieces used for AES pre-authentication (noPac with AES-only audit accounts)."""
import hashlib
import hmac

from dcvulncheck import _aes as aes
from dcvulncheck import _krb as krb
from dcvulncheck import cli


def test_nfold_rfc3961():
    assert krb._nfold(b"012345", 8).hex() == "be072631276b1955"
    assert krb._nfold(b"password", 7).hex() == "78a07b6caf85fa"
    assert krb._nfold(b"Rough Consensus, and Running Code", 8).hex() == "bb6ed30870b7f0e0"
    assert krb._nfold(b"kerberos", 32).hex() == "6b65726265726f737b9b5b2b93132b935c9bdcdad95c9899c4cae4dee6d6cae4"


def test_string_to_key_rfc3962():
    assert krb.aes_string_to_key("password", "ATHENA.MIT.EDUraeburn", 17, 1).hex() == "42263c6e89f4fc28b8df68ee09799f15"
    assert krb.aes_string_to_key("password", "ATHENA.MIT.EDUraeburn", 18, 1).hex() == \
        "fe697b52bc0d3ce14432ba036a92e65bbb52280990a2fa27883998d72af30161"
    assert krb.aes_string_to_key("password", "ATHENA.MIT.EDUraeburn", 18, 1200).hex() == \
        "55a6ac740ad17b4846941051e1e8b0a7548d93b0ab30a8bc3ff16280382b8c2a"


def test_cts_rfc3962_vectors():
    key = bytes.fromhex("636869636b656e207465726979616b69")
    plain = bytes.fromhex("4920776f756c64206c696b652074686520")
    assert krb._cts_encrypt(key, plain).hex() == "c6353568f2bf8cb4d8a580362da7ff7f97"
    plain = bytes.fromhex("4920776f756c64206c696b65207468652047656e6572616c20476175277320")
    assert krb._cts_encrypt(key, plain).hex() == "fc00783e0efdb2c1d445d4c8eff7ed2297687268d6ecccc0c07b25e25ecfe5"


def _cts_decrypt(key, data):
    n = (len(data) + 15) // 16
    last = len(data) - 16 * (n - 1)
    head, cn1, cn = data[:16 * (n - 2)], data[16 * (n - 2):16 * (n - 1)], data[16 * (n - 1):]
    d = aes.decrypt_block(key, cn1)
    cn_full = cn + d[last:]
    pn = bytes(a ^ b for a, b in zip(d[:last], cn))
    prev = head[-16:] if head else bytes(16)
    pn1 = bytes(a ^ b for a, b in zip(aes.decrypt_block(key, cn_full), prev))
    out, p = b"", bytes(16)
    for i in range(0, len(head), 16):
        out += bytes(a ^ b for a, b in zip(aes.decrypt_block(key, head[i:i + 16]), p))
        p = head[i:i + 16]
    return out + pn1 + pn


def test_aes_encrypt_round_trip_and_mac():
    key = krb.aes_string_to_key("Audit2024!", "LAB.LOCALauditor")
    blob = krb.aes_encrypt(key, 1, b"timestamp-structure", confounder=bytes(16))
    ke = krb._dk(key, bytes([0, 0, 0, 1, 0xAA]))
    ki = krb._dk(key, bytes([0, 0, 0, 1, 0x55]))
    data = _cts_decrypt(ke, blob[:-12])
    assert data == bytes(16) + b"timestamp-structure"
    assert blob[-12:] == hmac.new(ki, data, hashlib.sha1).digest()[:12]


def test_preauth_prefers_aes(monkeypatch):
    def fake_exchange(host, msg, timeout):
        return b""
    monkeypatch.setattr(krb, "exchange", fake_exchange)
    monkeypatch.setattr(krb, "parse", lambda data: krb.Reply("error", 25, etypes=[18, 23], salts=["LAB.LOCALauditor", ""]))
    et, pa = cli.preauth_key("dc", "auditor", "lab.local", b"\x00" * 16, 1, password="Audit2024!")
    assert et == 18 and pa()[:2]
    et, _ = cli.preauth_key("dc", "auditor", "lab.local", b"\x00" * 16, 1, password=None)
    assert et == 23
    et, _ = cli.preauth_key("dc", "auditor", "lab.local", b"\x00" * 16, 1, aes_key=bytes(16))
    assert et == 17
