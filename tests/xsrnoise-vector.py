#!/usr/bin/env python3
"""Эталон Noise IK / IKpsk1 (X25519, AES-256-GCM, SHA-256) для тестового вектора удалённого доступа.

Независимая от C (src/proto/xsteer/xsrnoise.c) и TypeScript (luci-app-steer ui/src/remote/noise.ts)
запись той же спецификации Noise (ревизия 34). Печатает вектор в виде, который вставлен в
tests/xsrnoisematch.c и в тест PWA (ui/tests/remote-noise.test.ts).
"""
import hashlib, hmac, sys
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization

RAW = serialization.Encoding.Raw


def pub(priv):
    return X25519PrivateKey.from_private_bytes(priv).public_key().public_bytes(RAW, serialization.PublicFormat.Raw)


def dh(priv, p):
    return X25519PrivateKey.from_private_bytes(priv).exchange(X25519PublicKey.from_public_bytes(p))


def hkdf(ck, ikm, n):
    prk = hmac.new(ck, ikm, hashlib.sha256).digest()
    out, prev = [], b""
    for i in range(1, n + 1):
        prev = hmac.new(prk, prev + bytes([i]), hashlib.sha256).digest()
        out.append(prev)
    return out


class Sym:
    def __init__(self, name, prologue):
        n = name.encode()
        self.h = n.ljust(32, b"\0") if len(n) <= 32 else hashlib.sha256(n).digest()
        self.ck = self.h
        self.k = None
        self.n = 0
        self.mix_hash(prologue)

    def mix_hash(self, d):
        self.h = hashlib.sha256(self.h + d).digest()

    def mix_key(self, ikm):
        self.ck, k = hkdf(self.ck, ikm, 2)
        self.k, self.n = k, 0

    def mix_key_and_hash(self, ikm):
        self.ck, th, k = hkdf(self.ck, ikm, 3)
        self.mix_hash(th)
        self.k, self.n = k, 0

    def enc(self, p):
        c = AESGCM(self.k).encrypt(b"\0" * 4 + self.n.to_bytes(8, "big"), p, self.h)
        self.n += 1
        self.mix_hash(c)
        return c

    def dec(self, c):
        p = AESGCM(self.k).decrypt(b"\0" * 4 + self.n.to_bytes(8, "big"), c, self.h)
        self.n += 1
        self.mix_hash(c)
        return p

    def split(self):
        return hkdf(self.ck, b"", 2)


def handshake(psk_mode, si, ei, sr, er, psk, prologue, p1, p2):
    name = "Noise_IKpsk1_25519_AESGCM_SHA256" if psk_mode else "Noise_IK_25519_AESGCM_SHA256"
    rs = pub(sr)
    i = Sym(name, prologue)
    i.mix_hash(rs)
    # -> e, es, s, ss [, psk]
    m1 = pub(ei)
    i.mix_hash(pub(ei))
    if psk_mode:
        i.mix_key(pub(ei))
    i.mix_key(dh(ei, rs))
    m1 += i.enc(pub(si))
    i.mix_key(dh(si, rs))
    if psk_mode:
        i.mix_key_and_hash(psk)
    m1 += i.enc(p1)
    h1 = i.h
    # Ответчик проверяет первое сообщение тем же расписанием.
    r = Sym(name, prologue)
    r.mix_hash(rs)
    re = m1[:32]
    r.mix_hash(re)
    if psk_mode:
        r.mix_key(re)
    r.mix_key(dh(sr, re))
    ris = r.dec(m1[32:80])
    assert ris == pub(si)
    r.mix_key(dh(sr, ris))
    if psk_mode:
        r.mix_key_and_hash(psk)
    assert r.dec(m1[80:]) == p1 and r.h == h1
    # <- e, ee, se
    m2 = pub(er)
    r.mix_hash(pub(er))
    if psk_mode:
        r.mix_key(pub(er))
    r.mix_key(dh(er, re))
    r.mix_key(dh(er, ris))
    m2 += r.enc(p2)
    k1, k2 = r.split()
    t1 = AESGCM(k1).encrypt(b"\0" * 12, b"request", b"")
    t2 = AESGCM(k2).encrypt(b"\0" * 12, b"response", b"")
    sas = (int.from_bytes(hashlib.sha256(b"steer-remote sas" + h1).digest()[:4], "big") % 1000000)
    return m1, m2, t1, t2, "%06d" % sas


def main():
    si = bytes(range(1, 33))
    ei = bytes(range(33, 65))
    sr = bytes(range(65, 97))
    er = bytes(range(97, 129))
    psk = bytes(range(129, 161))
    prologue = b"steer-remote/1" + bytes(range(200, 216))
    for mode in (0, 1):
        m1, m2, t1, t2, sas = handshake(mode, si, ei, sr, er, psk, prologue, b'{"v":1,"ts":1}', b'{"v":1}')
        print("mode", mode)
        print(" rs", pub(sr).hex())
        print(" m1", m1.hex())
        print(" m2", m2.hex())
        print(" t1", t1.hex())
        print(" t2", t2.hex())
        print(" sas", sas)


if __name__ == "__main__":
    sys.exit(main())
