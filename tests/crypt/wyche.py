#!/usr/bin/env python3
"""Развернуть векторы Wycheproof (github.com/C2SP/wycheproof, Apache-2.0) в строки для crwyche.c.

    python3 -I tests/crypt/wyche.py КАТАЛОГ_С_JSON | crwyche

Имена файлов — из testvectors_v1 без хвоста «_test». Строка вывода: операция, поля через пробел (hex, пустое —
«-»), итог v/i/a (valid, invalid, acceptable) и номер вектора. Случаи, которых слой не выражает (IV не 96 бит,
контекст ML-DSA, длина не по стандарту), пропускаются здесь и считаются."""
import json
import os
import sys

d = sys.argv[1]
out, skipped = [], 0


def groups(name):
    with open(os.path.join(d, name + ".json"), encoding="utf-8") as f:
        return json.load(f)["testGroups"]


def add(op, *f):
    *f, t = f
    out.append(" ".join([op, *[str(x) if x != "" else "-" for x in f], t["result"][0], str(t["tcId"])]))


SHA = {"SHA-256": 1, "SHA-384": 2, "SHA-512": 3, "SHA-1": 4, "SHA-224": 5}
for name, op, ivbits in (("aes_gcm", "gcm", 96), ("chacha20_poly1305", "chapoly", 96), ("xchacha20_poly1305", "xchapoly", 192)):
    for g in groups(name):
        for t in g["tests"]:
            if len(t["iv"]) * 4 != ivbits or g["tagSize"] != 128 or g["keySize"] == 192:
                skipped += 1
                continue
            add(op, t["key"], t["iv"], t["aad"], t["msg"], t["ct"], t["tag"], t)
for name, alg in (("hmac_sha256", 1), ("hmac_sha1", 4)):
    for g in groups(name):
        for t in g["tests"]:
            add("hmac", alg, t["key"], t["msg"], t["tag"], t)
for name, alg in (("hkdf_sha256", 1), ("hkdf_sha384", 2)):
    for g in groups(name):
        for t in g["tests"]:
            add("hkdf", alg, t["size"], t["ikm"], t["salt"], t["info"], t["okm"], t)
for g in groups("x25519"):
    for t in g["tests"]:
        add("x25519", t["private"], t["public"], t["shared"], t)
for g in groups("ed25519"):
    for t in g["tests"]:
        if len(t["sig"]) != 128:
            skipped += 1
            continue
        add("ed25519", g["publicKey"]["pk"], t["msg"], t["sig"], t)
for c, name in ((1, "ecdsa_secp256r1_sha256"), (1, "ecdsa_secp256r1_sha512"), (2, "ecdsa_secp384r1_sha384"), (2, "ecdsa_secp384r1_sha512")):
    for g in groups(name):
        for t in g["tests"]:
            add("ecdsa", c, SHA[g["sha"]], g["publicKey"]["uncompressed"], t["msg"], t["sig"], t)
for c, name in ((1, "ecdh_secp256r1_ecpoint"), (2, "ecdh_secp384r1_ecpoint")):
    for g in groups(name):
        for t in g["tests"]:
            n = 64 if c == 1 else 96
            add("ecdh", c, t["private"].lstrip("0").zfill(n)[-n:], t["public"], t["shared"], t)
for name in ("rsa_signature_2048_sha256", "rsa_signature_3072_sha384", "rsa_signature_4096_sha512", "rsa_pss_2048_sha256_mgf1_32",
             "rsa_pss_2048_sha256_mgf1_0", "rsa_pss_4096_sha512_mgf1_32", "rsa_pss_misc"):
    for g in groups(name):
        for t in g["tests"]:
            # PSS с SHA-1, SHA-224 и чужим хешем в MGF1 слой не выражает.
            if "pss" in name and (g["mgfSha"] != g["sha"] or g["sha"] in ("SHA-1", "SHA-224")):
                skipped += 1
                continue
            # Соль слой принимает любой длины (scrypto.h), поэтому «длина соли не та» обязана сойтись.
            if t["comment"].startswith("s_len changed"):
                t["result"] = "valid"
            k = g["publicKey"]
            e = k["publicExponent"]
            add("pss" if "pss" in name else "pkcs1", SHA[g["sha"]], k["modulus"], e if len(e) % 2 == 0 else "0" + e, t["msg"], t["sig"], t)
for g in groups("mlkem_768_keygen_seed"):
    for t in g["tests"]:
        add("kemgen", t["seed"], t["ek"], t["dk"], t)
for g in groups("mlkem_768"):
    for t in g["tests"]:
        if len(t["c"]) != 2176 or len(t["seed"]) != 128:
            skipped += 1
            continue
        add("kemseed", t["seed"], t["c"], t["K"], t)
for g in groups("mlkem_768_encaps"):
    for t in g["tests"]:
        if len(t["ek"]) != 2368:
            skipped += 1
            continue
        add("kemenc", t["m"], t["ek"], t["c"], t["K"], t)
for g in groups("mlkem_768_semi_expanded_decaps"):
    for t in g["tests"]:
        if len(t["c"]) != 2176 or len(t["dk"]) != 4800:
            skipped += 1
            continue
        add("kemdec", t["dk"], t["c"], t.get("K", ""), t)
for g in groups("mldsa_65_verify"):
    for t in g["tests"]:
        if t.get("ctx") or len(t["sig"]) != 6618 or len(g["publicKey"]) != 3904:
            skipped += 1
            continue
        add("mldsa", g["publicKey"], t["msg"], t["sig"], t)
sys.stdout.write("\n".join(out) + "\n")
print(f"wyche: {len(out)} векторов, вне договора слоя пропущено {skipped}", file=sys.stderr)
