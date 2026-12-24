/* Открытый ключ против OpenSSL (>= 3.5: ML-KEM и ML-DSA). Подключается из crdiff.c. */

static size_t pk_raw(EVP_PKEY *k, unsigned char *out, size_t max) { size_t n = max; OK(EVP_PKEY_get_raw_public_key(k, out, &n)); return n; }

static void t_25519(void) {
    unsigned char a[32], p[32], x[32], y[32], bp[32];
    size_t n = 32;
    fill(a, 32); fill(p, 32);
    EVP_PKEY *sk = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, a, 32);
    EVP_PKEY *pk = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, p, 32);
    OK(sk && pk);
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(sk, NULL);
    OK(EVP_PKEY_derive_init(c) > 0 && EVP_PKEY_derive_set_peer(c, pk) > 0);
    cr_x25519(x, a, p);
    if (EVP_PKEY_derive(c, y, &n) > 0) SAME("X25519", 32, x, y, 32);
    else { ERR_clear_error(); for (int i = 0; i < 32; i++) if (x[i]) die_at("X25519: эталон видит нулевой секрет", 32); }
    pk_raw(sk, y, 32);
    cr_x25519_base(bp, a);
    SAME("X25519 base", 32, bp, y, 32);
    EVP_PKEY_CTX_free(c); EVP_PKEY_free(sk); EVP_PKEY_free(pk);

    unsigned char sig[64], epk[32];
    size_t mn = rnd() % 600, sn = 64;
    fill(A, mn);
    sk = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, a, 32);
    pk_raw(sk, epk, 32);
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    OK(EVP_DigestSignInit(m, NULL, NULL, NULL, sk) > 0 && EVP_DigestSign(m, sig, &sn, A, mn) > 0);
    if (cr_ed25519_verify(epk, A, mn, sig)) die_at("Ed25519: верная подпись отвергнута", mn);
    /* Порча: ответ обязан совпасть с эталоном на любом бите подписи, ключа и сообщения. */
    for (int i = 0; i < 4; i++) {
        unsigned char s2[64], k2[32];
        memcpy(s2, sig, 64); memcpy(k2, epk, 32);
        const size_t bit = rnd() % 768;
        if (bit < 512) s2[bit / 8] ^= (unsigned char)(1 << (bit & 7)); else k2[bit / 8 - 64] ^= (unsigned char)(1 << (bit & 7));
        EVP_PKEY *k = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, k2, 32);
        OK(k);
        EVP_MD_CTX *v = EVP_MD_CTX_new();
        OK(EVP_DigestVerifyInit(v, NULL, NULL, NULL, k) > 0);
        const int ref = EVP_DigestVerify(v, s2, 64, A, mn) == 1;
        ERR_clear_error();
        if ((cr_ed25519_verify(k2, A, mn, s2) == 0) != ref) die_at("Ed25519: порченая подпись", mn);
        EVP_MD_CTX_free(v); EVP_PKEY_free(k);
        g_n++;
    }
    /* S + L — та же подпись другой записью: отказ. */
    static const unsigned char L[32] = { 0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, [31] = 0x10 };
    unsigned cy = 0;
    for (int i = 0; i < 32; i++) { cy += (unsigned)sig[32 + i] + L[i]; sig[32 + i] = (unsigned char)cy; cy >>= 8; }
    if (!cr_ed25519_verify(epk, A, mn, sig)) die_at("Ed25519: S >= L принято", mn);
    EVP_MD_CTX_free(m); EVP_PKEY_free(sk);
}

static void t_ec(int curve) {
    const int nid = curve == CR_P256 ? NID_X9_62_prime256v1 : NID_secp384r1;
    const size_t sz = cr_ec_size(curve);
    unsigned char d[48], pub[97], y[97], o[48], o2[48];
    EC_GROUP *g = EC_GROUP_new_by_curve_name(nid);
    BN_CTX *bc = BN_CTX_new();
    const BIGNUM *q = EC_GROUP_get0_order(g);
    fill(d, sz);
    if (rnd() % 4 == 0) { memset(d, 0, sz); d[sz - 1] = (unsigned char)(rnd() % 40); }
    else if (rnd() % 4 == 0) { BIGNUM *t = BN_dup(q); BN_sub_word(t, rnd() % 40); BN_bn2binpad(t, d, (int)sz); BN_free(t); }
    BIGNUM *bd = BN_bin2bn(d, (int)sz, NULL);
    const int good = !BN_is_zero(bd) && BN_cmp(bd, q) < 0;
    if ((cr_ec_public(curve, d, pub) == 0) != good) die_at("скаляр на границе", sz);
    if (good) {
        EC_POINT *P = EC_POINT_new(g), *S = EC_POINT_new(g);
        OK(EC_POINT_mul(g, P, bd, NULL, NULL, bc) && EC_POINT_point2oct(g, P, POINT_CONVERSION_UNCOMPRESSED, y, 1 + 2 * sz, bc));
        SAME(curve == CR_P256 ? "P-256 открытый ключ" : "P-384 открытый ключ", sz, pub, y, 1 + 2 * sz);
        /* ECDH с точкой собеседника */
        BIGNUM *e = BN_new(), *x = BN_new();
        OK(BN_priv_rand_range(e, q) && EC_POINT_mul(g, S, e, NULL, NULL, bc));
        unsigned char peer[97];
        OK(EC_POINT_point2oct(g, S, POINT_CONVERSION_UNCOMPRESSED, peer, 1 + 2 * sz, bc));
        OK(EC_POINT_mul(g, S, NULL, S, bd, bc) && EC_POINT_get_affine_coordinates(g, S, x, NULL, bc) && BN_bn2binpad(x, o2, (int)sz) > 0);
        if (cr_ecdh(curve, d, peer, 1 + 2 * sz, o)) die_at("ECDH отказал", sz);
        SAME("ECDH", sz, o, o2, sz);
        peer[1 + rnd() % (2 * sz)] ^= (unsigned char)(1 << (rnd() & 7));
        if (!cr_ecdh(curve, d, peer, 1 + 2 * sz, o)) die_at("ECDH: точка не на кривой принята", sz);
        /* ECDSA: подпись эталона, проверка своя; порча — как у эталона */
        EC_KEY *k = EC_KEY_new();
        OK(EC_KEY_set_group(k, g) && EC_KEY_set_private_key(k, bd) && EC_KEY_set_public_key(k, P));
        unsigned char h[64], sig[120];
        unsigned sn = sizeof sig;
        const size_t hn = rnd() % 3 == 0 ? 32 : rnd() & 1 ? 48 : 64;
        fill(h, hn);
        OK(ECDSA_sign(0, h, (int)hn, sig, &sn, k));
        if (cr_ecdsa_verify(curve, pub, 1 + 2 * sz, h, hn, sig, sn)) die_at("ECDSA: верная подпись отвергнута", hn);
        for (int i = 0; i < 3; i++) {
            unsigned char s2[120];
            memcpy(s2, sig, sn);
            s2[rnd() % sn] ^= (unsigned char)(1 << (rnd() & 7));
            const int ref = ECDSA_verify(0, h, (int)hn, s2, (int)sn, k) == 1;
            ERR_clear_error();
            if ((cr_ecdsa_verify(curve, pub, 1 + 2 * sz, h, hn, s2, sn) == 0) != ref) die_at("ECDSA: порченая подпись", hn);
            g_n++;
        }
        if (curve == CR_P256) {
            unsigned char r[32], s[32], r2[32], s2[32], der[80];
            if (cr_p256_sign(d, h, r, s)) die_at("подпись P-256 отказала", 32);
            const size_t dn = cr_ecdsa_der(r, s, 32, der);
            if (ECDSA_verify(0, h, 32, der, (int)dn, k) != 1) die_at("подпись P-256 не принята эталоном", 32);
            /* Детерминированная подпись эталона (RFC 6979) — побайтово та же. */
            EVP_PKEY *pk = EVP_PKEY_new();
            OK(EVP_PKEY_set1_EC_KEY(pk, k));
            EVP_PKEY_CTX *pc = EVP_PKEY_CTX_new(pk, NULL);
            unsigned nt = 1;
            OSSL_PARAM par[2] = { OSSL_PARAM_construct_uint(OSSL_SIGNATURE_PARAM_NONCE_TYPE, &nt), OSSL_PARAM_construct_end() };
            size_t rn = sizeof sig;
            OK(EVP_PKEY_sign_init(pc) > 0 && EVP_PKEY_CTX_set_signature_md(pc, EVP_sha256()) > 0 &&
               EVP_PKEY_CTX_set_params(pc, par) > 0 && EVP_PKEY_sign(pc, sig, &rn, h, 32) > 0);
            (void)r2; (void)s2;
            if (rn != dn) die_at("RFC 6979: длина", rn);
            SAME("RFC 6979", dn, der, sig, dn);
            EVP_PKEY_CTX_free(pc); EVP_PKEY_free(pk);
        }
        EC_KEY_free(k); BN_free(e); BN_free(x); EC_POINT_free(P); EC_POINT_free(S);
    }
    BN_free(bd); BN_CTX_free(bc); EC_GROUP_free(g);
}

static void t_rsa(void) {
    /* Модули и с целым числом байт, и нет: у PSS на этом живёт отдельная ветка. */
    static const unsigned bits[] = { 1024, 1025, 1031, 1032, 1033, 1536, 2048, 2049, 3072, 4096 };
    enum { NK = sizeof bits / sizeof bits[0] };
    static EVP_PKEY *key[NK];
    static unsigned char mod[NK][CR_RSA_MAX], ex[NK][8];
    static int mn[NK], en[NK];
    const unsigned i = rnd() % NK;
    if (!key[i]) {
        key[i] = i == 6 ? NULL : EVP_RSA_gen(bits[i]);
        if (i == 6) {                                       /* показатель 3 */
            EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
            BIGNUM *e = BN_new();
            BN_set_word(e, 3);
            OK(EVP_PKEY_keygen_init(c) > 0 && EVP_PKEY_CTX_set_rsa_keygen_bits(c, 2048) > 0 &&
               EVP_PKEY_CTX_set1_rsa_keygen_pubexp(c, e) > 0 && EVP_PKEY_keygen(c, &key[i]) > 0);
            BN_free(e); EVP_PKEY_CTX_free(c);
        }
        OK(key[i]);
        BIGNUM *n = NULL, *e = NULL;
        OK(EVP_PKEY_get_bn_param(key[i], "n", &n) && EVP_PKEY_get_bn_param(key[i], "e", &e));
        mn[i] = BN_bn2bin(n, mod[i]); en[i] = BN_bn2bin(e, ex[i]);
        BN_free(n); BN_free(e);
    }
    static const int algs[] = { CR_SHA256, CR_SHA384, CR_SHA512 };
    const int alg = algs[rnd() % 3];
    const size_t hn = cr_hash_len(alg);
    unsigned char h[64], sig[CR_RSA_MAX];
    fill(h, hn);
    for (int pss = 0; pss < 2; pss++) {
        size_t sn = sizeof sig;
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(key[i], NULL);
        const int max = mn[i] - (bits[i] % 8 == 1) - (int)hn - 2;
        const int salt = rnd() % 3 == 0 ? (int)hn : (int)(rnd() % (unsigned)(max + 1));
        if (pss && (int)hn > max) { EVP_PKEY_CTX_free(c); continue; }
        OK(EVP_PKEY_sign_init(c) > 0 && EVP_PKEY_CTX_set_rsa_padding(c, pss ? RSA_PKCS1_PSS_PADDING : RSA_PKCS1_PADDING) > 0 &&
           EVP_PKEY_CTX_set_signature_md(c, md_of(alg)) > 0 && (!pss || EVP_PKEY_CTX_set_rsa_pss_saltlen(c, salt) > 0) &&
           EVP_PKEY_sign(c, sig, &sn, h, hn) > 0);
        EVP_PKEY_CTX_free(c);
        int (*vf)(const unsigned char *, size_t, const unsigned char *, size_t, int, const unsigned char *, const unsigned char *, size_t) =
            pss ? cr_rsa_verify_pss : cr_rsa_verify_pkcs1;
        if (vf(mod[i], (size_t)mn[i], ex[i], (size_t)en[i], alg, h, sig, sn)) die_at(pss ? "PSS: верная подпись отвергнута" : "PKCS#1: верная подпись отвергнута", bits[i]);
        g_n++;
        unsigned char *w = rnd() & 1 ? sig : h;
        w[rnd() % (w == h ? hn : sn)] ^= (unsigned char)(1 << (rnd() & 7));
        if (!vf(mod[i], (size_t)mn[i], ex[i], (size_t)en[i], alg, h, sig, sn)) die_at("RSA: порченая подпись принята", bits[i]);
        /* Блок со сломанной разметкой, честно «подписанный»: сырой операцией с закрытым ключом. */
        unsigned char em[CR_RSA_MAX];
        c = EVP_PKEY_CTX_new(key[i], NULL);
        sn = sizeof sig;
        memset(em, 0xff, sizeof em);
        em[0] = 0; em[1] = 1;
        static const unsigned char di[] = { 0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20 };
        const size_t at = 40 + rnd() % 20;                  /* DigestInfo не в конце, а хвост — мусор */
        em[at] = 0;
        memcpy(em + at + 1, di, sizeof di);
        memcpy(em + at + 1 + sizeof di, h, 32);
        OK(EVP_PKEY_sign_init(c) > 0 && EVP_PKEY_CTX_set_rsa_padding(c, RSA_NO_PADDING) > 0 && EVP_PKEY_sign(c, sig, &sn, em, (size_t)mn[i]) > 0);
        if (!vf(mod[i], (size_t)mn[i], ex[i], (size_t)en[i], CR_SHA256, h, sig, sn)) die_at("RSA: DigestInfo не в конце принят", bits[i]);
        EVP_PKEY_CTX_free(c);
    }
}

static void t_kem(void) {
    static unsigned char ek[1184], dk[2400], ct[1088], y[2400], ct2[1088];
    unsigned char seed[64], m[32], s1[32], s2[32];
    fill(seed, 64); fill(m, 32);
    cr_mlkem768_keygen(ek, dk, seed);
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);
    EVP_PKEY *k = NULL;
    OSSL_PARAM par[2] = { OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, seed, 64), OSSL_PARAM_construct_end() };
    OK(c && EVP_PKEY_keygen_init(c) > 0 && EVP_PKEY_CTX_set_params(c, par) > 0 && EVP_PKEY_generate(c, &k) > 0);
    pk_raw(k, y, sizeof y);
    SAME("ML-KEM ek", 768, ek, y, 1184);
    size_t n = sizeof y, sn = 32;
    OK(EVP_PKEY_get_raw_private_key(k, y, &n) && n == 2400);
    SAME("ML-KEM dk", 768, dk, y, 2400);
    EVP_PKEY_CTX_free(c);
    c = EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL);
    OSSL_PARAM ikm[2] = { OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME, m, 32), OSSL_PARAM_construct_end() };
    n = sizeof ct2;
    OK(EVP_PKEY_encapsulate_init(c, ikm) > 0 && EVP_PKEY_encapsulate(c, ct2, &n, s2, &sn) > 0);
    if (cr_mlkem768_ek_check(ek) || cr_mlkem768_encaps(ct, s1, ek, m)) die_at("ML-KEM encaps отказал", 768);
    SAME("ML-KEM ct", 768, ct, ct2, 1088);
    SAME("ML-KEM ss", 768, s1, s2, 32);
    for (int bad = 0; bad < 2; bad++) {
        if (bad) ct[rnd() % 1088] ^= (unsigned char)(1 << (rnd() & 7));
        sn = 32;
        OK(EVP_PKEY_decapsulate_init(c, NULL) > 0 && EVP_PKEY_decapsulate(c, s2, &sn, ct, 1088) > 0);
        if (cr_mlkem768_decaps(s1, dk, ct)) die_at("ML-KEM decaps отказал", 768);
        SAME(bad ? "ML-KEM неявный отказ" : "ML-KEM decaps", 768, s1, s2, 32);
    }
    ek[3 * (rnd() % 384)] = 0xff; ek[1] = 0xff; ek[0] = 0xff;
    if (!cr_mlkem768_ek_check(ek)) die_at("ML-KEM: неканонический ключ принят", 768);
    EVP_PKEY_CTX_free(c); EVP_PKEY_free(k);
}

static void t_dsa(void) {
    static EVP_PKEY *k;
    static unsigned char pk[1952], sig[3309];
    if (!k || rnd() % 8 == 0) { EVP_PKEY_free(k); k = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-65"); OK(k); pk_raw(k, pk, sizeof pk); }
    size_t mn = rnd() % 500, sn = sizeof sig;
    fill(A, mn);
    EVP_SIGNATURE *alg = EVP_SIGNATURE_fetch(NULL, "ML-DSA-65", NULL);
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL);
    OK(EVP_PKEY_sign_message_init(c, alg, NULL) > 0 && EVP_PKEY_sign(c, sig, &sn, A, mn) > 0 && sn == sizeof sig);
    if (cr_mldsa65_verify(pk, A, mn, sig)) die_at("ML-DSA: верная подпись отвергнута", mn);
    g_n++;
    for (int i = 0; i < 6; i++) {
        const size_t at = i < 3 ? rnd() % sizeof sig : sizeof sig - 1 - rnd() % 61;       /* хвост — подсказки */
        const unsigned char was = sig[at];
        sig[at] ^= (unsigned char)(1 << (rnd() & 7));
        OK(EVP_PKEY_verify_message_init(c, alg, NULL) > 0);
        const int ref = EVP_PKEY_verify(c, sig, sn, A, mn) == 1;
        ERR_clear_error();
        if ((cr_mldsa65_verify(pk, A, mn, sig) == 0) != ref) die_at("ML-DSA: порченая подпись", at);
        sig[at] = was;
        g_n++;
    }
    EVP_PKEY_CTX_free(c); EVP_SIGNATURE_free(alg);
}

static void t_pk(void) { t_25519(); t_ec(CR_P256); t_ec(CR_P384); t_rsa(); t_kem(); t_dsa(); }
