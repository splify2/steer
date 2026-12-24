/* ChaCha20: VN блоков сразу, слово состояния — вектор из VN 32-битных слов (по слову на блок). Включается в
 * cr_chacha.c: V — вектор, VN — 4 или 8, VFN — атрибуты и имя, VROT16/VROT8 — повороты перестановкой байт там, где
 * она дешевле двух сдвигов, VTRANS — транспонирование четвёрки. Обрабатывает целые порции по VN*64 байт. */
VFN(const uint32_t st[16], const unsigned char *in, unsigned char *out, size_t batches) {
#define SPL(i) V s##i = VSET(st[i]);
    SPL(0) SPL(1) SPL(2) SPL(3) SPL(4) SPL(5) SPL(6) SPL(7) SPL(8) SPL(9) SPL(10) SPL(11) SPL(12) SPL(13) SPL(14) SPL(15)
#undef SPL
    s12 += VIOTA;
    while (batches--) {
        V x0 = s0, x1 = s1, x2 = s2, x3 = s3, x4 = s4, x5 = s5, x6 = s6, x7 = s7;
        V x8 = s8, x9 = s9, x10 = s10, x11 = s11, x12 = s12, x13 = s13, x14 = s14, x15 = s15;
#define R4(a0, b0, c0, d0, a1, b1, c1, d1, a2, b2, c2, d2, a3, b3, c3, d3) \
        a0 += b0; a1 += b1; a2 += b2; a3 += b3; \
        d0 = VROT16(d0 ^ a0); d1 = VROT16(d1 ^ a1); d2 = VROT16(d2 ^ a2); d3 = VROT16(d3 ^ a3); \
        c0 += d0; c1 += d1; c2 += d2; c3 += d3; \
        b0 = VROT(b0 ^ c0, 12); b1 = VROT(b1 ^ c1, 12); b2 = VROT(b2 ^ c2, 12); b3 = VROT(b3 ^ c3, 12); \
        a0 += b0; a1 += b1; a2 += b2; a3 += b3; \
        d0 = VROT8(d0 ^ a0); d1 = VROT8(d1 ^ a1); d2 = VROT8(d2 ^ a2); d3 = VROT8(d3 ^ a3); \
        c0 += d0; c1 += d1; c2 += d2; c3 += d3; \
        b0 = VROT(b0 ^ c0, 7); b1 = VROT(b1 ^ c1, 7); b2 = VROT(b2 ^ c2, 7); b3 = VROT(b3 ^ c3, 7);
        for (int i = 0; i < 10; i++) {
            R4(x0, x4, x8, x12, x1, x5, x9, x13, x2, x6, x10, x14, x3, x7, x11, x15)
            R4(x0, x5, x10, x15, x1, x6, x11, x12, x2, x7, x8, x13, x3, x4, x9, x14)
        }
#undef R4
        x0 += s0; x1 += s1; x2 += s2; x3 += s3; x4 += s4; x5 += s5; x6 += s6; x7 += s7;
        x8 += s8; x9 += s9; x10 += s10; x11 += s11; x12 += s12; x13 += s13; x14 += s14; x15 += s15;
        VOUT(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15)
        s12 += VSET(VN);
        in += 64 * VN; out += 64 * VN;
    }
}
