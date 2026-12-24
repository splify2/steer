/* AES битовыми плоскостями: один текст на три ширины слова. Включается в cr_aes.c; снаружи задано:
 *
 *   W              тип плоскости (uint32_t, вектор SSE2 или NEON)
 *   BS_(имя)       имя функции этой ширины
 *   BS_R1(x, i)    сдвиг строк на одну вверх вместе со сдвигом столбцов на i; BS_R2(x, i) — на две и на 2i
 *   BS_(key)       плоскости ключа раунда
 *
 * Состояние — восемь слов q[0..7], q[b] — все биты b всех байт. Таблиц нет вовсе, поэтому время не зависит ни
 * от ключа, ни от данных. S-бокс — схема Бояра — Перальты (113 вентилей, «A depth-16 circuit for the AES
 * S-box», eprint 2011/332); стенд сверяет её со всеми 256 значениями через векторы FIPS 197. Четыре отрицания
 * в её конце (константа 0x63) внесены в ключи раундов: и ShiftRows, и MixColumns эту константу не меняют.
 *
 * ShiftRows не выполняется (fixslicing: Adomnicai, Peyrin, «Fixslicing AES-like Ciphers», eprint 2020/1123).
 * После r раундов состояние хранится сдвинутым на r шагов ShiftRows; S-боксу это безразлично, а MixColumns со
 * сдвигом i = r mod 4 берёт соседнюю строку из столбца c+i вместо c — на битовых плоскостях это поворот. Ключи
 * сдвинуты заранее. Раундов 10 или 14, и в конце остаётся сдвиг на два шага. */

#define BS_SWAP(a, b, m, s) do { W t_ = ((a >> s) ^ b) & BS_MASK(m); b ^= t_; a ^= t_ << s; } while (0)

/* Транспонирование битов: слова из байт блоков -> плоскости и обратно (сама себе обратная). */
CR_INLINE void BS_(ortho)(W q[8]) {
    for (int i = 0; i < 8; i += 2) BS_SWAP(q[i], q[i + 1], 0x55, 1);
    for (int i = 0; i < 8; i += 4) { BS_SWAP(q[i], q[i + 2], 0x33, 2); BS_SWAP(q[i + 1], q[i + 3], 0x33, 2); }
    for (int i = 0; i < 4; i++) BS_SWAP(q[i], q[i + 4], 0x0f, 4);
}

/* Выход — S(x) ^ 0x63. */
CR_INLINE void BS_(sbox)(W q[8]) {
    const W x0 = q[7], x1 = q[6], x2 = q[5], x3 = q[4], x4 = q[3], x5 = q[2], x6 = q[1], x7 = q[0];
    const W y14 = x3 ^ x5, y13 = x0 ^ x6, y9 = x0 ^ x3, y8 = x0 ^ x5, t0 = x1 ^ x2, y1 = t0 ^ x7, y4 = y1 ^ x3;
    const W y12 = y13 ^ y14, y2 = y1 ^ x0, y5 = y1 ^ x6, y3 = y5 ^ y8, t1 = x4 ^ y12, y15 = t1 ^ x5, y20 = t1 ^ x1;
    const W y6 = y15 ^ x7, y10 = y15 ^ t0, y11 = y20 ^ y9, y7 = x7 ^ y11, y17 = y10 ^ y11, y19 = y10 ^ y8;
    const W y16 = t0 ^ y11, y21 = y13 ^ y16, y18 = x0 ^ y16;
    const W t2 = y12 & y15, t3 = y3 & y6, t4 = t3 ^ t2, t5 = y4 & x7, t6 = t5 ^ t2, t7 = y13 & y16, t8 = y5 & y1;
    const W t9 = t8 ^ t7, t10 = y2 & y7, t11 = t10 ^ t7, t12 = y9 & y11, t13 = y14 & y17, t14 = t13 ^ t12;
    const W t15 = y8 & y10, t16 = t15 ^ t12, t17 = t4 ^ t14, t18 = t6 ^ t16, t19 = t9 ^ t14, t20 = t11 ^ t16;
    const W t21 = t17 ^ y20, t22 = t18 ^ y19, t23 = t19 ^ y21, t24 = t20 ^ y18;
    const W t25 = t21 ^ t22, t26 = t21 & t23, t27 = t24 ^ t26, t28 = t25 & t27, t29 = t28 ^ t22, t30 = t23 ^ t24;
    const W t31 = t22 ^ t26, t32 = t31 & t30, t33 = t32 ^ t24, t34 = t23 ^ t33, t35 = t27 ^ t33, t36 = t24 & t35;
    const W t37 = t36 ^ t34, t38 = t27 ^ t36, t39 = t29 & t38, t40 = t25 ^ t39;
    const W t41 = t40 ^ t37, t42 = t29 ^ t33, t43 = t29 ^ t40, t44 = t33 ^ t37, t45 = t42 ^ t41;
    const W z0 = t44 & y15, z1 = t37 & y6, z2 = t33 & x7, z3 = t43 & y16, z4 = t40 & y1, z5 = t29 & y7;
    const W z6 = t42 & y11, z7 = t45 & y17, z8 = t41 & y10, z9 = t44 & y12, z10 = t37 & y3, z11 = t33 & y4;
    const W z12 = t43 & y13, z13 = t40 & y5, z14 = t29 & y2, z15 = t42 & y9, z16 = t45 & y14, z17 = t41 & y8;
    const W t46 = z15 ^ z16, t47 = z10 ^ z11, t48 = z5 ^ z13, t49 = z9 ^ z10, t50 = z2 ^ z12, t51 = z2 ^ z5;
    const W t52 = z7 ^ z8, t53 = z0 ^ z3, t54 = z6 ^ z7, t55 = z16 ^ z17, t56 = z12 ^ t48, t57 = t50 ^ t53;
    const W t58 = z4 ^ t46, t59 = z3 ^ t54, t60 = t46 ^ t57, t61 = z14 ^ t57, t62 = t52 ^ t58, t63 = t49 ^ t58;
    const W t64 = z4 ^ t59, t65 = t61 ^ t62, t66 = z1 ^ t63, s3 = t53 ^ t66, t67 = t64 ^ t65;
    q[7] = t59 ^ t63;
    q[6] = t64 ^ s3;
    q[5] = t55 ^ t67;
    q[4] = s3;
    q[3] = t51 ^ t66;
    q[2] = t47 ^ t65;
    q[1] = t56 ^ t62;
    q[0] = t48 ^ t60;
}

/* MixColumns: a*2 ^ r1(a*3) ^ r2(a) ^ r3(a) = xtime(d) ^ r1(a) ^ r2(d), где d = a ^ r1(a). */
#define BS_MIX(i) do { \
        W d0 = q[0], d1 = q[1], d2 = q[2], d3 = q[3], d4 = q[4], d5 = q[5], d6 = q[6], d7 = q[7]; \
        const W u0 = BS_R1(d0, i), u1 = BS_R1(d1, i), u2 = BS_R1(d2, i), u3 = BS_R1(d3, i); \
        const W u4 = BS_R1(d4, i), u5 = BS_R1(d5, i), u6 = BS_R1(d6, i), u7 = BS_R1(d7, i); \
        d0 ^= u0; d1 ^= u1; d2 ^= u2; d3 ^= u3; d4 ^= u4; d5 ^= u5; d6 ^= u6; d7 ^= u7; \
        q[0] = d7 ^ u0 ^ BS_R2(d0, i); \
        q[1] = d0 ^ d7 ^ u1 ^ BS_R2(d1, i); \
        q[2] = d1 ^ u2 ^ BS_R2(d2, i); \
        q[3] = d2 ^ d7 ^ u3 ^ BS_R2(d3, i); \
        q[4] = d3 ^ d7 ^ u4 ^ BS_R2(d4, i); \
        q[5] = d4 ^ u5 ^ BS_R2(d5, i); \
        q[6] = d5 ^ u6 ^ BS_R2(d6, i); \
        q[7] = d6 ^ u7 ^ BS_R2(d7, i); \
    } while (0)

CR_INLINE void BS_(rounds)(const struct cr_aes *k, W q[8]) {
    BS_(ortho)(q);
    BS_(key)(q, k, 0);
    for (unsigned r = 1;; r += 4) {
        BS_(sbox)(q); BS_MIX(1); BS_(key)(q, k, r);
        BS_(sbox)(q);
        if (r + 1 == k->nr) break;
        BS_MIX(2); BS_(key)(q, k, r + 1);
        BS_(sbox)(q); BS_MIX(3); BS_(key)(q, k, r + 2);
        BS_(sbox)(q); BS_MIX(0); BS_(key)(q, k, r + 3);
    }
    BS_(key)(q, k, k->nr);
    for (int i = 0; i < 8; i++) q[i] = BS_SR2(q[i]);
    BS_(ortho)(q);
}
#undef BS_MIX
