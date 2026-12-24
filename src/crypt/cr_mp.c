/* Умножение Монтгомери любой длины одним телом (cr_mp.h). */
#include "cr_mp.h"

void cr_mp_mont(mpw *r, const mpw *a, const mpw *b, const mpw *m, mpw m0, int n, mpw *t) {
    mp_mont(r, a, b, m, m0, n, t);
}
