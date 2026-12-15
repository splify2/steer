/* pick: balance в дереве набора правил — устройство и доводы в balance.c. */
#ifndef STEER_BALANCE_H
#define STEER_BALANCE_H

struct nft_table;
struct spec;
struct groups;
struct output;

/* Цепочки и карты групп, в которые ведут каналы или сокеты роутера. При live карта
 * содержит подхваченный выбор, иначе — исходную раскладку спеки. -1 — нет памяти. */
int nft_emit_balance(struct nft_table *t, const struct spec *sp, const struct groups *gr, int live);
/* Выход — группа с картой: правило канала переходит в её цепочку, а не ставит метку. */
int out_balanced(const struct output *o);

#endif
