/* Торренты клиентов правила (`torrent: block | direct` правила v2) — распознавание и запоминание
 * в наборе правил. Устройство и доводы — в torrent.c. */
#ifndef STEER_TORRENT_H
#define STEER_TORRENT_H
#include <stdio.h>

struct nft_table;
struct groups;

/* Цепочки распознавания (по политике): правило канала с ключом переходит в цепочку своей
 * политики раньше своей метки. */
#define TORRENT_CHAIN_BLOCK  "torrent_block"
#define TORRENT_CHAIN_DIRECT "torrent_direct"

/* Только ct mark, не fwmark. Бит запрета читается внешним flow add;
 * P2P хранит оба бита, просмотр первых пакетов — только запрет. */
#define TORRENT_OFFLOAD_BIT 0x80000000u
#define TORRENT_HIT_BIT     0x10000000u
#define TORRENT_CT_MASK     (TORRENT_OFFLOAD_BIT | TORRENT_HIT_BIT)
#define TORRENT_PACKETS    16
#define TORRENT_CHAIN_CTMARK "torrent_ctmark"

#define TORRENT_OFFLOAD_DETAIL \
    "Для каждого действия flow add, охватывающего этот трафик, нужна проверка " \
    "`ct mark & 0x80000000 == 0` перед действием, в обоих направлениях. " \
    "Steer настраивает только штатное правило fw4; см. раздел torrent в spec-v2.md."
/* Срок памяти и её потолок (доводы — у torrent_emit). */
#define TORRENT_TTL  "10m"
#define TORRENT_SIZE 65535ul

/* Есть ли у каналов gr политика pol (TORRENT_BLOCK, TORRENT_DIRECT); pol 0 — любая. */
int torrent_used(const struct groups *gr, int pol);
/* Наборы памяти и цепочки распознавания тех политик, что есть у каналов gr. Ставится ДО цепочки
 * разметки: правило с переходом в цепочку, объявленную ниже по тексту, nft -f не примет. */
void torrent_emit(struct nft_table *t, const struct groups *gr, unsigned mask);
/* Поле status `torrent` (только если у каналов есть политика): счётчики отвергнутого и пущенного
 * напрямую из ядра и число запомненных записей. */
void torrent_status_print(FILE *out, const struct groups *gr);

#endif
