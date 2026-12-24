/* Слой записей TLS 1.3 поверх готового рукопожатия Reality.
 *
 * Что здесь есть и чего сознательно нет.
 *
 * Reality — это настоящий TLS 1.3 с той единственной особенностью, что подлинность
 * сервера доказана аутентификатором в session_id, а не сертификатом. Всё остальное —
 * обычный обмен по RFC 8446: ServerHello приносит серверную половину key_share, из
 * общего секрета выводятся ключи трафика, дальше записи шифруются AEAD.
 *
 * Сертификат сервера Reality мы НЕ проверяем цепочкой, и это не небрежность: сертификат
 * подлинный, но принадлежит чужому сайту, которым сервер прикрывается. Проверять его
 * бессмысленно — подлинность уже доказана иначе (аутентификатор и HMAC в поле подписи, см.
 * certverify.h). Именно поэтому здесь нет TLS-стека библиотеки: он настаивал бы на проверке
 * цепочки, собирал бы свой ClientHello, а облик Hello у нас — браузерный и свой (reality.c).
 * От криптобиблиотеки здесь нужны только примитивы, и берутся они через слой scrypto.
 *
 * Реализована только та часть рукопожатия, которая нужна: разобрать ServerHello, вывести
 * ключи, проверить Finished. Возобновление сессий, client cert, HelloRetryRequest и
 * post-handshake authentication не поддержаны. После Finished ограниченно разбираются
 * NewSessionTicket (без возобновления) и KeyUpdate; close_notify закрывает только направление.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>

#include "scrypto.h"
#include "certverify.h"
#include "tls13.h"
#include "tls13_offered.h"
#include "wipe.h"
#include "rxdrain.h"
#include "log.h"
#undef LOG_COMP
#define LOG_COMP LC_TLS

RXDRAIN_DEFINE;

/* Из reality.c: тот же X25519, но со вторым множителем из ServerHello. Общая функция, а
 * не копия, потому что копия крипто-кода — это два места, где может разойтись прижатие
 * скаляра или порядок байт. */
int x25519_shared_ext(const unsigned char priv[32], const unsigned char peer[32],
                      unsigned char out[32]);

/* ---- HKDF-Expand-Label из RFC 8446 §7.1 ------------------------------------ */
/* Своя обёртка, потому что метка склеивается по строгому формату: длина вывода,
 * "tls13 "+label, контекст. Ошибка в одном байте здесь даёт ключи, отличные от
 * серверных, и проявляется как «расшифровка не выходит» уже после рукопожатия. */
static int expand_label(enum sc_hash md,
                        const unsigned char *secret, size_t secret_n,
                        const char *label,
                        const unsigned char *ctx, size_t ctx_n,
                        unsigned char *out, size_t out_n) {
    unsigned char info[512];
    size_t i = 0;
    size_t llen = strlen(label);
    if (6 + llen > 255 || ctx_n > 255 || 4 + 6 + llen + ctx_n > sizeof(info)) return -1;
    info[i++] = (unsigned char)(out_n >> 8);
    info[i++] = (unsigned char)out_n;
    info[i++] = (unsigned char)(6 + llen);
    memcpy(info + i, "tls13 ", 6); i += 6;
    memcpy(info + i, label, llen); i += llen;
    info[i++] = (unsigned char)ctx_n;
    if (ctx_n) { memcpy(info + i, ctx, ctx_n); i += ctx_n; }
    return sc_hkdf_expand(md, secret, secret_n, info, i, out, out_n);
}

static int derive_secret(enum sc_hash md, const unsigned char *secret,
                         const char *label, const unsigned char *thash, size_t hash_n,
                         unsigned char *out) {
    return expand_label(md, secret, hash_n, label, thash, hash_n, out, hash_n);
}

/* ---- транскрипт ------------------------------------------------------------ */
/* Хеш всех сообщений рукопожатия по порядку. Он входит в вывод каждого ключа, поэтому
 * любое расхождение с сервером (лишний байт, пропущенное сообщение) ломает не транскрипт,
 * а ключи — и обнаруживается как неверный Finished. */
/* Internal failures are terminal; never substitute a synthetic transcript. */
static int tr_init(struct tls13 *t) {
    if (sc_hash_init(&t->tr, SC_SHA256) || sc_hash_init(&t->tr384, SC_SHA384)) return TLS13_ECRYPTO;
    return 0;
}
static int tr_add(struct tls13 *t, const unsigned char *d, size_t n) {
    if (sc_hash_update(&t->tr, d, n) || sc_hash_update(&t->tr384, d, n)) return TLS13_ECRYPTO;
    return 0;
}
static int tr_hash(const struct tls13 *t, unsigned char *out) {
    struct sc_hash_ctx c;
    size_t length = t->hash_n == 48 ? 48 : 32;
    if (sc_hash_clone(&c, t->hash_n == 48 ? &t->tr384 : &t->tr)) {
        memset(out, 0, length); return TLS13_ECRYPTO;
    }
    int rc = sc_hash_final(&c, out); sc_hash_free(&c);
    if (rc) { steer_wipe(out, length); return TLS13_ECRYPTO; }
    return 0;
}

/* ---- чтение записей -------------------------------------------------------- */
/* Чтение по дескриптору — только для рукопожатия: у него ещё нет struct tls13 с буфером,
 * и оно по своей природе синхронное. */
static int read_full(int fd, unsigned char *buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, buf + got, n - got);
        if (r == 0) return TLS13_ECLOSED;
        if (r < 0) {
            if (errno == EINTR) continue;
            /* SO_RCVTIMEO истёк. У уже начавшегося ответа другая причина отказа. */
            if (errno == EAGAIN || errno == EWOULDBLOCK) return got ? TLS13_EHS_TIMEOUT : TLS13_ETIMEOUT;
            if (errno == ECONNRESET) return TLS13_ECLOSED;
            return TLS13_EIO;
        }
        got += (size_t)r;
    }
    return 0;
}

/* Одна TLS-запись, собранная из буфера соединения.
 *
 * Читаем у сокета КРУПНО и редко: один read() берёт всё, что накопилось (до 16 КБ), а
 * записи выдаются из буфера без новых вызовов. Прежняя версия спрашивала FIONREAD,
 * подглядывала заголовок и ждала дособирания записи на каждой итерации — это давало
 * 16 000 чтений в секунду по 600 байт и 80% времени цикла внутри чтения.
 *
 * Рукопожатие читает отдельно и ждёт (оно синхронное, продолжить с середины
 * некому), поток данных не ждёт — недособранную запись оставляем в буфере и уходим к
 * другим соединениям. */
/* Сдвигать остаток к началу буфера стоит только когда хвост кончился: при
 * записях среднего размера (4-8 КБ — обычное дело у Xray и норма в режиме
 * rx_direct) безусловный сдвиг гонял memmove на каждое чтение, перенося
 * килобайты ради места, которое и так было. Порог — чтобы одно чтение могло
 * взять осмысленный кусок, а не дочитывать буфер по сотне байт. */
#define RBUF_MIN_FILL 4096

static int rbuf_fill(struct tls13 *t) {
    /* Компактим, когда непрерывного места под чтение осталось мало. Порядок
     * важен: сначала сдвиг, потом проверка переполнения — полный буфер со
     * сдвинутым началом это не переполнение, а повод освободить место. */
    if (t->rbuf_off && sizeof(t->rbuf) - t->rbuf_n < RBUF_MIN_FILL) {
        if (t->rbuf_n > t->rbuf_off)
            memmove(t->rbuf, t->rbuf + t->rbuf_off, t->rbuf_n - t->rbuf_off);
        t->rbuf_n -= t->rbuf_off;
        t->rbuf_off = 0;
    }
    if (t->rbuf_n >= sizeof(t->rbuf)) return TLS13_ETOOBIG;

    /* Поток данных не ждёт — и спрашивает не poll перед чтением, а само чтение: recv с MSG_DONTWAIT
     * на пустом сокете сразу даёт EAGAIN. Прежде здесь стоял poll(…, 0) перед каждым read — второй
     * системный вызов на каждое чтение: 66–115 вызовов poll на МБ у gRPC и Vision (замер R-148),
     * а сокет узла блокирующий и со сроком, так что read без проверки ждал бы до его конца. */
    ssize_t r;
    do r = recv(t->fd, t->rbuf + t->rbuf_n, sizeof(t->rbuf) - t->rbuf_n, MSG_DONTWAIT);
    while (r < 0 && errno == EINTR);
    if (r == 0) return TLS13_ECLOSED;
    if (r < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) { g_rx_eagain = 1; return TLS13_EAGAIN; }
        return TLS13_EIO;
    }
    t->rbuf_n += (size_t)r;
    return 0;
}

/* Для рукопожатия: своего буфера у него ещё нет, а ждать он обязан. */
static int read_record_fd(int fd, unsigned char *type, unsigned char *body, size_t cap,
                          size_t *body_n) {
    unsigned char h[5];
    int rc = read_full(fd, h, 5);
    if (rc) return rc;
    size_t len = ((size_t)h[3] << 8) | h[4];
    if (len > cap) return TLS13_ETOOBIG;
    rc = read_full(fd, body, len);
    if (rc) return rc == TLS13_ETIMEOUT ? TLS13_EHS_TIMEOUT : rc;
    *type = h[0];
    *body_n = len;
    return 0;
}

static int read_record(struct tls13 *t, unsigned char *type, unsigned char **body,
                       size_t *body_n) {
    /* Каждый успех rbuf_fill добавляет хотя бы байт. Ограничение уже задаёт
     * длина записи. После короткого recv нового фронта EPOLLET может не быть. */
    for (;;) {
        size_t have = t->rbuf_n - t->rbuf_off;
        if (have >= 5) {
            const unsigned char *h = t->rbuf + t->rbuf_off;
            size_t len = ((size_t)h[3] << 8) | h[4];
            if (len > TLS13_MAX_REC) return TLS13_EBADREC;
            if (have >= 5 + len) {
                *type = h[0];
                *body = t->rbuf + t->rbuf_off + 5;
                *body_n = len;
                t->rbuf_off += 5 + len;
                return 0;
            }
        }
        int rc = rbuf_fill(t);
        if (rc) return rc;
    }
}

/* ---- AEAD ------------------------------------------------------------------ */
/* Nonce в TLS 1.3: iv XOR порядковый номер, выровненный вправо. Счётчик свой на каждое
 * направление и НЕ сбрасывается — сброс означал бы повтор nonce, то есть полную потерю
 * защиты AEAD. */
static void aead_nonce(const unsigned char iv[12], uint64_t seq, unsigned char out[12]) {
    memcpy(out, iv, 12);
    for (int i = 0; i < 8; i++)
        out[11 - i] ^= (unsigned char)(seq >> (8 * i));
}

/* Развернуть ключ в контекст шифра. Вызывается один раз на направление, когда ключи
 * трафика готовы; дальше каждая запись пользуется готовым контекстом. */
int tls13_keys_setup(struct tls13_keys *k) {
    if (k->ctx_ready) return 0;
    enum sc_aead_alg a;
    /* Длина ключа сверяется с алгоритмом: key_n заполняет вызывающий (рукопожатие, xsteer), и
     * расхождение означало бы ключ AES-256, развёрнутый из шестнадцати байт с мусором. */
    switch (k->aead) {
        case TLS13_AEAD_AES128: a = SC_AES128_GCM; break;
        case TLS13_AEAD_AES256: a = SC_AES256_GCM; break;
        case TLS13_AEAD_CHACHA: a = SC_CHACHA20_POLY1305; break;
        default: return TLS13_ECRYPTO;
    }
    if (k->key_n != sc_aead_key_len(a)) return TLS13_ECRYPTO;
    if (sc_aead_setkey(&k->ctx, a, k->key) != 0) return TLS13_ECRYPTO;
    k->ctx_ready = 1;
    return 0;
}

void tls13_keys_free(struct tls13_keys *k) {
    if (!k->ctx_ready) return;
    sc_aead_free(&k->ctx);
    k->ctx_ready = 0;
}

/* Безопасна на ОБНУЛЁННОЙ структуре и при повторном вызове — это контракт, а не удобство:
 * её зовёт transport_close на любой связи, в том числе при security=none, где
 * tls13_init не звали вовсе. Держится на том, что у каждого контекста слоя нулевой «алгоритм» или
 * флаг готовности значит «пусто» (sc_hash_free, sc_aead_free ничего не делают), а освобождение
 * этот признак снова обнуляет. */
static int post_active(const struct tls13 *t) { return t->post.phase == TLS13_POST_PHASE; }
static void post_init(struct tls13 *t, const unsigned char *client, const unsigned char *server) {
    sc_hash_free(&t->tr);
    sc_hash_free(&t->tr384);
    steer_wipe(t->phase_storage, sizeof(t->phase_storage));
    t->post.phase = TLS13_POST_PHASE;
    memcpy(t->post.app_wr_secret, client, t->hash_n);
    memcpy(t->post.app_rd_secret, server, t->hash_n);
}
void tls13_free(struct tls13 *t) {
    int post = post_active(t);
    outq_free(&t->oq);
    t->live = 0;
    tls13_keys_free(&t->rd);
    tls13_keys_free(&t->wr);
    /* Ключ и iv трафика — секреты на всё время соединения; освободить контекст шифра мало: массивы
     * остаются в структуре, которую вызывающий часто отдаёт в free/кучу без обнуления. */
    steer_wipe(t->rd.key, sizeof(t->rd.key));
    steer_wipe(t->wr.key, sizeof(t->wr.key));
    steer_wipe(t->rd.iv, sizeof(t->rd.iv));
    steer_wipe(t->wr.iv, sizeof(t->wr.iv));
    if (!post) { sc_hash_free(&t->tr); sc_hash_free(&t->tr384); }
    steer_wipe(t->phase_storage, sizeof(t->phase_storage));
    t->ready = 0;
}

int tls13_aead_open(struct tls13_keys *k, uint64_t seq,
                     const unsigned char *aad, size_t aad_n,
                     unsigned char *buf, size_t n) {
    if (n < 16) return TLS13_EBADREC;
    if (!k->ctx_ready) return TLS13_ESTATE;
    unsigned char nonce[12];
    aead_nonce(k->iv, seq, nonce);
    size_t ct = n - 16;
    /* Тег КОПИРУЕТСЯ, а не читается из того же буфера. Расшифровка идёт на месте, и тег
     * лежит сразу за шифротекстом — то есть в области, которую реализация вправе задеть,
     * дописывая последний неполный блок. tests/scryptomatch.c проверяет, что wolfCrypt так не
     * делает ни на одном размере записи, — но зависеть от внутреннего устройства библиотеки
     * незачем, а копия в шестнадцать байт стоит ничего. */
    unsigned char tag[16];
    memcpy(tag, buf + ct, 16);
    int rc = sc_aead_open(&k->ctx, nonce, aad, aad_n, buf, ct, tag);
    return rc == 0 ? 0 : TLS13_EAUTH;
}

int tls13_aead_seal(struct tls13_keys *k, uint64_t seq,
                     const unsigned char *aad, size_t aad_n,
                     unsigned char *buf, size_t n, unsigned char *tag) {
    if (!k->ctx_ready) return TLS13_ESTATE;
    unsigned char nonce[12];
    aead_nonce(k->iv, seq, nonce);
    int rc = sc_aead_seal(&k->ctx, nonce, aad, aad_n, buf, n, tag);
    return rc == 0 ? 0 : TLS13_ECRYPTO;
}

/* Те же две операции, но с одноразовым контекстом — для РУКОПОЖАТИЯ.
 *
 * Оно проходит по три-четыре записи на соединение, поэтому цена разворота ключа здесь не
 * значит ничего, а взамен не приходится освобождать контексты на десятке путей выхода по
 * ошибке. Постоянные контексты стоят там, где идёт поток, — и только там. */
static int aead_open_once(const struct tls13_keys *src, uint64_t seq,
                          const unsigned char *aad, size_t aad_n,
                          unsigned char *buf, size_t n) {
    struct tls13_keys k = *src;
    k.ctx_ready = 0;
    int rc = tls13_keys_setup(&k);
    if (rc == 0) rc = tls13_aead_open(&k, seq, aad, aad_n, buf, n);
    tls13_keys_free(&k);
    steer_wipe(&k, sizeof(k));              /* копия ключа рукопожатия на стеке */
    return rc;
}

static int aead_seal_once(const struct tls13_keys *src, uint64_t seq,
                          const unsigned char *aad, size_t aad_n,
                          unsigned char *buf, size_t n, unsigned char *tag) {
    struct tls13_keys k = *src;
    k.ctx_ready = 0;
    int rc = tls13_keys_setup(&k);
    if (rc == 0) rc = tls13_aead_seal(&k, seq, aad, aad_n, buf, n, tag);
    tls13_keys_free(&k);
    steer_wipe(&k, sizeof(k));
    return rc;
}

/* ---- рукопожатие ----------------------------------------------------------- */

/* Почему отказ проверки лежит В ПОТОКЕ, а не в struct tls13. К моменту, когда вызывающий
 * захочет назвать причину, соединение уже закрыто и структура очищена: путь отказа в
 * client.c — vless_close, а он обнуляет всё. Поток же переживает и закрытие, и следующую
 * попытку того же соединителя, а разные соединители своих причин друг другу не портят. */
static __thread char g_verify_reason[96];

const char *tls13_verify_reason(void) { return g_verify_reason; }
void tls13_restore_verify_reason(const char *reason) {
    snprintf(g_verify_reason, sizeof g_verify_reason, "%s", reason);
}

/* Секреты расписания ключей одним куском. Раньше лежали отдельными массивами на стеке handshake(), и
 * ни один из многочисленных выходов (return на каждой ошибке разбора) их не стирал: после рукопожатия
 * в стеке оставались handshake-секреты, мастер-секрет, секреты трафика и общий секрет ECDHE (в т.ч.
 * ML-KEM) — читаются из дампа памяти или чужого вызова, севшего на тот же стек. Собраны в структуру,
 * чтобы обёртка handshake() стёрла их ОДИН раз на любом выходе, а не по return в полусотне мест. */
struct hs_secrets {
    unsigned char early[48], derived[48], hs_secret[48];
    unsigned char ecdhe[SC_MLKEM768_SS + 32];
    unsigned char c_hs[48], s_hs[48];
    unsigned char master[48], c_ap[48], s_ap[48];
    unsigned char fkey[48], cfkey[48];
    struct tls13_keys c_hk, s_hk;           /* ключи рукопожатия — копии с ключом и iv */
};

static int write_all_fd(int fd, const unsigned char *p, size_t n);

/* Sans-IO negotiation state: only public transcript metadata; no socket,
 * borrowed auth retention or crypto-context ownership transfer. Shared helper
 * for the handshake. */
struct hs_negotiated {
    enum sc_hash md;
    size_t hash_n, server_hello_n;
    unsigned char empty_hash[48], server_hello[TLS13_SH_KEEP];
};
/* Bound work as well as bytes: real TLS1.3 ServerHello has only a few
 * extensions. Retain a small ID set instead of an 8KiB bitmap or an unbounded
 * quadratic duplicate scan over peer-controlled empty extensions. */
#define TLS13_SH_EXTENSIONS_MAX 64u
static int validate_server_hello(const unsigned char *rec, size_t n) {
    uint16_t seen[TLS13_SH_EXTENSIONS_MAX];
    size_t count = 0;
    int selected_version = 0;
    if (!rec || n < 44 || rec[0] != 2 || rec[4] != 3 || rec[5] != 3) return TLS13_EBADREC;
    size_t declared = ((size_t)rec[1] << 16) | ((size_t)rec[2] << 8) | rec[3];
    if (declared != n - 4 || rec[38] > 32) return TLS13_EBADREC;
    size_t offset = 39 + rec[38];
    if (offset > n || n - offset < 5 || rec[offset + 2] != 0) return TLS13_EBADREC;
    offset += 3; /* selected cipher and legacy compression */
    size_t length = ((size_t)rec[offset] << 8) | rec[offset + 1];
    offset += 2;
    if (length != n - offset) return TLS13_EBADREC;
    while (offset < n) {
        if (n - offset < 4 || count == TLS13_SH_EXTENSIONS_MAX) return TLS13_EBADREC;
        uint16_t type = (uint16_t)((unsigned)rec[offset] << 8 | rec[offset + 1]);
        length = ((size_t)rec[offset + 2] << 8) | rec[offset + 3];
        offset += 4;
        if (length > n - offset) return TLS13_EBADREC;
        for (size_t i = 0; i < count; i++) if (seen[i] == type) return TLS13_EBADREC;
        seen[count++] = type;
        if (type == 0x33) {
            if (length < 4 || ((((size_t)rec[offset + 2] << 8) | rec[offset + 3]) != length - 4))
                return TLS13_EBADREC;
        } else if (type == 0x2b) {
            if (length != 2 || rec[offset] != 3 || rec[offset + 1] != 4) return TLS13_EBADREC;
            selected_version = 1;
        }
        offset += length;
    }
    return selected_version ? 0 : TLS13_EBADREC;
}
#ifdef STEER_TLS13_TEST
int tls13_test_server_hello_validate(const unsigned char *record, size_t length) {
    return validate_server_hello(record, length);
}
#endif
static int negotiate_server_hello(struct hs_secrets *sec, struct tls13 *t,
    const unsigned char *rec, size_t n, const unsigned char *our_priv,
    const struct tls13_auth *auth, const struct tls13_offered *offered, struct hs_negotiated *negotiated) {
    enum sc_hash md = SC_SHA256;
    size_t H = 0;
    int valid = validate_server_hello(rec, n);
    if (valid) return valid;
    valid = match_server_offer(offered, rec, n);
    if (valid) return valid;
    /* Серверная половина key_share — в расширениях. Ищем по типу 0x33, а не по
     * смещению: длина session_id и набор расширений меняются от сервера к серверу.
     *
     * HS_HDR = 4: тип сообщения(1) + длина(3). Первая версия начинала разбор сразу с
     * версии, съедая заголовок как данные — session_id читался как 22 вместо 32, а
     * длина расширений выходила 14973 при записи в 122 байта. Проявлялось это как
     * «испорченная TLS-запись», то есть виноватым выглядел сервер. */
    const size_t HS_HDR = 4;
    unsigned char server_pub[32];
    /* Гибрид X25519MLKEM768: ответ сервера — шифротекст ML-KEM (1088) и его X25519-половина (32). */
    unsigned char kem_ct[SC_MLKEM768_CT];
    int have_pub = 0, have_kem = 0;
    {
        size_t p = HS_HDR + 2 + 32;             /* заголовок + version + random */
        if (p >= n) return TLS13_EBADREC;
        size_t sid_n = rec[p++];
        p += sid_n;
        p += 2;                                 /* cipher_suite */
        p += 1;                                 /* compression */
        if (p + 2 > n) return TLS13_EBADREC;
        size_t exts_n = ((size_t)rec[p] << 8) | rec[p + 1];
        p += 2;
        size_t end = p + exts_n;
        if (end > n) return TLS13_EBADREC;
        while (p + 4 <= end) {
            unsigned etype = ((unsigned)rec[p] << 8) | rec[p + 1];
            size_t elen = ((size_t)rec[p + 2] << 8) | rec[p + 3];
            p += 4;
            if (p + elen > end) break;
            if (etype == 0x0033 && elen >= 4) {
                /* group(2) + length(2) + key. Группу читаем, а не гадаем по длине: X25519 — 32 байта,
                 * гибрид — 1120, и принять шифротекст за открытый ключ значило бы дойти до Finished
                 * с чужим секретом (видно как «AEAD не сошёлся»). */
                unsigned grp = ((unsigned)rec[p] << 8) | rec[p + 1];
                size_t klen = ((size_t)rec[p + 2] << 8) | rec[p + 3];
                if (4 + klen > elen) return TLS13_EBADREC;
                if (grp == 0x001D && klen == 32) {
                    memcpy(server_pub, rec + p + 4, 32);
                    have_pub = 1;
                } else if (grp == 0x11EC && klen == SC_MLKEM768_CT + 32 && auth && auth->mlkem_dk) {
                    memcpy(kem_ct, rec + p + 4, SC_MLKEM768_CT);
                    memcpy(server_pub, rec + p + 4 + SC_MLKEM768_CT, 32);
                    have_pub = have_kem = 1;
                } else return TLS13_ENOKEYSHARE;
            }
            p += elen;
        }
    }
    if (!have_pub) return TLS13_ENOKEYSHARE;
    /* Копия ServerHello для проверки ML-DSA: rec ниже переиспользуется под следующие записи, а подпись
     * считается и над ним тоже. Копируем только когда проверка включена. */
    unsigned char *sh_copy = negotiated->server_hello;
    size_t sh_copy_n = 0;
    if (auth && auth->mldsa_pk) {
        if (n > TLS13_SH_KEEP) return TLS13_ETOOBIG;
        memcpy(sh_copy, rec, n);
        sh_copy_n = n;
    }

    /* Выбранный шифр определяет AEAD. Берём из ServerHello, а не догадываемся. */
    {
        size_t p = HS_HDR + 2 + 32;
        size_t sid_n = rec[p++];
        p += sid_n;
        unsigned suite = ((unsigned)rec[p] << 8) | rec[p + 1];
        switch (suite) {
            case 0x1301: t->rd.aead = t->wr.aead = TLS13_AEAD_AES128;
                         t->rd.key_n = t->wr.key_n = 16; t->hash_n = 32; break;
            case 0x1302: t->rd.aead = t->wr.aead = TLS13_AEAD_AES256;
                         t->rd.key_n = t->wr.key_n = 32; t->hash_n = 48; break;
            case 0x1303: t->rd.aead = t->wr.aead = TLS13_AEAD_CHACHA;
                         t->rd.key_n = t->wr.key_n = 32; t->hash_n = 32; break;
            default: return TLS13_EBADSUITE;
        }
    }
    /* Только теперь известно, на каком хеше стоит всё расписание ключей. */
    H = t->hash_n;
    md = H == 48 ? SC_SHA384 : SC_SHA256;

    /* ECH: сервер принял внутренний Hello или нет (RFC 9849, 7.2). Подтверждение — восемь последних байт
     * ServerHello.random: HKDF-Expand-Label(HKDF-Extract(0, random Inner), "ech accept confirmation",
     * Hash(Inner ‖ ServerHello с обнулёнными этими восемью байтами), 8). Принял — транскрипт с этой минуты
     * строится от Inner, а не от отправленного Outer (и ключи, и Finished считаются по нему). Не принял —
     * рукопожатие обрывается (TLS13_EECH, см. tls13.h). Сравнение без раннего выхода: подтверждение не
     * секрет, но привычка дешевле исключения. */
    if (auth && auth->ech) {
        struct sc_hash_ctx ic;
        unsigned char ch[48], prk[48], conf[8], zero8[8] = { 0 };
        if (n < 38) return TLS13_EBADREC;
        if (sc_hash_init(&ic, md) != 0) return TLS13_ECRYPTO;
        sc_hash_update(&ic, auth->ech->inner, auth->ech->inner_n);
        sc_hash_update(&ic, rec, 30);
        sc_hash_update(&ic, zero8, 8);
        sc_hash_update(&ic, rec + 38, n - 38);
        int hr = sc_hash_final(&ic, ch);
        sc_hash_free(&ic);
        if (hr != 0 || sc_hkdf_extract(md, NULL, 0, auth->ech->random, 32, prk) != 0 ||
            expand_label(md, prk, H, "ech accept confirmation", ch, H, conf, 8) != 0)
            return TLS13_ECRYPTO;
        unsigned char diff = 0;
        for (int i = 0; i < 8; i++) diff |= (unsigned char)(conf[i] ^ rec[30 + i]);
        if (diff) return TLS13_EECH;
        /* Транскрипт заново: Inner, затем настоящий ServerHello. */
        sc_hash_free(&t->tr);
        sc_hash_free(&t->tr384);
        if (tr_init(t) || tr_add(t, auth->ech->inner, auth->ech->inner_n) || tr_add(t, rec, n))
            return TLS13_ECRYPTO;
    }

    /* Расписание ключей RFC 8446 §7.1. Каждый шаг обязателен и порядок его строг:
     * early -> handshake -> master, с derive-secret между ними. */
    unsigned char zeros[48] = {0};
    unsigned char *empty_hash = negotiated->empty_hash;
    if (sc_hash(md, zeros, 0, empty_hash) != 0) return TLS13_ECRYPTO;

    if (sc_hkdf_extract(md, NULL, 0, zeros, H, sec->early) != 0) return TLS13_ECRYPTO;
    if (expand_label(md, sec->early, H, "derived", empty_hash, H, sec->derived, H) != 0) return TLS13_ECRYPTO;

    /* ECDHE-вход расписания — секрет с ЭФЕМЕРНЫМ ключом сервера из ServerHello, а не
     * тот, что посчитан в reality.c.
     *
     * Это разные величины, и путать их — ровно та ошибка, из-за которой рукопожатие
     * доходило до конца, а AEAD не сходился:
     *
     *   Reality-секрет = наш эфемерный x постоянный ключ сервера (pbk из ссылки).
     *                    Он нужен ТОЛЬКО для аутентификатора в session_id;
     *   TLS-секрет     = наш эфемерный x эфемерный ключ сервера (key_share в ServerHello).
     *                    На нём стоит всё расписание ключей.
     *
     * Сервер, обслуживая нас как VLESS, всё равно проводит обычный TLS 1.3 со своим
     * эфемерным ключом — иначе поток не был бы неотличим от настоящего HTTPS. */
    /* Секрет гибрида — mlkem_ss ‖ x25519_ss (draft-ietf-tls-ecdhe-mlkem: у X25519MLKEM768 ML-KEM
     * первый; тот же порядок у Go и BoringSSL). Обычный X25519 — просто 32 байта. */
    size_t ecdhe_n = 32;
    if (have_kem) {
        if (getenv("STEER_PQ_TRACE")) log_trace("server chose X25519MLKEM768");
        if (sc_mlkem768_decaps(sec->ecdhe, auth->mlkem_dk, kem_ct) != 0) return TLS13_ECRYPTO;
        if (x25519_shared_ext(our_priv, server_pub, sec->ecdhe + SC_MLKEM768_SS) != 0) return TLS13_ECRYPTO;
        ecdhe_n = sizeof(sec->ecdhe);
    } else if (x25519_shared_ext(our_priv, server_pub, sec->ecdhe) != 0) return TLS13_ECRYPTO;
    if (sc_hkdf_extract(md, sec->derived, H, sec->ecdhe, ecdhe_n, sec->hs_secret) != 0)
        return TLS13_ECRYPTO;

    unsigned char th[48];
    if (tr_hash(t, th)) return TLS13_ECRYPTO;
    if (derive_secret(md, sec->hs_secret, "c hs traffic", th, H, sec->c_hs) != 0) return TLS13_ECRYPTO;
    if (derive_secret(md, sec->hs_secret, "s hs traffic", th, H, sec->s_hs) != 0) return TLS13_ECRYPTO;

    /* Transfer only key parameters, never a shallow crypto-context copy. */
    if (sec->c_hk.ctx_ready || sec->s_hk.ctx_ready || t->wr.ctx_ready || t->rd.ctx_ready)
        return TLS13_ESTATE;
    sec->c_hk.aead = t->wr.aead; sec->c_hk.key_n = t->wr.key_n;
    sec->s_hk.aead = t->rd.aead; sec->s_hk.key_n = t->rd.key_n;
    if (expand_label(md, sec->c_hs, H, "key", NULL, 0, sec->c_hk.key, sec->c_hk.key_n) != 0) return TLS13_ECRYPTO;
    if (expand_label(md, sec->c_hs, H, "iv", NULL, 0, sec->c_hk.iv, 12) != 0) return TLS13_ECRYPTO;
    if (expand_label(md, sec->s_hs, H, "key", NULL, 0, sec->s_hk.key, sec->s_hk.key_n) != 0) return TLS13_ECRYPTO;
    if (expand_label(md, sec->s_hs, H, "iv", NULL, 0, sec->s_hk.iv, 12) != 0) return TLS13_ECRYPTO;

    negotiated->md = md; negotiated->hash_n = H;
    negotiated->server_hello_n = sh_copy_n;
    return 0;
}

/* Принимает уже отправленный ClientHello (для транскрипта) и общий секрет.
 * host != NULL включает проверку сертификата (security=tls); Reality использует
 * собственное доказательство. Возвращается с готовыми ключами трафика. */
/* Caller-owned assembly: legacy worker scratch or a private bounded arena.
 * No IO, retained auth pointer, roots lookup or crypto-context copying. */
enum hs_message_phase { HS_EXPECT_EE, HS_EXPECT_CERT, HS_EXPECT_CV, HS_EXPECT_FINISHED, HS_FINISHED };
struct hs_messages {
    unsigned char *buffer, *certificate;
    size_t capacity, certificate_capacity, have, certificate_n;
    unsigned char verify[1024], transcript[48], server_finished[48];
    size_t verify_n, transcript_n;
    int finished;
    enum hs_message_phase phase;
    const struct tls13_offered *offered;
    char *reason; size_t reason_capacity;
    uint32_t count, max_count;
};
static int parse_encrypted_extensions(struct tls13 *t, const struct tls13_offered *offered, const unsigned char *data, size_t length) {
    if (length < 2) return TLS13_EBADREC;
    size_t total = ((size_t)data[0] << 8) | data[1], offset = 2, count = 0;
    uint16_t seen[TLS13_SH_EXTENSIONS_MAX]; char alpn[sizeof(t->alpn)] = {0};
    if (total != length - 2) return TLS13_EBADREC;
    while (offset < length) {
        if (length - offset < 4 || count == TLS13_SH_EXTENSIONS_MAX) return TLS13_EBADREC;
        uint16_t type = (uint16_t)((unsigned)data[offset] << 8 | data[offset + 1]);
        size_t n = ((size_t)data[offset + 2] << 8) | data[offset + 3]; offset += 4;
        if (n > length - offset) return TLS13_EBADREC;
        for (size_t i = 0; i < count; i++) if (seen[i] == type) return TLS13_EBADREC;
        seen[count++] = type;
        if (type == 16) {
            if (n < 4 || (((size_t)data[offset] << 8) | data[offset + 1]) != n - 2)
                return TLS13_EBADREC;
            size_t protocol = data[offset + 2];
            if (!protocol || protocol >= sizeof(alpn) || protocol != n - 3 ||
                !offer_has_alpn(offered, data + offset + 3, protocol) ||
                memchr(data + offset + 3, 0, protocol)) return TLS13_EBADREC;
            memcpy(alpn, data + offset + 3, protocol);
        }
        offset += n;
    }
    memcpy(t->alpn, alpn, sizeof(alpn)); return 0;
}
static int consume_handshake_messages(struct hs_secrets *sec, struct tls13 *t,
    struct hs_messages *messages, const struct tls13_auth *auth,
    const unsigned char *rec, size_t pt) {
    const char *host = auth ? auth->host : NULL;
    const unsigned char *rkey = auth ? auth->reality_key : NULL;
    const int want_cert = host != NULL || rkey != NULL;
    size_t H = t->hash_n;
    enum sc_hash md = H == 48 ? SC_SHA384 : SC_SHA256;
    /* Приклеиваем к тому, что осталось от предыдущих записей. */
    if (!pt || messages->finished) return TLS13_EBADREC;
    if (messages->have > messages->capacity || pt > messages->capacity - messages->have) return TLS13_ETOOBIG;
    memcpy(messages->buffer + messages->have, rec, pt);
    messages->have += pt;

    /* В буфере может лежать несколько сообщений, а последнее — не целиком. */
    size_t p = 0;
    while (p + 4 <= messages->have) {
        unsigned char msg = messages->buffer[p];
        size_t mlen = ((size_t)messages->buffer[p + 1] << 16) | ((size_t)messages->buffer[p + 2] << 8) | messages->buffer[p + 3];
        if (messages->capacity < 4 || mlen > messages->capacity - 4) return TLS13_ETOOBIG;
        if (p + 4 + mlen > messages->have) break;  /* остаток придёт следующей записью */
        if (messages->max_count && ++messages->count > messages->max_count) return TLS13_ETOOBIG;
        switch (msg) {
            case 8:
                if (messages->phase != HS_EXPECT_EE) return TLS13_EBADREC;
                { int rc = parse_encrypted_extensions(t, messages->offered, messages->buffer + p + 4, mlen);
                  if (rc) return rc; }
                messages->phase = HS_EXPECT_CERT;
                break;
            case 11:
                if (messages->phase != HS_EXPECT_CERT || mlen < 4) return TLS13_EBADREC;
                messages->phase = HS_EXPECT_CV;
                break;
            case 15:
                if (messages->phase != HS_EXPECT_CV || mlen < 5 ||
                    (((size_t)messages->buffer[p + 6] << 8) | messages->buffer[p + 7]) != mlen - 4)
                    return TLS13_EBADREC;
                /* Pinned REALITY mandates Ed25519 independently of the mimicked
                 * browser offer (upstream 4bb46b2afd8b, hs.sigAlg = Ed25519).
                 * This selects the authenticated profile, not an auth bypass:
                 * cert_reality_check + cert_reality_verify still require its
                 * HMAC-authenticated public key and actual exact0807 proof. */
                unsigned signature = (unsigned)offer_u16(messages->buffer + p + 4);
                if (!(rkey && signature == 0x0807) &&
                    !offer_has_u16(messages->offered->signatures, messages->offered->signatures_n, signature)) {
                    snprintf(messages->reason, messages->reason_capacity, "%s", cert_verify_strerror(CERTV_EALG));
                    return TLS13_ECERT;
                }
                messages->phase = HS_EXPECT_FINISHED;
                break;
            case 20:
                if (messages->phase == HS_EXPECT_EE || messages->phase == HS_FINISHED ||
                    p + 4 + mlen != messages->have) return TLS13_EBADREC;
                break;
            case 25:
                if (messages->phase != HS_EXPECT_CERT || !want_cert) return TLS13_EBADREC;
                break;
            default: return TLS13_EBADREC;
        }
        if (want_cert && msg == 0x19) {     /* CompressedCertificate (RFC 8879) */
            /* Смысл у этого сообщения разный, и сказать надо разное.
             *
             * У security=tls расширение compress_certificate не посылается вовсе (см.
             * reality.c), поэтому сжатый сертификат означает сервер, который сжал без
             * спроса — так и говорим.
             *
             * У Reality расширение посылается: облик Chrome без него неполон. Но сервер
             * Reality, ПРИЗНАВШИЙ клиента, отвечает своим временным сертификатом и не
             * сжимает его. Сжатый — значит отвечает не он, а маскировочный сайт, куда
             * нас передали; это ровно «не признал ключ», и незачем пугать человека
             * словом про сжатие, к которому он не имеет отношения. */
            snprintf(messages->reason, messages->reason_capacity, "%s",
                     rkey ? cert_verify_strerror(CERTV_ENOTREALITY)
                          : "сервер сжал сертификат, о чём его не просили");
            return TLS13_ECERT;
        }
        if (want_cert && msg == 0x0B && messages->certificate_n == 0) {   /* Certificate */
            if (mlen > messages->certificate_capacity) return TLS13_ETOOBIG;
            memcpy(messages->certificate, messages->buffer + p + 4, mlen);
            messages->certificate_n = mlen;
        }
        if (want_cert && msg == 0x0F && messages->verify_n == 0) {     /* CertificateVerify */
            /* Хеш снимается ЗДЕСЬ, до tr_add этого же сообщения: сервер подписывал
             * транскрипт по Certificate включительно, и ни байтом больше. Снять его
             * позже нельзя — транскрипт необратим. */
            if (mlen > sizeof(messages->verify)) return TLS13_ETOOBIG;
            if (tr_hash(t, messages->transcript)) return TLS13_ECRYPTO;
            messages->transcript_n = H;
            memcpy(messages->verify, messages->buffer + p + 4, mlen);
            messages->verify_n = mlen;
        }
        if (msg == 0x14) {                  /* Finished */
            /* Проверяем ДО добавления в транскрипт: сервер считал его от хеша
             * предыдущих сообщений. */
            unsigned char hash[48], want[48];
            if (tr_hash(t, hash)) return TLS13_ECRYPTO;
            if (expand_label(md, sec->s_hs, H, "finished", NULL, 0, sec->fkey, H) != 0)
                return TLS13_ECRYPTO;
            if (sc_hmac(md, sec->fkey, H, hash, H, want) != 0) return TLS13_ECRYPTO;
            if (mlen != H || memcmp(messages->buffer + p + 4, want, H) != 0) return TLS13_EFINISHED;
            if (messages->phase != HS_EXPECT_FINISHED) {
                snprintf(messages->reason, messages->reason_capacity, "сервер не прислал %s",
                         messages->phase == HS_EXPECT_CERT ? "сертификат" : "подпись");
                return want_cert ? TLS13_ECERT : TLS13_EBADREC;
            }
            memcpy(messages->server_finished, want, H);
            messages->phase = HS_FINISHED;
            messages->finished = 1;
        }
        if (tr_add(t, messages->buffer + p, 4 + mlen)) return TLS13_ECRYPTO;
        p += 4 + mlen;
    }
    /* Разобранное выбрасываем, недоразобранное сдвигаем к началу. */
    if (p) {
        if (messages->have > p) memmove(messages->buffer, messages->buffer + p, messages->have - p);
        messages->have -= p;
    }
    return 0;
}

/* Socket-free final-flight construction. The transcript still ends with the
 * verified server Finished; no application-key ownership is transferred here. */
static int encode_client_finished(struct hs_secrets *sec, struct tls13 *t,
                                  unsigned char *out, size_t capacity, size_t *length) {
    size_t H = t->hash_n; enum sc_hash md = H == 48 ? SC_SHA384 : SC_SHA256;
    unsigned char hash[48], finished[48];
    *length = 0;
    if ((H != 32 && H != 48) || capacity < H + 32) return TLS13_ETOOBIG;
    int rc = TLS13_ECRYPTO;
    if (tr_hash(t, hash)) goto done;
    if (expand_label(md, sec->c_hs, H, "finished", NULL, 0, sec->cfkey, H) != 0 ||
        sc_hmac(md, sec->cfkey, H, hash, H, finished) != 0) goto done;
    static const unsigned char ccs[6] = {0x14,3,3,0,1,1};
    memcpy(out, ccs, sizeof(ccs)); unsigned char *record = out + sizeof(ccs);
    size_t plaintext = 4 + H + 1, total = plaintext + 16;
    record[0] = 0x17; record[1] = 3; record[2] = 3;
    record[3] = (unsigned char)(total >> 8); record[4] = (unsigned char)total;
    record[5] = 20; record[6] = 0; record[7] = 0; record[8] = (unsigned char)H;
    memcpy(record + 9, finished, H); record[9 + H] = 22;
    rc = aead_seal_once(&sec->c_hk, 0, record, 5, record + 5, plaintext, record + 5 + plaintext);
    if (rc) { steer_wipe(out, H + 32); rc = TLS13_ECRYPTO; }
    else *length = H + 32;
done:
    steer_wipe(hash, sizeof(hash)); steer_wipe(finished, sizeof(finished)); return rc;
}

/* Exclusive borrowed TLS ownership remains unchanged. This destroys transcript
 * contexts only after all derived material has been obtained, then activates
 * the ABI-preserving post-handshake overlay. READY publication is caller-owned. */
static int install_application_keys(struct hs_secrets *sec, struct tls13 *t,
                                     const struct hs_negotiated *negotiated) {
    enum sc_hash md = negotiated->md; size_t H = negotiated->hash_n;
    const unsigned char *empty_hash = negotiated->empty_hash;
    unsigned char zeros[48] = {0}, th2[48];
    /* Ключи трафика приложения — от master secret и полного транскрипта. */
    if (expand_label(md, sec->hs_secret, H, "derived", empty_hash, H, sec->derived, H) != 0)
        return TLS13_ECRYPTO;
    if (sc_hkdf_extract(md, sec->derived, H, zeros, H, sec->master) != 0) return TLS13_ECRYPTO;
    if (tr_hash(t, th2)) return TLS13_ECRYPTO;
    if (derive_secret(md, sec->master, "c ap traffic", th2, H, sec->c_ap) != 0) return TLS13_ECRYPTO;
    if (derive_secret(md, sec->master, "s ap traffic", th2, H, sec->s_ap) != 0) return TLS13_ECRYPTO;

    if (expand_label(md, sec->c_ap, H, "key", NULL, 0, t->wr.key, t->wr.key_n) != 0) return TLS13_ECRYPTO;
    if (expand_label(md, sec->c_ap, H, "iv", NULL, 0, t->wr.iv, 12) != 0) return TLS13_ECRYPTO;
    if (expand_label(md, sec->s_ap, H, "key", NULL, 0, t->rd.key, t->rd.key_n) != 0) return TLS13_ECRYPTO;
    if (expand_label(md, sec->s_ap, H, "iv", NULL, 0, t->rd.iv, 12) != 0) return TLS13_ECRYPTO;
    /* Keep directional secrets for post-handshake KeyUpdate; old generations
     * are erased on rotation, all secrets on close/failure. */
    if (tls13_keys_setup(&t->wr) != 0 || tls13_keys_setup(&t->rd) != 0) return TLS13_ECRYPTO;
    post_init(t, sec->c_ap, sec->s_ap);
    t->wr_seq = t->rd_seq = 0;
    return 0;
}

static int handshake_run(struct hs_secrets *sec, struct tls13 *t, int fd,
                     const unsigned char *client_hello, size_t hello_n,
                     const unsigned char *our_priv,
                     const struct tls13_auth *auth) {
    const char *host = auth ? auth->host : NULL;
    const unsigned char *rkey = auth ? auth->reality_key : NULL;
    memset(t, 0, sizeof(*t));
    t->fd = fd;
    struct tls13_offered offered;
    if (!client_hello || hello_n < 5 || client_hello[0] != 22 ||
        offer_u16(client_hello + 3) != hello_n - 5) return TLS13_EBADREC;
    const unsigned char *offer_hello = auth && auth->ech ? auth->ech->inner : client_hello + 5;
    size_t offer_n = auth && auth->ech ? auth->ech->inner_n : hello_n - 5;
    int offer_rc = parse_client_offer(offer_hello, offer_n, &offered);
    if (offer_rc) return offer_rc;

    if (tr_init(t)) return TLS13_ECRYPTO;
    /* В транскрипт идёт handshake-сообщение без заголовка записи. */
    if (tr_add(t, client_hello + 5, hello_n - 5)) return TLS13_ECRYPTO;

    unsigned char rec[TLS13_MAX_REC];
    unsigned char type;
    size_t n;

    /* ServerHello может быть разбит даже посреди четырёхбайтного заголовка.
     * После первого фрагмента таймаут уже относится к начатому рукопожатию. */
    int rc;
    n = 0;
    for (unsigned i = 0; ; i++) {
        if (i == 64) return TLS13_ETOOBIG;
        size_t part;
        rc = read_record_fd(fd, &type, rec + n, sizeof(rec) - n, &part);
        if (rc) return n && rc == TLS13_ETIMEOUT ? TLS13_EHS_TIMEOUT : rc;
        if (type == 0x15 && !n) return TLS13_ECLOSED;
        if (type != 0x16 || !part || rec[0] != 2) return TLS13_EBADREC;
        n += part;
        if (n < 4) continue;
        size_t body = ((size_t)rec[1] << 16) | offer_u16(rec + 2);
        if (body > sizeof(rec) - 4) return TLS13_ETOOBIG;
        if (n >= body + 4) break;  /* точную длину сверит validate_server_hello */
    }
    if (tr_add(t, rec, n)) return TLS13_ECRYPTO;

    struct hs_negotiated negotiated = {0};
    rc = negotiate_server_hello(sec, t, rec, n, our_priv, auth, &offered, &negotiated);
    if (rc) return rc;
    const unsigned char *sh_copy = negotiated.server_hello;
    size_t sh_copy_n = negotiated.server_hello_n;

    /* Дальше сервер шлёт зашифрованные сообщения. Читаем до Finished, попутно добавляя
     * их в транскрипт: Certificate и CertificateVerify нам не нужны по содержанию, но
     * нужны в хеше — иначе Finished не сойдётся. */
    uint64_t s_seq = 0;

    /* Сообщения рукопожатия собираются ЧЕРЕЗ ГРАНИЦЫ ЗАПИСЕЙ.
     *
     * Это не запас на будущее, а починка. Прежний разбор искал сообщения внутри одной
     * записи, и сообщение, продолжающееся в следующей, терялось молча: транскрипт расходился
     * с серверным, наш Finished не сходился, и сервер закрывал соединение. Снаружи это
     * выглядело как «узел перестал признавать клиент» — при верном аутентификаторе, что и
     * сбивало с толку сильнее всего.
     *
     * Наступает это на длинных цепочках сертификатов. Найдено на своём Reality-сервере
     * (sing-box с trace): маскировочный сайт отдавал Certificate в 8273 байта, и в трассировке
     * сервера было видно, что он признал нас — расшифровал версию, время и shortId, — а
     * рукопожатие всё равно не завершилось.
     *
     * Буфер один на поток: рукопожатия внутри потока идут по одному, а держать по 40 КБ на
     * каждое соединение значило бы 2,5 МБ там, где нужно 40 КБ. */
    static __thread unsigned char hsbuf[40960];

    /* Сообщения, нужные проверке подлинности. Копируются, а не запоминаются указателем:
     * hsbuf сдвигается по мере разбора, и к моменту проверки на прежнем месте лежало бы
     * начало следующего сообщения. Цепочка бывает и восьмикилобайтной (см. выше про
     * маскировочный сайт с Certificate в 8273 байта), поэтому буфер тех же размеров, что и
     * hsbuf, но выделяется ТОЛЬКО когда проверка включена: у Reality он был бы 40 КБ на
     * поток, которые никто не читает. */
    static __thread unsigned char certbuf[40960];
    struct hs_messages messages = {0};
    messages.offered = &offered;
    messages.buffer = hsbuf; messages.capacity = sizeof(hsbuf);
    messages.certificate = certbuf; messages.certificate_capacity = sizeof(certbuf);
    messages.reason = g_verify_reason; messages.reason_capacity = sizeof(g_verify_reason);
    g_verify_reason[0] = '\0';

    /* Проходов больше шестнадцати: одна запись — не одно сообщение, и длинная цепочка
     * сертификатов приезжает несколькими записями. */
    for (int guard = 0; guard < 64 && !messages.finished; guard++) {
        rc = read_record_fd(fd, &type, rec, sizeof(rec), &n);
        if (rc) return rc == TLS13_ETIMEOUT ? TLS13_EHS_TIMEOUT : rc;
        if (type == 0x14) {
            if (messages.have || n != 1 || rec[0] != 1) return TLS13_EBADREC;
            continue;
        }
        if (type != 0x17) return TLS13_EBADREC;

        unsigned char aad[5] = { 0x17, 0x03, 0x03,
                                 (unsigned char)(n >> 8), (unsigned char)n };
        rc = aead_open_once(&sec->s_hk, s_seq++, aad, 5, rec, n);
        if (rc) return rc;
        size_t pt = n - 16;
        /* Последний непустой байт — настоящий тип записи (RFC 8446 §5.4). */
        while (pt > 0 && rec[pt - 1] == 0) pt--;
        if (pt == 0) return TLS13_EBADREC;
        unsigned char inner = rec[--pt];
        if (inner != 0x16) return TLS13_EBADREC;
        if (pt > TLS13_MAX_PLAIN) return TLS13_ETOOBIG;

        rc = consume_handshake_messages(sec, t, &messages, auth, rec, pt);
        if (rc) return rc;
    }
    if (!messages.finished) return TLS13_EFINISHED;

    /* Проверка подлинности — ПОСЛЕ серверного Finished и ДО нашего.
     *
     * После: Finished доказывает, что транскрипт у нас с сервером один, а значит и та его
     * часть, которую подписал CertificateVerify, не подменена по дороге. Проверять подпись
     * над транскриптом, в котором мы ещё не уверены, значит проверять не то.
     *
     * До: свой Finished — это первое, что уходит на сервер под ключами сессии, и отправлять
     * его тому, кто подлинности не доказал, незачем. */
    /* Reality: доказательством служит поле подписи временного сертификата, и цепочка тут ни
     * при чём. Проверка стоит ДО ветки security=tls, а не вместо неё: настроек, где заданы
     * оба доказательства, не бывает, но порядок в коде должен быть определён однозначно. */
    if (rkey) {
        if (!messages.certificate_n) {
            snprintf(g_verify_reason, sizeof(g_verify_reason), "сервер не прислал сертификат");
            return TLS13_ECERT;
        }
        int rrc = cert_reality_check(messages.certificate, messages.certificate_n, rkey);
        if (rrc == 0 && auth->mldsa_pk)
            rrc = cert_reality_check_pq(messages.certificate, messages.certificate_n, rkey, auth->mldsa_pk,
                                        client_hello + 5, hello_n - 5, sh_copy, sh_copy_n);
        if (rrc == 0 && !messages.verify_n) {
            snprintf(g_verify_reason, sizeof(g_verify_reason), "сервер не прислал подпись");
            return TLS13_ECERT;
        }
        if (rrc == 0) rrc = cert_reality_verify(messages.certificate, messages.certificate_n,
            messages.verify, messages.verify_n, messages.transcript, messages.transcript_n);
        if (rrc != 0) {
            snprintf(g_verify_reason, sizeof(g_verify_reason), "%s", cert_verify_strerror(rrc));
            return TLS13_ECERT;
        }
    }

    if (host) {
        if (!messages.certificate_n || !messages.verify_n) {
            /* Рукопожатие сошлось, а доказательства не было. Так отвечает сервер, который
             * ждал сертификат ОТ НАС (client auth) или возобновил сессию — ни того, ни
             * другого мы не умеем и не просили. Причина названа отдельно: «сертификата не
             * прислали» и «сертификат не сошёлся» — не одно и то же. */
            snprintf(g_verify_reason, sizeof(g_verify_reason),
                     "сервер не прислал %s", messages.certificate_n ? "подпись" : "сертификат");
            return TLS13_ECERT;
        }
        int vrc = cert_verify_server_ex(messages.certificate, messages.certificate_n, messages.verify, messages.verify_n,
                                        messages.transcript, messages.transcript_n, host, auth->roots, auth->policy);
        if (vrc != 0) {
            snprintf(g_verify_reason, sizeof(g_verify_reason), "%s",
                     cert_verify_strerror(vrc));
            return TLS13_ECERT;
        }
    }

    /* Preserve the single CCS+Finished flight and the legacy write-before-key
     * publication order. Incremental callers can retain the same encoded flight
     * across arbitrary lower-write backpressure without re-encryption. */
    unsigned char final_flight[80]; size_t final_length = 0;
    rc = encode_client_finished(sec, t, final_flight, sizeof(final_flight), &final_length);
    if (rc) return rc;
    rc = write_all_fd(fd, final_flight, final_length);
    steer_wipe(final_flight, sizeof(final_flight));
    if (rc) return rc;
    rc = install_application_keys(sec, t, &negotiated);
    if (rc) return rc;
    t->ready = 1;
    return 0;
}


/* Обёртка: все выходы handshake_run проходят здесь, поэтому стирание одно. На ошибке стираются и ключи
 * трафика в t (могли быть выведены до отказа): вызывающий вызовет tls13_free, но ключи в массивах он
 * не обнуляет за рамками нашей зачистки, а рукопожатие, не доведённое до ready, их не использует. */
static int handshake(struct tls13 *t, int fd,
                     const unsigned char *client_hello, size_t hello_n,
                     const unsigned char *our_priv,
                     const struct tls13_auth *auth) {
    struct hs_secrets sec;
    memset(&sec, 0, sizeof(sec));
    int rc = handshake_run(&sec, t, fd, client_hello, hello_n, our_priv, auth);
    steer_wipe(&sec, sizeof(sec));
    if (rc != 0) {
        tls13_free(t);
    }
    return rc;
}

int tls13_handshake(struct tls13 *t, int fd,
                    const unsigned char *client_hello, size_t hello_n,
                    const unsigned char *our_priv) {
    return handshake(t, fd, client_hello, hello_n, our_priv, NULL);
}

int tls13_handshake_auth(struct tls13 *t, int fd,
                         const unsigned char *client_hello, size_t hello_n,
                         const unsigned char *our_priv,
                         const struct tls13_auth *auth) {
    /* Пустое имя при заданной проверке по сертификату — это НЕ «проверять нечем», это ошибка
     * вызывающего: проверка без имени пропустила бы любой действительный сертификат на
     * свете, то есть выглядела бы работой, ничего не проверяя. */
    if (auth && auth->host && !auth->host[0]) return TLS13_ECERT;
    return handshake(t, fd, client_hello, hello_n, our_priv, auth);
}

int tls13_has_record(const struct tls13 *t) {
    size_t have = t->rbuf_n - t->rbuf_off;
    if (have < 5) return 0;
    const unsigned char *h = t->rbuf + t->rbuf_off;
    size_t len = ((size_t)h[3] << 8) | h[4];
    /* Заведомо неверный заголовок можно разобрать без следующего события сокета. */
    return len > TLS13_MAX_REC || have >= 5 + len;
}

size_t tls13_buffered(const struct tls13 *t) {
    return t->rbuf_n - t->rbuf_off;
}

size_t tls13_take_pending(struct tls13 *t, unsigned char *out, size_t cap) {
    size_t have = t->rbuf_n - t->rbuf_off;
    if (!have) return 0;
    if (have > cap) have = cap;
    memcpy(out, t->rbuf + t->rbuf_off, have);
    t->rbuf_off += have;
    return have;
}

/* ---- обмен данными --------------------------------------------------------- */

static int traffic_update(struct tls13 *t, int writing) {
    struct tls13_keys *keys = writing ? &t->wr : &t->rd;
    unsigned char *secret = writing ? t->post.app_wr_secret : t->post.app_rd_secret;
    unsigned char next[48] = {0}, key[32] = {0}, iv[12] = {0};
    enum sc_hash hash = t->hash_n == 48 ? SC_SHA384 : SC_SHA256;
    int result = TLS13_ECRYPTO;
    if (!post_active(t) || (t->hash_n != 32 && t->hash_n != 48) || (keys->key_n != 16 && keys->key_n != 32)) return TLS13_ESTATE;
    if (expand_label(hash, secret, t->hash_n, "traffic upd", NULL, 0, next, t->hash_n) ||
        expand_label(hash, next, t->hash_n, "key", NULL, 0, key, keys->key_n) ||
        expand_label(hash, next, t->hash_n, "iv", NULL, 0, iv, sizeof(iv))) goto done;
    /* Never copy an initialized AEAD context. Derive first, then rebuild this
     * direction in place; a setup failure is terminal. */
    tls13_keys_free(keys);
    steer_wipe(secret, 48); memcpy(secret, next, t->hash_n);
    steer_wipe(keys->key, sizeof(keys->key)); memcpy(keys->key, key, keys->key_n);
    memcpy(keys->iv, iv, sizeof(iv));
    if (tls13_keys_setup(keys)) goto done;
    if (writing) t->wr_seq = 0; else t->rd_seq = 0;
    result = 0;
done:
    steer_wipe(next, sizeof(next)); steer_wipe(key, sizeof(key)); steer_wipe(iv, sizeof(iv));
    return result;
}
static int post_failure(struct tls13 *t, int error) {
    tls13_free(t); t->post.phase = TLS13_POST_PHASE; t->post.error = error; return error;
}
#ifdef STEER_TLS13_TEST
/* Test-only entry into the post-Finished phase; never exported by production. */
void tls13_test_post_init(struct tls13 *t, const unsigned char *client, const unsigned char *server) {
    post_init(t, client, server);
}
int tls13_test_traffic_update(struct tls13 *t, int writing) { return traffic_update(t, writing); }
#endif
/* Encodes one complete immutable application-epoch record, no IO/queues. */
static int encode_cipher_record(struct tls13 *t, unsigned char type,
                                 const unsigned char *data, size_t n,
                                 unsigned char *record, size_t capacity, size_t *length) {
    *length = 0;
    if (n > TLS13_MAX_PLAIN || capacity < n + 22) return TLS13_ETOOBIG;
    if (t->wr_seq == UINT64_MAX) return post_failure(t, TLS13_ESTATE);
    record[0] = 23; record[1] = 3; record[2] = 3;
    size_t total = n + 17; record[3] = (unsigned char)(total >> 8); record[4] = (unsigned char)total;
    if (n) memcpy(record + 5, data, n);
    record[5 + n] = type;
    if (tls13_aead_seal(&t->wr, t->wr_seq, record, 5, record + 5, n + 1, record + 6 + n))
        return post_failure(t, TLS13_ECRYPTO);
    t->wr_seq++; *length = n + 22; return 0;
}
static int encode_key_update_reply(struct tls13 *t, unsigned char *record,
                                    size_t capacity, size_t *length) {
    *length = 0;
    if (!post_active(t) || !t->post.key_update_pending) return 0;
    if (t->post.write_closed) { t->post.key_update_pending = 0; return 0; }
    static const unsigned char update[5] = {24,0,0,1,0};
    int rc = encode_cipher_record(t, 22, update, sizeof(update), record, capacity, length);
    if (rc) return rc;
    /* Caller now owns the ENTIRE old-key ciphertext. No later record may be
     * queued before these bytes; only subsequent records use the new key. */
    if (traffic_update(t, 1)) return post_failure(t, TLS13_ECRYPTO);
    t->post.key_update_pending = 0; return 0;
}
static int encode_close_notify(struct tls13 *t, unsigned char *record,
                                size_t capacity, size_t *length) {
    *length = 0;
    if (t->post.write_closed) return 0;
    static const unsigned char alert[2] = {1,0};
    int rc = encode_cipher_record(t, 21, alert, sizeof(alert), record, capacity, length);
    if (!rc) t->post.write_closed = 1;
    return rc;
}
static int key_update_reply(struct tls13 *t) {
    unsigned char record[27]; size_t length = 0;
    int rc = encode_key_update_reply(t, record, sizeof(record), &length);
    if (rc) return rc;
    if (length && outq_send(t->fd, &t->oq, record, length)) return post_failure(t, TLS13_EIO);
    return 0;
}
int tls13_flush(struct tls13 *t) {
    int rc;
    if (post_active(t) && t->post.error) return t->post.error;
    rc = outq_flush(t->fd, &t->oq);
    if (rc) return rc < 0 ? post_failure(t, TLS13_EIO) : rc;
    if (post_active(t) && t->post.key_update_pending) {
        rc = key_update_reply(t);
        if (rc) return rc;
        rc = outq_flush(t->fd, &t->oq);
        if (rc < 0) return post_failure(t, TLS13_EIO);
    }
    return rc;
}
int tls13_shutdown_write(struct tls13 *t) {
    if(!post_active(t))return 2;
    if(t->post.error)return t->post.error;
    if(!t->ready)return TLS13_ESTATE;
    if(t->post.write_closed==2)return 0;
    if(!t->post.write_closed) {
        int rc=key_update_reply(t);if(rc)return rc;
        unsigned char record[24]; size_t length = 0;
        rc = encode_close_notify(t, record, sizeof(record), &length); if (rc) return rc;
        if(outq_send(t->fd,&t->oq,record,length))return post_failure(t,TLS13_EIO);
    }
    int rc=tls13_flush(t);if(rc)return rc;
    do {rc=shutdown(t->fd,SHUT_WR);} while(rc<0 && errno==EINTR);
    if(rc<0)return post_failure(t,TLS13_EIO);
    t->post.write_closed=2;return 0;
}
static int parse_post_handshake(struct tls13 *t, const unsigned char *data, size_t length) {
    size_t offset = 0;
    if (!post_active(t)) return post_failure(t, TLS13_ESTATE);
    if (!length) return post_failure(t, TLS13_EBADREC);
    while (offset < length) {
        if (!t->post.left) {
            while (t->post.header_n < 4 && offset < length) t->post.header[t->post.header_n++] = data[offset++];
            if (t->post.header_n < 4) break;
            t->post.type = t->post.header[0];
            t->post.left = ((uint32_t)t->post.header[1] << 16) | ((uint32_t)t->post.header[2] << 8) | t->post.header[3];
            t->post.header_n = 0;
            if ((t->post.type == 24 && t->post.left != 1) ||
                (t->post.type == 4 && (t->post.left < 14 || t->post.left > 131338u)) ||
                (t->post.type != 4 && t->post.type != 24)) return post_failure(t, TLS13_EBADREC);
        }
        if (t->post.type == 24 && offset < length) {
            unsigned request = data[offset++];
            /* Key changes must end at a record boundary, including when its
             * header/body was fragmented across preceding Handshake records. */
            if (request > 1 || offset != length) return post_failure(t, TLS13_EBADREC);
            t->post.left = 0;
            if (traffic_update(t, 0)) return post_failure(t, TLS13_ECRYPTO);
            if (request && !t->post.write_closed) t->post.key_update_pending = 1;
        } else {
            size_t take = length - offset;
            if (take > t->post.left) take = t->post.left;
            offset += take; t->post.left -= (uint32_t)take;
        }
    }
    return 0;
}
static int post_handshake(struct tls13 *t, const unsigned char *data, size_t length) {
    int rc = parse_post_handshake(t, data, length);
    if (rc) return rc;
    /* Legacy IO adapter only. The pure parser never writes or allocates. */
    if (t->post.key_update_pending && !outq_pending(&t->oq)) return key_update_reply(t);
    return 0;
}

int tls13_write(struct tls13 *t, const unsigned char *data, size_t n) {
    int control;
    if (post_active(t) && t->post.error) return t->post.error;
    if (!t->ready) return TLS13_ESTATE;
    if (post_active(t) && t->post.write_closed) return TLS13_ESTATE;
    control = key_update_reply(t);
    if (control) return control;
    if (!t->live && outq_pending(&t->oq)) {
        control = write_all_fd(t->fd, t->oq.p + t->oq.off, outq_pending(&t->oq));
        if (control) return post_failure(t, control);
        outq_free(&t->oq);
    }
    while (n) {
        size_t chunk = n > TLS13_MAX_PLAIN ? TLS13_MAX_PLAIN : n;
        unsigned char out[TLS13_MAX_REC + 5];
        size_t want = 0;
        int rc = encode_cipher_record(t, 23, data, chunk, out, sizeof(out), &want);
        if (rc) return rc;
        if (t->live) {
            /* Живая связь: сокет не ждём (outq_send), непринятое — в очередь (I-534). */
            if (outq_send(t->fd, &t->oq, out, want) != 0) return post_failure(t, TLS13_EIO);
            data += chunk;
            n -= chunk;
            continue;
        }
        rc = write_all_fd(t->fd, out, want);
        if (rc) return post_failure(t, rc);
        data += chunk;
        n -= chunk;
    }
    return 0;
}

/* Прочитать РОВНО ОДНУ запись. Данных в ней может не оказаться — тогда ноль байт с
 * кодом 0, и это успех, а не отказ.
 *
 * «Ровно одну» здесь дороже, чем выглядит. Прежняя версия крутила цикл, пока не получит
 * данные, и на записи без данных немедленно бралась читать следующую. А записей без
 * данных в этом потоке хватает: ChangeCipherSpec, NewSessionTicket и пустые записи,
 * которыми пользуется Vision. Второе чтение упиралось в SO_RCVTIMEO, через восемь секунд
 * возвращало EAGAIN — и вызывающий получал ошибку ввода-вывода на полностью исправном
 * соединении.
 *
 * Наблюдалось как «выгрузка встаёт на 130–260 КБ и обрывается»: пустая запись приезжала
 * посреди передачи, соединение умирало, и место обрыва каждый раз было другим. На коротких
 * ответах не проявлялось никогда, потому что пустая запись просто не успевала прийти.
 *
 * Ждать, пока сокет станет читаемым, — дело вызывающего: у него есть poll, у нас его нет
 * и быть не должно. */
/* Общее тело обоих чтений: разобрать одну запись и оставить открытый текст ТАМ, ГДЕ ОН
 * ЛЕЖИТ — в буфере соединения. Копию делает только tls13_read, и только потому, что его
 * вызывающему нужен свой буфер. */

/* Socket-free application-epoch record consumer. Input is mutable ciphertext;
 * authenticated plaintext remains borrowed in that same caller-owned buffer. */
static int decode_cipher_record(struct tls13 *t, unsigned char type,
                                 unsigned char *rec, size_t n,
                                 const unsigned char **body, size_t *body_n, int legacy_io) {
    *body = NULL; *body_n = 0; int rc;
    if (!rec || n > TLS13_MAX_REC) return post_failure(t, TLS13_EBADREC);
    if (type == 0x14) {
        if (n != 1 || rec[0] != 1) return post_failure(t, TLS13_EBADREC);
        if (post_active(t) && (t->post.header_n || t->post.left)) return post_failure(t, TLS13_EBADREC);
        return 0; /* compatibility CCS cannot interleave a fragmented message */
    }
    if (type != 0x17 || n < 17) return post_failure(t, TLS13_EBADREC);

    unsigned char aad[5] = { 0x17, 0x03, 0x03,
                             (unsigned char)(n >> 8), (unsigned char)n };
    if (t->rd_seq == UINT64_MAX) return post_failure(t, TLS13_ESTATE);
    rc = tls13_aead_open(&t->rd, t->rd_seq++, aad, 5, rec, n);
    if (rc) return post_failure(t, rc);
    size_t pt = n - 16;
    while (pt > 0 && rec[pt - 1] == 0) pt--;
    if (pt == 0) return post_failure(t, TLS13_EBADREC);
    unsigned char inner = rec[--pt];

    if (pt > TLS13_MAX_PLAIN) return post_failure(t, TLS13_ETOOBIG);
    if (inner == 0x16) return legacy_io ? post_handshake(t, rec, pt) : parse_post_handshake(t, rec, pt);
    if (post_active(t) && (t->post.header_n || t->post.left)) return post_failure(t, TLS13_EBADREC);
    if (inner == 0x15) {
        if(pt!=2 || (rec[0]!=1 && rec[0]!=2) || rec[1]!=0)return post_failure(t,TLS13_EBADREC);
        if(post_active(t))t->post.read_closed=1;
        return TLS13_ECLOSED;
    }
    if (inner != 0x17) return post_failure(t, TLS13_EBADREC);
    if (pt == 0) return 0;                     /* пустая запись — законная набивка Vision */

    *body = rec;
    *body_n = pt;
    return 0;
}

#ifdef STEER_TLS13_TEST
int tls13_test_decode_bounds(struct tls13 *t, unsigned char *record, size_t length) {
    const unsigned char *body; size_t body_length;
    return decode_cipher_record(t, 23, record, length, &body, &body_length, 0);
}
#endif

static int read_one(struct tls13 *t, const unsigned char **body, size_t *body_n) {
    *body = NULL;
    *body_n = 0;
    if (post_active(t) && t->post.error) return t->post.error;
    if (post_active(t) && t->post.read_closed) return TLS13_ECLOSED;
    if (!t->ready) return TLS13_ESTATE;

    /* Запись расшифровывается НА МЕСТЕ в буфере соединения: копировать её ещё раз значило
     * бы гонять по памяти лишние 16 КБ на каждую запись. */
    unsigned char *rec = NULL;
    unsigned char type;
    size_t n = 0;
    int rc = read_record(t, &type, &rec, &n);
    /* Записи целиком нет — это «пока нечего», а не сбой: вызывающий просто придёт снова. */
    if (rc == TLS13_EAGAIN) return 0;
    if (rc) {
        if (rc == TLS13_ECLOSED && post_active(t) && (t->post.header_n || t->post.left)) return post_failure(t, TLS13_EBADREC);
        if (post_active(t)) return post_failure(t, rc == TLS13_ECLOSED ? TLS13_EIO : rc); /* TLS truncation */
        return rc;
    }
    return decode_cipher_record(t, type, rec, n, body, body_n, 1);
}

int tls13_read(struct tls13 *t, unsigned char *out, size_t cap, size_t *got) {
    const unsigned char *body = NULL;
    size_t n = 0;
    int rc = read_one(t, &body, &n);
    *got = 0;
    if (rc || !n) return rc;
    if (n > cap) return TLS13_ETOOBIG;
    memcpy(out, body, n);
    *got = n;
    return 0;
}

int tls13_read_ref(struct tls13 *t, const unsigned char **body, size_t *body_n) {
    return read_one(t, body, body_n);
}


static int write_all_fd(int fd, const unsigned char *p, size_t n) {
    size_t sent = 0;
    while (sent < n) {
        ssize_t w = send(fd, p + sent, n - sent, MSG_NOSIGNAL);
        if (w <= 0) { if (w < 0 && errno == EINTR) continue; return TLS13_EIO; }
        sent += (size_t)w;
    }
    return 0;
}
