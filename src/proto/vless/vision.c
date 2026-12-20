/* XTLS-Vision: обёртка потока VLESS в кадры с набивкой.
 *
 * Зачем это существует. Обычный VLESS внутри TLS даёт узнаваемую картину: сразу за
 * рукопожатием идёт запись ровно в размер заголовка VLESS, потом сразу данные. Наблюдатель
 * видит характерную последовательность длин записей, по которой соединение отличимо от
 * настоящего HTTPS даже без расшифровки. Vision это ломает: каждый кадр несёт случайную
 * набивку, поэтому длины записей перестают быть предсказуемыми.
 *
 * Формат кадра (из XtlsPadding в proxy/proxy.go Xray):
 *
 *   [UUID 16 байт]  — ТОЛЬКО в самом первом кадре, дальше не повторяется
 *   команда   1 байт  0=continue, 1=end, 2=direct
 *   длина     2 байта  сколько полезных данных
 *   набивка   2 байта  сколько случайных байт после данных
 *   данные    N
 *   набивка   M случайных байт
 *
 * Команда `end` говорит серверу, что набивка на этом закончилась и дальше идёт чистый
 * поток. `direct` — переход в режим прямого копирования: дальше поток идёт в сокет без нашего TLS.
 *
 * Поток TCP (vision_wrap_stream) — как у клиента Xray: набивка (continue) на каждой записи, пока в
 * выгрузке не появится внутренняя запись данных TLS; с ней — direct, если внутри TLS 1.3, иначе end.
 * Прежде end уходил на первом же кадре: длины внутреннего рукопожатия TLS были видны снаружи, а
 * выгрузка шифровалась дважды (0,86 против 0,62 с процессора на ГиБ у Xray, стенд
 * compare/bench/stand-vision.sh). XUDP (vision_wrap) — по-прежнему end на первом кадре.
 */
#define _GNU_SOURCE
#include <string.h>
#include <sys/random.h>
#include <errno.h>

#include "vision.h"

/* Границы длины набивки — те же, что в Xray (там они зовутся testseed). Взяты числами, а
 * не выведены: они подобраны так, чтобы распределение длин записей походило на HTTPS, и
 * менять их «на свой вкус» значит ослаблять маскировку, ради которой всё это и написано. */
#define PAD_SHORT_THRESHOLD 900
#define PAD_LONG_RANGE      500
#define PAD_LONG_BASE       900
#define PAD_SHORT_RANGE     256

static int rnd_bytes(unsigned char *b, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = getrandom(b + got, n - got, 0);
        if (r < 0) { if (errno == EINTR) continue; return -1; }
        got += (size_t)r;
    }
    return 0;
}

static unsigned rnd_below(unsigned limit) {
    if (limit == 0) return 0;
    unsigned char b[2];
    if (rnd_bytes(b, 2) != 0) return limit / 2;
    return (((unsigned)b[0] << 8) | b[1]) % limit;
}

void vision_init(struct vision *v, const unsigned char uuid[16]) {
    memset(v, 0, sizeof(*v));
    memcpy(v->uuid, uuid, 16);
    v->need_uuid = 1;
    v->filter_left = 8;
}

/* XtlsFilterTls из proxy.go Xray, по одному пакету. */
void vision_filter(struct vision *v, const unsigned char *b, size_t n) {
    if (v->filter_left <= 0) return;
    v->filter_left--;
    if (n >= 6) {
        if (b[0] == 0x16 && b[1] == 0x03 && b[2] == 0x03 && b[5] == 0x02) {
            v->sh_left = (long)(((size_t)b[3] << 8) | b[4]) + 5;
            v->tls12plus = 1;
            v->is_tls = 1;
        } else if (b[0] == 0x16 && b[1] == 0x03 && b[5] == 0x01) {
            v->is_tls = 1;
        }
    }
    if (v->sh_left > 0) {
        size_t end = (size_t)v->sh_left < n ? (size_t)v->sh_left : n;
        v->sh_left -= (long)n;
        static const unsigned char tls13[6] = {0x00, 0x2b, 0x00, 0x02, 0x03, 0x04};
        int found = 0;
        for (size_t i = 0; i + sizeof tls13 <= end; i++)
            if (!memcmp(b + i, tls13, sizeof tls13)) { found = 1; break; }
        if (found) {
            /* Набор шифров ServerHello: за случайным числом (6+32) и идентификатором сессии. */
            unsigned cs = 0;
            if (n >= 44 && (size_t)44 + b[43] + 2 <= n) cs = ((unsigned)b[44 + b[43]] << 8) | b[45 + b[43]];
            if (cs != 0x1305) v->enable_xtls = 1;
            v->filter_left = 0;
        } else if (v->sh_left <= 0) {
            v->filter_left = 0;         /* TLS 1.2: direct нельзя */
        }
    }
}

/* Записи TLS в буфере целые (IsCompleteRecord Xray): direct ставится только на границе записей. */
static int complete_records(const unsigned char *b, size_t n) {
    size_t i = 0;
    while (i < n) {
        if (n - i < 5 || b[i + 1] != 0x03) return 0;
        size_t len = ((size_t)b[i + 3] << 8) | b[i + 4];
        if (len > 16384 + 256 || n - i - 5 < len) return 0;
        i += 5 + len;
    }
    return 1;
}

/* Обернуть данные в кадр. Возвращает длину кадра или 0, если не влез в буфер.
 *
 * После кадра с командой end обёртки больше НЕ БЫВАЕТ: сервер, получив end, перестаёт
 * ждать заголовки и читает поток как есть. Продолжать оборачивать — значит вписывать пять
 * байт заголовка внутрь данных, и сервер отдаст их дальше как часть запроса. На одном
 * коротком запросе это незаметно, потому что кадр всего один; ломается всё, что длиннее
 * одной посылки, и выглядит как «выгрузка портится». */
size_t vision_wrap(struct vision *v, const unsigned char *data, size_t n,
                   unsigned char *out, size_t cap) {
    if (v->sent_end) {
        if (n > cap) return 0;
        memcpy(out, data, n);
        return n;
    }
    /* В заголовке длина двухбайтовая. Проверяем до сложения и смены состояния. */
    if (n > UINT16_MAX) return 0;
    /* Длинная набивка — пока прячем заголовок VLESS, то есть на первых кадрах и на
     * коротких данных. Дальше короткая: длинная на каждом кадре съедала бы полосу. */
    unsigned pad;
    if (n < PAD_SHORT_THRESHOLD && v->need_uuid) {
        unsigned r = rnd_below(PAD_LONG_RANGE);
        pad = r + PAD_LONG_BASE > n ? (unsigned)(r + PAD_LONG_BASE - n) : 0;
    } else {
        pad = rnd_below(PAD_SHORT_RANGE);
    }

    size_t head = (v->need_uuid ? 16u : 0u) + 5u;
    if (head + n + pad > cap) {
        /* Урезаем набивку, а не данные: потерянные данные это потеря потока, а меньшая
         * набивка — только чуть более узнаваемая длина записи. */
        if (head + n > cap) return 0;
        pad = (unsigned)(cap - head - n);
    }

    size_t i = 0;
    if (v->need_uuid) {
        memcpy(out, v->uuid, 16);
        i = 16;
    }
    /* Команда end сразу: набивка скрыла заголовок, дальше она не нужна. */
    out[i++] = VISION_CMD_END;
    out[i++] = (unsigned char)(n >> 8);
    out[i++] = (unsigned char)n;
    out[i++] = (unsigned char)(pad >> 8);
    out[i++] = (unsigned char)pad;
    if (n) { memcpy(out + i, data, n); i += n; }
    if (pad) {
        if (rnd_bytes(out + i, pad) != 0) return 0;
        i += pad;
    }
    v->need_uuid = 0;
    v->sent_frames++;
    v->sent_end = 1;
    return i;
}

/* Один кадр с заданной командой и набивкой (XtlsPadding Xray). long_pad — длинная набивка до 900–1400
 * байт для коротких данных, иначе до 256. */
static size_t frame_out(struct vision *v, const unsigned char *data, size_t n, unsigned char cmd,
                        int long_pad, unsigned char *out, size_t cap) {
    unsigned pad = n < PAD_SHORT_THRESHOLD && long_pad
        ? (unsigned)(rnd_below(PAD_LONG_RANGE) + PAD_LONG_BASE - n) : rnd_below(PAD_SHORT_RANGE);
    size_t head = (v->need_uuid ? 16u : 0u) + 5u;
    /* Кадр не больше буфера Xray (8192): сервер его читает своим буфером. */
    if (head + n + pad > 8192) pad = 8192 > head + n ? (unsigned)(8192 - head - n) : 0;
    if (head + n + pad > cap) {
        if (head + n > cap) return 0;
        pad = (unsigned)(cap - head - n);
    }
    size_t i = 0;
    if (v->need_uuid) { memcpy(out, v->uuid, 16); i = 16; }
    out[i++] = cmd;
    out[i++] = (unsigned char)(n >> 8);
    out[i++] = (unsigned char)n;
    out[i++] = (unsigned char)(pad >> 8);
    out[i++] = (unsigned char)pad;
    if (n) { memcpy(out + i, data, n); i += n; }
    if (pad) {
        if (rnd_bytes(out + i, pad) != 0) return 0;
        i += pad;
    }
    v->need_uuid = 0;
    v->sent_frames++;
    return i;
}

#define VISION_CHUNK (8192 - 21)

size_t vision_wrap_stream(struct vision *v, const unsigned char *data, size_t n,
                          unsigned char *out, size_t cap, int can_direct) {
    if (v->sent_end) {
        if (n > cap) return 0;
        memcpy(out, data, n);
        return n;
    }
    if (v->filter_left > 0) vision_filter(v, data, n);
    int long_pad = v->is_tls;
    size_t o = 0, off = 0;
    /* Запись внутреннего TLS с данными: на ней набивка кончается. */
    if (v->is_tls && n >= 6 && data[0] == 0x17 && data[1] == 0x03 && data[2] == 0x03 &&
        complete_records(data, n)) {
        unsigned char cmd = v->enable_xtls && can_direct ? VISION_CMD_DIRECT : VISION_CMD_END;
        while (off < n) {
            size_t k = n - off > VISION_CHUNK ? VISION_CHUNK : n - off;
            int last = off + k == n;
            size_t f = frame_out(v, data + off, k, last ? cmd : VISION_CMD_CONTINUE, 1, out + o, cap - o);
            if (!f) return 0;
            o += f;
            off += k;
        }
        v->sent_end = 1;
        v->sent_direct = cmd == VISION_CMD_DIRECT;
        return o;
    }
    /* Не TLS (или TLS старше 1.2): набивку кончаем на предпоследнем пакете фильтра, как Xray. */
    unsigned char cmd = !v->tls12plus && v->filter_left <= 1 ? VISION_CMD_END : VISION_CMD_CONTINUE;
    do {
        size_t k = n - off > VISION_CHUNK ? VISION_CHUNK : n - off;
        if (cmd == VISION_CMD_END) k = n - off;         /* после end — поток как есть */
        if (k > 0xFFFF) k = 0xFFFF;
        size_t f = frame_out(v, data + off, k, cmd, long_pad, out + o, cap - o);
        if (!f) return 0;
        o += f;
        off += k;
        if (cmd == VISION_CMD_END) {
            v->sent_end = 1;
            if (off < n) {
                if (cap - o < n - off) return 0;
                memcpy(out + o, data + off, n - off);
                o += n - off;
                off = n;
            }
        }
    } while (off < n);
    return o;
}

/* Развернуть кадр из входящего потока.
 *
 * Сервер отвечает такими же кадрами, пока не пришлёт `end`; после него поток чистый.
 * Состояние держится в структуре, потому что кадр может прийти не целиком за одно чтение —
 * TLS-запись и кадр Vision это разные границы, и совпадать они не обязаны. */
static void frame_complete(struct vision *v) {
    if (v->rx_end_after && !v->rx_data_left && !v->rx_pad_left) {
        v->recv_done = 1;
        if (v->rx_end_after == VISION_CMD_DIRECT) v->recv_direct = 1;
    }
}

int vision_unwrap(struct vision *v, const unsigned char *in, size_t n,
                  size_t *consumed, const unsigned char **payload, size_t *payload_n) {
    *consumed = 0;
    *payload = NULL;
    *payload_n = 0;
    if (!n) return 0;

    /* После end сервер шлёт данные без обёртки — отдаём как есть. */
    if (v->recv_done) {
        *consumed = n;
        *payload = in;
        *payload_n = n;
        return 0;
    }

    /* Первый кадр ОТ СЕРВЕРА тоже начинается с UUID — точно так же, как наш к нему.
     * Симметрия протокола: UUID здесь служит признаком начала обёрнутого потока, и
     * сервер им пользуется в обе стороны.
     *
     * Первая версия ждала сразу команду и получала первый байт UUID (0x96) как её
     * значение: команда выходила недопустимой, unwrap возвращал EPROTO, и ответ
     * терялся целиком. Проявлялось как «сервер не отвечает», хотя данные приходили. */
    if (!v->recv_uuid_seen) {
        /* Копим начало потока по байтам, как и заголовок кадра ниже. VISION_EAGAIN отсюда
         * больше не возвращается: нехватка данных — это не ошибка, а обычное состояние. */
        while (v->rx_pre_n < sizeof(v->rx_pre) && *consumed < n)
            v->rx_pre[v->rx_pre_n++] = in[(*consumed)++];
        /* Расхождение с UUID видно, как только пришёл первый чужой байт: ждать 21 байт ради этого
         * нельзя. Открытый ответ короче 21 байта (серверу нечего больше сказать) иначе лежал бы в
         * накопителе, пока не придёт следующий, — то есть вечно, и клиент не получал ни байта (I-543). */
        size_t cmpn = v->rx_pre_n < 16 ? v->rx_pre_n : 16;
        if (memcmp(v->rx_pre, v->uuid, cmpn) == 0 && v->rx_pre_n < sizeof(v->rx_pre))
            return 0;                                    /* пока совпадает — дочитаем в следующий раз */

        if (memcmp(v->rx_pre, v->uuid, cmpn) != 0) {
            /* UUID не наш — значит обёртки нет вовсе, поток идёт открытым. Это законно:
             * сервер оборачивает не всегда. Накопленное отдаётся из СВОЕГО буфера: с
             * входным оно уже не соседствует, поэтому одним куском его не вернуть. Остаток
             * этой записи вызывающий принесёт следующим витком, там сработает recv_done. */
            v->recv_done = 1;
            *payload = v->rx_pre;
            *payload_n = v->rx_pre_n;
            return 0;
        }
        v->recv_uuid_seen = 1;
        /* Пять байт за UUID — это уже заголовок первого кадра. Кладём их туда, где
         * заголовок и разбирается, чтобы ниже не было второго пути для того же. */
        memcpy(v->rx_hdr, v->rx_pre + 16, 5);
        v->rx_hdr_n = 5;
        in += *consumed;
        n -= *consumed;
    }

    /* Дальше — потоком. Кадр не обязан приехать целиком: его длина описывает данные,
     * которых может быть больше, чем несёт одна запись TLS, и это обычное дело на любой
     * передаче крупнее ответа в пару килобайт.
     *
     * Прежняя версия требовала кадр целиком и при нехватке ВЫБРАСЫВАЛА остаток. Хуже
     * того, выбрасывала не только его: потеряв начало, разбор терял и синхронизацию, и
     * дальше каждый кусок выглядел испорченным. Симптом — «скачивание отдаёт ноль байт»,
     * причём короткие ответы при этом работали, потому что укладывались в одну запись. */
    size_t i = 0;

    /* Остаток данных текущего кадра. */
    if (v->rx_data_left) {
        size_t take = v->rx_data_left < n - i ? v->rx_data_left : n - i;
        *payload = in + i;
        *payload_n = take;
        v->rx_data_left -= (uint32_t)take;
        i += take;
        *consumed += i;
        frame_complete(v);
        return 0;
    }

    /* Остаток набивки: молча проглатывается, полезного в ней нет. */
    if (v->rx_pad_left) {
        size_t take = v->rx_pad_left < n - i ? v->rx_pad_left : n - i;
        v->rx_pad_left -= (uint32_t)take;
        i += take;
        *consumed += i;
        frame_complete(v);
        return 0;
    }

    /* Заголовок следующего кадра — тоже по байтам: он может разорваться границей записи. */
    while (v->rx_hdr_n < 5 && i < n) v->rx_hdr[v->rx_hdr_n++] = in[i++];
    *consumed += i;
    if (v->rx_hdr_n < 5) return 0;              /* дочитаем в следующий раз */

    unsigned char cmd = v->rx_hdr[0];
    if (cmd > VISION_CMD_DIRECT) return VISION_EPROTO;
    v->rx_data_left = ((uint32_t)v->rx_hdr[1] << 8) | v->rx_hdr[2];
    v->rx_pad_left = ((uint32_t)v->rx_hdr[3] << 8) | v->rx_hdr[4];
    v->rx_end_after = cmd;
    /* direct — не «end с другим номером». Сервер сообщает, что дальше пишет в сокет поток
     * целевого соединения БЕЗ своего TLS, и читать его надо в обход расшифровки. Считать
     * это концом набивки и продолжать разбирать записи — значит принимать чужие записи за
     * свои: длины выходят бессмысленные, AEAD не сходится, и соединение умирает посреди
     * передачи. Именно так и ломался любой https через узел с Vision, причём место обрыва
     * каждый раз было другим — оно зависит от того, когда сервер разглядел TLS внутри. */
    /* Команда ещё не граница TLS: остаток payload/padding этого кадра может
     * находиться в следующих внешних записях. Только frame_complete включает
     * recv_direct, когда все эти записи уже расшифрованы. */
    v->rx_hdr_n = 0;
    /* Кадр без данных и без набивки: сервер так закрывает набивку. */
    frame_complete(v);
    return 0;
}

/* Функция vision_payload_total удалена: её никто не вызывал.
 *
 * Она считала, сколько полезных байт даст разбор буфера, чтобы вызывающий заранее знал
 * размер. Вызывающий вместо этого просто складывает куски в один буфер по мере разбора —
 * то же самое без второго прохода по данным. Мёртвый код в файле, отвечающем за разбор
 * недоверенного потока, хуже отсутствующего: он выглядит частью механизма и его начинают
 * поддерживать при изменениях. */
