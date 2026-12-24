/* net1 — библиотека сетевого стека протоколов (libs2p-net.so.1). С 2.8 — часть ядра: пакет steer-core кладёт её
 * в /usr/lib, на ней стоят и libsteer со steerd (свою копию TLS, QUIC и основы стека ядро больше не держит).
 *
 * Что это и почему так — plugin-sdk/docs/steer-abi.md, «Сервисы протоколам», и open.md, О-1; что
 * линкуется куда — build/sources.mk, «РАСКЛАДКА 2.1». Здесь — только договор версии.
 *
 * ИМЕНА. Наружу net1 отдаёт только s2p_*: имена исходников стека (transport_dial, tls13_read, plat…)
 * переименовывает заголовок, порождённый сборкой из карты build/net1/libs2p-net.map и подключаемый
 * ключом -include и к самой библиотеке, и к ядру, и к плагинам на ней. Исходники не меняются и собираются
 * один раз, с приставкой. wolfSSL и ngtcp2 — общие библиотеки ядра (DT_NEEDED), их имён net1 не экспортирует.
 *
 * ABI. SONAME несёт major (libs2p-net.so.1), карта — узел LIBS2P_NET_1 (имена ядра — узел LIBS2P_NET_CORE, он в
 * ABI плагинов не входит и меняется вместе с ядром). minor добавляет экспорт, major
 * ломает. Типы на границе — структуры исходников (struct tun_out, pool_cfg, platform_ops, transport…):
 * плагин и net1 обязаны видеть их одинаково. Это ловит ОТПЕЧАТОК — размеры структур границы,
 * разрядность и порядок байт; помощник сверяет его при запуске (s2pcheck.c) и отказывает строкой,
 * а не портит память. Изменилась раскладка структуры границы или экспорт — новая версия net1 (не меньше
 * minor) и строка в build/net1/abi.lst: tests/buildmatch.sh сверяет отпечаток и экспорт дерева с записанными
 * для S2P_NET_VERSION, так что «та же версия, другая раскладка» не собирается. Плагины на net1 требуют
 * ^<эту версию>; совместимость стоящих плагинов с новой net1 менеджер проверяет пробой до подмены
 * (STEER_LIB_PROBE, s2pcheck.c; src/pluginmgr/pminst.c, «ABI библиотек»). */
#ifndef STEER_S2PNET_H
#define STEER_S2PNET_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

#include "platform.h"
#include "stack.h"
#include "profile.h"
#include "pool.h"
#include "dialer.h"
#include "transport.h"
#include "vless.h"
#include "tun.h"
#include "quic.h"
#include "awg.h"
#include "awgfd.h"

#define S2P_NET_ABI_MAJOR 1
/* С 1.9 отпечаток различает порядок байт и раскладку расширений QUIC и XHTTP. Новый помощник требует эту сверку и при прямом запуске. */
/* 1.17: стек понимает DC_WAIT_US (срок loop_wait в микросекундах, epoll_pwait2); hysteria2 с ним на старом
 * net1 спал бы в тысячу раз дольше. */
/* 1.18: операция raw_fd у dialer_ops и биты DC_RAW_FD (splice после Vision direct) и DC_UDP_CONE (одна
 * UDP-сессия на источник); на старом net1 плагин с ними шёл бы по раскладке без raw_fd. */
/* 1.19: у узла и его вида для транспорта — frag (нарезка ClientHello, struct tr_frag). */
#define S2P_NET_ABI_MINOR 19
/* Версия net1 (major = номер в id) — в s2pver.h: её читает и менеджер плагинов. */
#include "s2pver.h"

struct s2p_net_abi {
    uint32_t size;           /* sizeof(struct s2p_net_abi) — новые поля только в конец */
    uint16_t major, minor;
    uint64_t fingerprint;
    const char *version;     /* S2P_NET_VERSION сборки библиотеки */
};

/* Отпечаток раскладки границы. Считается в заголовке, чтобы плагин и библиотека считали его каждый
 * из СВОИХ определений типов: расхождение и есть то, что нужно поймать. */
#define S2P_FP_MIX(h, v) ((h) = ((h) ^ (uint64_t)(v)) * 1099511628211ull)
static inline uint64_t s2p_net_fingerprint_calc(void) {
    uint64_t h = 14695981039346656037ull;
    S2P_FP_MIX(h, sizeof(void *));
    S2P_FP_MIX(h, sizeof(long));
    S2P_FP_MIX(h, sizeof(time_t));
    /* Байты числа 0x0102 в порядке хранения. Обе метки отличны от прежней константы 2,
     * чтобы проба отвергала старые программы и на mips, и на mipsel. */
    S2P_FP_MIX(h, __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__ ? 0x0201u : 0x0102u);
    S2P_FP_MIX(h, sizeof(struct tun_out));
    S2P_FP_MIX(h, sizeof(struct platform_ops));
    S2P_FP_MIX(h, sizeof(struct profile));
    S2P_FP_MIX(h, sizeof(struct pool_cfg));
    S2P_FP_MIX(h, sizeof(struct pool_proto));
    S2P_FP_MIX(h, sizeof(struct dialer_ops));
    S2P_FP_MIX(h, sizeof(struct dialer));
    S2P_FP_MIX(h, sizeof(struct tr_node));
    S2P_FP_MIX(h, sizeof(struct transport));
    S2P_FP_MIX(h, sizeof(struct tun_dev));
    S2P_FP_MIX(h, sizeof(struct qc_cfg));
    S2P_FP_MIX(h, sizeof(struct qc_ops));
    /* Перестановка флагов не меняет sizeof, но меняет смысл настроек плагина. */
    S2P_FP_MIX(h, offsetof(struct qc_cfg, max_window));
    S2P_FP_MIX(h, offsetof(struct qc_cfg, max_stream_window));
    S2P_FP_MIX(h, offsetof(struct qc_cfg, hop_max_ms));
    S2P_FP_MIX(h, offsetof(struct qc_cfg, hop_rebind));
    S2P_FP_MIX(h, offsetof(struct qc_cfg, no_pmtud));
    S2P_FP_MIX(h, offsetof(struct qc_cfg, reno));
    S2P_FP_MIX(h, offsetof(struct qc_cfg, no_gso));
    /* Узлы разбирает net1, память для них выделяет плагин. */
    S2P_FP_MIX(h, sizeof(struct vless_node));
    S2P_FP_MIX(h, sizeof(struct vless_sub_stats));
    S2P_FP_MIX(h, offsetof(struct vless_node, xh));
    S2P_FP_MIX(h, offsetof(struct vless_node, packet_headers));
    S2P_FP_MIX(h, offsetof(struct tr_node, xh));
    S2P_FP_MIX(h, offsetof(struct tr_node, packet_headers));
    S2P_FP_MIX(h, sizeof(struct xh_request_state));
    S2P_FP_MIX(h, offsetof(struct xh_state, mux));
    S2P_FP_MIX(h, offsetof(struct xh_state, up));
    S2P_FP_MIX(h, sizeof(struct xh_config));
    S2P_FP_MIX(h, sizeof(struct tr_frag));
    S2P_FP_MIX(h, offsetof(struct xh_config, concurrency));
    S2P_FP_MIX(h, offsetof(struct xh_config, connections));
    S2P_FP_MIX(h, offsetof(struct xh_config, reuse));
    S2P_FP_MIX(h, offsetof(struct xh_config, requests));
    S2P_FP_MIX(h, offsetof(struct xh_config, seconds));
    S2P_FP_MIX(h, offsetof(struct xh_config, interval));
    S2P_FP_MIX(h, offsetof(struct xh_config, keepalive));
    S2P_FP_MIX(h, offsetof(struct xh_config, download));
    /* С 1.12 warpbox передаёт в net1 память под файл и блок ключей.
     * Пакетный вход получает дескрипторы и функции хоста. */
    S2P_FP_MIX(h, sizeof(struct awg_conf));
    S2P_FP_MIX(h, sizeof(struct awg_secrets));
    S2P_FP_MIX(h, sizeof(struct awg_peer));
    S2P_FP_MIX(h, offsetof(struct awg_conf, peer));
    S2P_FP_MIX(h, offsetof(struct awg_secrets, psk));
    S2P_FP_MIX(h, sizeof(struct awg_fd_options));
    S2P_FP_MIX(h, offsetof(struct awg_fd_options, protect));
    S2P_FP_MIX(h, offsetof(struct awg_fd_options, state));
    S2P_FP_MIX(h, offsetof(struct awg_fd_options, network));
    S2P_FP_MIX(h, sizeof(struct tun_gro));
    return h;
}

/* Единственная «родная» функция net1: с чем собрана библиотека. Приставка s2p_ у неё в исходнике —
 * переименованию она не подлежит (build/build-libs.sh пропускает имена s2p_net_*). */
const struct s2p_net_abi *s2p_net_abi(void);

#endif
