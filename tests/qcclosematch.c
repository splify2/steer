/* Настоящий QUIC Initial и CONNECTION_CLOSE в памяти, без сокетов. */
#include <assert.h>
#include <netinet/in.h>
#include <ngtcp2/ngtcp2_crypto.h>

#include "quic.h"
#include "qcssl.h"
#include "unit.h"

int qc_test_rx_close(ngtcp2_conn *conn, const ngtcp2_path *path, uint8_t *pkt, size_t n,
                     const struct qc_ops *ops, void *user);

static void fill(uint8_t *p, size_t n, const ngtcp2_rand_ctx *unused) {
    (void)unused;
    memset(p, 0x5a, n);
}

static int new_cid(ngtcp2_conn *conn, ngtcp2_cid *cid, ngtcp2_stateless_reset_token *token,
                   size_t len, void *user) {
    (void)conn; (void)user;
    cid->datalen = len;
    memset(cid->data, 0x7b, len);
    memset(token->data, 0x2c, sizeof token->data);
    return 0;
}

static const ngtcp2_callbacks callbacks = {
    .client_initial = ngtcp2_crypto_client_initial_cb,
    .recv_client_initial = ngtcp2_crypto_recv_client_initial_cb,
    .recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb,
    .recv_retry = ngtcp2_crypto_recv_retry_cb,
    .encrypt = ngtcp2_crypto_encrypt_cb,
    .decrypt = ngtcp2_crypto_decrypt_cb,
    .hp_mask = ngtcp2_crypto_hp_mask_cb,
    .rand = fill,
    .update_key = ngtcp2_crypto_update_key_cb,
    .delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb,
    .delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb,
    .get_new_connection_id2 = new_cid,
    .get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb,
};

static struct sockaddr_in local = { .sin_family = AF_INET, .sin_port = 1 };
static struct sockaddr_in remote = { .sin_family = AF_INET, .sin_port = 2 };
static const ngtcp2_path path = {
    .local = { .addr = (ngtcp2_sockaddr *)&local, .addrlen = sizeof local },
    .remote = { .addr = (ngtcp2_sockaddr *)&remote, .addrlen = sizeof remote },
};
static const ngtcp2_cid dcid = { .datalen = 8, .data = {1, 2, 3} };
static const ngtcp2_cid scid = { .datalen = 8, .data = {4, 5, 6} };

static ngtcp2_conn *make_conn(const ngtcp2_settings *st, uint32_t version, int server) {
    ngtcp2_conn *conn = NULL;
    ngtcp2_transport_params tp;
    ngtcp2_transport_params_default(&tp);
    if (server) {
        tp.original_dcid = dcid;
        tp.original_dcid_present = 1;
    }
    int rv = server
        ? ngtcp2_conn_server_new(&conn, &dcid, &scid, &path, version, &callbacks, st, &tp, NULL, NULL)
        : ngtcp2_conn_client_new(&conn, &dcid, &scid, &path, version, &callbacks, st, &tp, NULL, NULL);
    assert(rv == 0);
    return conn;
}

static void check_params(const char *label, int want, const ngtcp2_settings *st,
                         uint32_t version, int server) {
    ngtcp2_conn *conn = make_conn(st, version, server);
    ngtcp2_transport_params tp;
    uint8_t data[512];
    if (server) {
        ngtcp2_transport_params_default(&tp);
        tp.initial_scid = dcid;
        tp.initial_scid_present = 1;
        ngtcp2_ssize n = ngtcp2_transport_params_encode(data, sizeof data, &tp);
        assert(n > 0 && ngtcp2_conn_decode_and_set_remote_transport_params(conn, data, (size_t)n) == 0);
    }
    ngtcp2_ssize n = ngtcp2_conn_encode_local_transport_params2(conn, data, sizeof data);
    assert(n > 0 && ngtcp2_transport_params_decode(&tp, data, (size_t)n) == 0);
    check(label, want, tp.version_info_present);
    ngtcp2_conn_del(conn);
}

struct notice { int count, reason; char why[160]; };

static void on_close(void *user, int reason, const char *why) {
    struct notice *n = user;
    n->count++;
    n->reason = reason;
    snprintf(n->why, sizeof n->why, "%s", why);
}

static ngtcp2_conn *get_conn(ngtcp2_crypto_conn_ref *ref) { return ref->user_data; }

static void check_close(const char *label, const char *want, const uint8_t *reason, size_t len) {
    ngtcp2_settings st;
    ngtcp2_settings_default(&st);
    ngtcp2_conn *conn = make_conn(&st, NGTCP2_PROTO_VER_V1, 0);
    ngtcp2_crypto_conn_ref ref = { .get_conn = get_conn, .user_data = conn };
    void *ctx = qcssl_ctx_client(1, NULL, 0, NULL);
    assert(ctx);
    void *ssl = qcssl_new(ctx, &ref, "issue40.invalid", "h3", 0, 0);
    assert(ssl);
    ngtcp2_conn_set_tls_native_handle(conn, ssl);
    uint8_t pkt[1500];
    assert(ngtcp2_conn_write_pkt(conn, NULL, NULL, pkt, sizeof pkt, st.initial_ts) > 0);
    ngtcp2_ssize n = ngtcp2_crypto_write_connection_close(pkt, sizeof pkt, NGTCP2_PROTO_VER_V1,
        &scid, &dcid, NGTCP2_TRANSPORT_PARAMETER_ERROR, reason, len);
    assert(n > 0);
    struct notice notice = {0};
    const struct qc_ops ops = { .on_closed = on_close };
    check("CONNECTION_CLOSE останавливает приём", QC_ECLOSED,
          qc_test_rx_close(conn, &path, pkt, (size_t)n, &ops, &notice));
    check("единственный колбэк закрытия от пира", 1, notice.count == 1 && notice.reason == QC_CLOSE_PEER);
    check_str(label, want, notice.why);
    ngtcp2_conn_del(conn);
    qcssl_free(ssl);
    qcssl_ctx_free(ctx);
}

int main(void) {
    ngtcp2_settings st;
    ngtcp2_settings_default(&st);
    check_params("клиент только v1: без 0x11", 0, &st, NGTCP2_PROTO_VER_V1, 0);
    check_params("сервер v1: оставляет 0x11", 1, &st, NGTCP2_PROTO_VER_V1, 1);
    check_params("клиент v2: оставляет 0x11", 1, &st, NGTCP2_PROTO_VER_V2, 0);
    st.original_version = NGTCP2_PROTO_VER_V2;
    check_params("повтор v2 → v1: оставляет 0x11", 1, &st, NGTCP2_PROTO_VER_V1, 0);
    st.original_version = 0;
    const uint32_t versions[] = { NGTCP2_PROTO_VER_V1, NGTCP2_PROTO_VER_V2 };
    st.available_versions = versions;
    st.available_versionslen = 2;
    check_params("клиент v1/v2: оставляет 0x11", 1, &st, NGTCP2_PROTO_VER_V1, 0);

    check_close("reason malformed", "сервер закрыл соединение: 0x8 malformed",
                (const uint8_t *)"malformed", 9);
    check_close("без reason", "сервер закрыл соединение: 0x8", NULL, 0);
    uint8_t dirty[] = { 'a', '\n', 0x1b, 0, 0x80, 0x7f, 'z' };
    check_close("только печатный ASCII в reason", "сервер закрыл соединение: 0x8 a?????z",
                dirty, sizeof dirty);
    uint8_t long_reason[200];
    memset(long_reason, 'x', sizeof long_reason);
    char expected[160];
    int off = snprintf(expected, sizeof expected, "сервер закрыл соединение: 0x8 ");
    memset(expected + off, 'x', 96);
    expected[off + 96] = '\0';
    check_close("reason ограничен 96 байтами", expected, long_reason, sizeof long_reason);
    return unit_done("qcclosematch");
}
