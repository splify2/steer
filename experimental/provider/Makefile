# Isolated Linux lab; deliberately excluded from production source lists.
CC ?= cc
PYTHON ?= python3
BUILD ?= build
CFLAGS ?= -O2 -g -std=c11 -Wall -Wextra -Werror -pedantic
SDK ?= ../../../plugin-sdk
PROTOCOLS ?= ../../../steer-protocols
CPPFLAGS += -I$(SDK)/include -I../../src/daemon -I$(PROTOCOLS)/src -I$(PROTOCOLS)/src/socks5 -I$(PROTOCOLS)/src/vless
CPPFLAGS += -I../../src/lib -I../../src/third_party/libyaml -DHAVE_CONFIG_H -D_POSIX_C_SOURCE=200809L
CPPFLAGS += -DSTEER_PROTOTYPE_VLESS_OUTBOUND -DSTEER_PROTOTYPE_SOCKS_OUTBOUND
STREAM_SRC = stream.c buffers.c operations.c ../../src/daemon/loop.c
ROUTE_STREAM_SRC = $(STREAM_SRC) stream_backend.c binding_lease.c flow_metadata.c route_stream.c
CONFIG_SRC = prototype_config.c ../spec/spec.c ../../src/lib/ynode.c ../../src/lib/err.c ../../src/lib/jsonw.c \
    ../../src/third_party/libyaml/api.c ../../src/third_party/libyaml/reader.c \
    ../../src/third_party/libyaml/scanner.c ../../src/third_party/libyaml/parser.c
HOST_SRC = $(ROUTE_STREAM_SRC) native_stream_backend.c vless_stream_backend.c socks_stream_backend.c $(CONFIG_SRC) loopback_host.c prototype_prepare.c prototype_store.c route_dial.c resolver.c policy.c policy_route.c $(PROTOCOLS)/src/socks5/codec.c $(PROTOCOLS)/src/socks5/outbound.c $(PROTOCOLS)/src/vless/inbound.c $(PROTOCOLS)/src/vless/outbound.c
SOCKS_CODEC = $(PROTOCOLS)/src/socks5/codec.c
B2_SRC = $(HOST_SRC) socks_udp.c socks_upstream.c datagram.c datagram_routes.c
LDLIBS += -pthread
UNIT_NAMES = buffers operations admission host lifecycle stream stream-backend stream-backend-fairness policy route-dial prototype-config resolver route-domain prototype-store inbound-tls
UNIT_NAMES += control-get client-slots client-ready
UNIT_NAMES += route-stream route-stream-release datagram-routes datagram-registry datagram flow-metadata binding-lease vless-stream vless-stream-deadline
UNIT_NAMES += route-stream-drain host-worker host-worker-namespace host-worker-registration runtime-instances
UNITS = $(addprefix $(BUILD)/,$(addsuffix -test,$(UNIT_NAMES)))

.PHONY: all test unit-test integration-test socks-vpn-netns-test unit-test-asan unit-test-tsan
all: $(UNITS) $(BUILD)/socks-loopback $(BUILD)/vless-loopback $(BUILD)/steer-prototype

$(BUILD):
	mkdir -p $@

$(BUILD)/buffers-test: buffers.c buffers_test.c buffers.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -UNDEBUG buffers.c buffers_test.c $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/control-get-test: control_get_test.c control_get.h prototype_config.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -UNDEBUG control_get_test.c $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/client-slots-test: client_slots_test.c client_slots.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -UNDEBUG client_slots_test.c $(LDFLAGS) -o $@
$(BUILD)/client-ready-test: client_ready_test.c client_ready.h client_slots.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -UNDEBUG client_ready_test.c $(LDFLAGS) -o $@
$(BUILD)/operations-test: operations.c operations_test.c operations.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -UNDEBUG operations.c operations_test.c $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/admission-test: admission.c admission_test.c admission.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -UNDEBUG admission.c admission_test.c $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/host-test: buffers.c host_test.c buffers.h host.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -UNDEBUG buffers.c host_test.c $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/inbound-tls-test: inbound_tls.c inbound_tls_test.c inbound_tls.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -UNDEBUG inbound_tls.c inbound_tls_test.c $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/lifecycle-test: buffers.c operations.c admission.c lifecycle_fixture.c | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -UNDEBUG buffers.c operations.c admission.c lifecycle_fixture.c $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/stream-test: $(STREAM_SRC) stream_test.c stream.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -UNDEBUG $(STREAM_SRC) stream_test.c -Wl,--wrap=epoll_ctl $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/stream-backend-test: $(STREAM_SRC) stream_backend.c stream_backend_test.c stream_backend.h $(SDK)/include/steer/draft/stream_backend_v1.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -UNDEBUG $(STREAM_SRC) stream_backend.c stream_backend_test.c $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/stream-backend-fairness-test: $(STREAM_SRC) stream_backend.c stream_backend_fairness_test.c stream_backend.h $(SDK)/include/steer/draft/stream_backend_v1.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -UNDEBUG $(STREAM_SRC) stream_backend.c stream_backend_fairness_test.c $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/route-stream-test: $(ROUTE_STREAM_SRC) native_stream_backend.c route_dial.c resolver.c route_stream_test.c route_stream.h native_stream_backend.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -UNDEBUG $(ROUTE_STREAM_SRC) native_stream_backend.c route_dial.c resolver.c route_stream_test.c $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/route-stream-drain-test: route_stream_drain_test.c route_stream.c binding_lease.c flow_metadata.c operations.c ../../src/daemon/loop.c $(wildcard *.h) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -UNDEBUG route_stream_drain_test.c route_stream.c binding_lease.c flow_metadata.c operations.c ../../src/daemon/loop.c $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/route-stream-release-test: $(ROUTE_STREAM_SRC) route_stream_release_test.c route_stream.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -UNDEBUG $(ROUTE_STREAM_SRC) route_stream_release_test.c $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/datagram-routes-test: datagram_routes_test.c datagram_routes.c datagram.c flow_metadata.c binding_lease.c buffers.c operations.c resolver.c ../../src/daemon/loop.c $(wildcard *.h) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -UNDEBUG datagram_routes_test.c datagram_routes.c datagram.c flow_metadata.c binding_lease.c buffers.c operations.c resolver.c ../../src/daemon/loop.c $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/datagram-registry-test: datagram_registry_test.c datagram_routes.c datagram.c flow_metadata.c binding_lease.c buffers.c operations.c resolver.c ../../src/daemon/loop.c $(wildcard *.h) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -UNDEBUG -DSTEER_DRAFT_DATAGRAM_TEST_HOOKS datagram_registry_test.c datagram_routes.c datagram.c flow_metadata.c binding_lease.c buffers.c operations.c resolver.c ../../src/daemon/loop.c $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/datagram-test: datagram_test.c datagram.c flow_metadata.c buffers.c operations.c resolver.c ../../src/daemon/loop.c $(wildcard *.h) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -UNDEBUG datagram_test.c datagram.c flow_metadata.c buffers.c operations.c resolver.c ../../src/daemon/loop.c $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/flow-metadata-test: flow_metadata_test.c flow_metadata.c flow_metadata.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -UNDEBUG flow_metadata_test.c flow_metadata.c $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/binding-lease-test: binding_lease_test.c binding_lease.c ../../src/daemon/loop.c binding_lease.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -UNDEBUG -DSTEER_DRAFT_BINDING_TEST_HOOKS binding_lease_test.c binding_lease.c ../../src/daemon/loop.c $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/vless-stream-test: $(ROUTE_STREAM_SRC) native_stream_backend.c route_dial.c resolver.c vless_stream_backend.c vless_stream_backend_test.c $(PROTOCOLS)/src/vless/outbound.c $(PROTOCOLS)/src/vless/inbound.c $(wildcard *.h) $(PROTOCOLS)/src/vless/outbound.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -UNDEBUG $(ROUTE_STREAM_SRC) native_stream_backend.c route_dial.c resolver.c vless_stream_backend.c vless_stream_backend_test.c $(PROTOCOLS)/src/vless/outbound.c $(PROTOCOLS)/src/vless/inbound.c $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/vless-stream-deadline-test: vless_stream_deadline_test.c vless_stream_backend.c binding_lease.c flow_metadata.c buffers.c operations.c ../../src/daemon/loop.c $(PROTOCOLS)/src/vless/outbound.c $(wildcard *.h) $(PROTOCOLS)/src/vless/outbound.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -UNDEBUG vless_stream_deadline_test.c vless_stream_backend.c binding_lease.c flow_metadata.c buffers.c operations.c ../../src/daemon/loop.c $(PROTOCOLS)/src/vless/outbound.c -Wl,--wrap=loop_timer_set $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/policy-test: policy.c policy_test.c policy_route.c policy.h policy_route.h route_dial.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -UNDEBUG policy.c policy_test.c policy_route.c $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/route-dial-test: $(STREAM_SRC) route_dial.c resolver.c route_dial_test.c route_dial.h resolver.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -UNDEBUG $(STREAM_SRC) route_dial.c resolver.c route_dial_test.c $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/prototype-config-test: $(CONFIG_SRC) policy.c prototype_config_test.c prototype_config.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -UNDEBUG $(CONFIG_SRC) policy.c prototype_config_test.c $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/prototype-store-test: $(CONFIG_SRC) policy.c prototype_store_test.c prototype_store.c prototype_store.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -UNDEBUG $(CONFIG_SRC) policy.c prototype_store_test.c $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/resolver-test: resolver.c resolver_test.c ../../src/daemon/loop.c resolver.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -UNDEBUG resolver.c resolver_test.c ../../src/daemon/loop.c $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/route-domain-test: $(STREAM_SRC) route_dial.c resolver.c route_domain_test.c route_dial.h resolver.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -UNDEBUG $(STREAM_SRC) route_dial.c resolver.c route_domain_test.c $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/steer-prototype-socks: $(B2_SRC) prototype_main.c $(wildcard *.h $(SDK)/include/steer/draft/*.h) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -DSTEER_LAB_SOCKS_B2 $(B2_SRC) prototype_main.c $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/socks-loopback: $(B2_SRC) socks_loopback.c stream.h client_slots.h client_ready.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -DSTEER_LAB_SOCKS_B2 $(B2_SRC) socks_loopback.c $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/vless-loopback: $(HOST_SRC) vless_loopback.c stream.h client_slots.h client_ready.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(HOST_SRC) vless_loopback.c $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/steer-prototype: $(HOST_SRC) prototype_main.c stream.h client_slots.h client_ready.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(HOST_SRC) prototype_main.c $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/steer-prototype-split-fault: $(HOST_SRC) prototype_main.c $(wildcard *.h) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -DSTEER_PROTOTYPE_SPLIT_FAULT $(HOST_SRC) prototype_main.c $(LDFLAGS) $(LDLIBS) -o $@
WG_NETNS_SRC = prototype_wg.c prototype_linked_wg.c linked_inbound_participant.c linked_inbound_recovery.c inbound_guard_capture.c inbound_guard_verify.c kernel_wg_stream.c kernel_wg_linux_guard.c kernel_wg_linux_link.c kernel_wg_coordinator.c \
    kernel_wg_guard.c kernel_wg_guard_record.c kernel_wg_ownership.c kernel_wg_v3.c ../spec/execution_journal.c ../spec/execution_startup.c ../spec/execution_reservations.c \
    ../../src/kinds/awgdev.c ../../src/lib/awgconf.c ../../src/lib/ir.c ../../src/lib/nftdump.c ../../src/lib/run.c ../../src/compile/print.c
# Explicit, excluded from all/default/production. See docs/experimental-wg-coordinator.md.
$(BUILD)/steer-prototype-wg-netns: $(HOST_SRC) $(WG_NETNS_SRC) prototype_main.c $(wildcard *.h) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -DSTEER_PROTOTYPE_WG_NETNS \
	    $(addprefix -I../../src/,kinds model platform profile compile tools cli) \
	    -ffunction-sections -fdata-sections $(HOST_SRC) $(WG_NETNS_SRC) prototype_main.c \
	    -Wl,--gc-sections $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/steer-prototype-inbound-fault: $(HOST_SRC) $(WG_NETNS_SRC) prototype_main.c $(wildcard *.h) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -DSTEER_PROTOTYPE_WG_NETNS -DSTEER_PROTOTYPE_INBOUND_FAULT \
	    $(addprefix -I../../src/,kinds model platform profile compile tools cli) \
	    -ffunction-sections -fdata-sections $(HOST_SRC) $(WG_NETNS_SRC) prototype_main.c \
	    -Wl,--gc-sections $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/steer-prototype-inbound-pause: $(HOST_SRC) $(WG_NETNS_SRC) prototype_main.c $(wildcard *.h) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -DSTEER_PROTOTYPE_WG_NETNS -DSTEER_PROTOTYPE_INBOUND_PAUSE \
	    $(addprefix -I../../src/,kinds model platform profile compile tools cli) \
	    -ffunction-sections -fdata-sections $(HOST_SRC) $(WG_NETNS_SRC) prototype_main.c \
	    -Wl,--gc-sections $(LDFLAGS) $(LDLIBS) -o $@
GATE_E_WG_JOURNAL_SRC = kernel_wg_coordinator.c kernel_wg_guard_record.c kernel_wg_ownership.c \
    ../spec/execution_journal.c ../../src/lib/jsonw.c ../../src/lib/err.c
$(BUILD)/gate-e-wg-journal-fixture: gate_e_wg_journal_fixture.c kernel_wg_coordinator_test.c $(GATE_E_WG_JOURNAL_SRC) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -ffunction-sections -fdata-sections \
	    -I../../src/kinds -I../../src/model -I../../src/platform -I../../src/profile \
	    -I../../src/compile -I../../src/tools -I../../src/cli \
	    $< $(GATE_E_WG_JOURNAL_SRC) -Wl,--gc-sections $(LDLIBS) -o $@
$(BUILD)/wg-commit-fault.so: prototype_wg_commit_fault.c | $(BUILD)
	$(CC) $(CFLAGS) -fPIC -shared $< -o $@
$(BUILD)/steer-prototype-startup-signal: $(HOST_SRC) prototype_main.c prototype_startup_signal_wrap.c $(wildcard *.h) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(HOST_SRC) prototype_main.c prototype_startup_signal_wrap.c -Wl,--wrap=loop_run $(LDFLAGS) $(LDLIBS) -o $@

RUNTIME_TEST_SRC = $(HOST_SRC) runtime_instances_test.c
RUNTIME_TEST_DEPS = $(RUNTIME_TEST_SRC) $(wildcard *.h $(SDK)/include/steer/draft/*.h) \
    ../spec/spec.h ../../src/daemon/loop.h $(PROTOCOLS)/src/socks5/codec.h $(PROTOCOLS)/src/vless/inbound.h \
    $(PROTOCOLS)/src/socks5/outbound.h $(PROTOCOLS)/src/vless/outbound.h
$(BUILD)/runtime-instances-test: $(RUNTIME_TEST_DEPS) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -UNDEBUG $(RUNTIME_TEST_SRC) $(LDFLAGS) $(LDLIBS) -o $@
RUNTIME_TEST_ALLOC = runtime_instances_alloc_wrap.c
$(BUILD)/runtime-instances-asan-test: $(RUNTIME_TEST_DEPS) $(RUNTIME_TEST_ALLOC) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -O1 -UNDEBUG -fno-omit-frame-pointer -fsanitize=address \
	    -DSTEER_RUNTIME_ASAN $(RUNTIME_TEST_SRC) $(RUNTIME_TEST_ALLOC) \
	    -Wl,--wrap=malloc,--wrap=calloc,--wrap=realloc,--wrap=strdup,--wrap=free $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/runtime-instances-tsan-test: $(RUNTIME_TEST_DEPS) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -O1 -UNDEBUG -fno-omit-frame-pointer -fsanitize=thread \
	    $(RUNTIME_TEST_SRC) $(LDFLAGS) $(LDLIBS) -o $@
unit-test-asan: $(BUILD)/runtime-instances-asan-test
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 $(BUILD)/runtime-instances-asan-test
# Optional execution prefix for TSan runtimes that cannot reserve shadow under high ASLR.
TSAN_RUNNER ?=
unit-test-tsan: $(BUILD)/runtime-instances-tsan-test
	TSAN_OPTIONS=halt_on_error=1:force_background_thread=1 $(TSAN_RUNNER) $(BUILD)/runtime-instances-tsan-test

# Header changes must invalidate every lab binary, including sibling SDK changes.
$(UNITS) $(BUILD)/socks-loopback $(BUILD)/vless-loopback $(BUILD)/steer-prototype: $(wildcard *.h $(SDK)/include/steer/draft/*.h)
$(BUILD)/socks-loopback $(BUILD)/vless-loopback $(BUILD)/steer-prototype $(BUILD)/steer-prototype-startup-signal $(BUILD)/steer-prototype-socks $(BUILD)/steer-prototype-socks-asan $(BUILD)/socks-loopback-asan: $(PROTOCOLS)/src/socks5/codec.h $(PROTOCOLS)/src/socks5/outbound.h $(PROTOCOLS)/src/vless/inbound.h $(PROTOCOLS)/src/vless/outbound.h ../../src/daemon/loop.h
$(BUILD)/prototype-config-test $(BUILD)/prototype-store-test $(BUILD)/socks-loopback $(BUILD)/vless-loopback $(BUILD)/steer-prototype $(BUILD)/steer-prototype-startup-signal $(BUILD)/steer-prototype-socks: ../spec/spec.h
$(BUILD)/stream-test: ../../src/daemon/loop.h

unit-test: $(UNITS)
	@set -e; for test in $(UNITS); do "$$test"; done
	@set -e; for mode in deadline cancel release resolver; do "$(BUILD)/datagram-routes-test" "$$mode"; done
integration-test: lab-loopback-test lab-socks-provider-test $(BUILD)/steer-prototype $(BUILD)/steer-prototype-startup-signal
	$(PYTHON) prototype_test.py $(BUILD)/steer-prototype
	$(PYTHON) prototype_vless_outbound_test.py --core $(BUILD)/steer-prototype --fixture $(BUILD)/vless-loopback
	$(PYTHON) prototype_socks_outbound_test.py --core $(BUILD)/steer-prototype --fixture $(BUILD)/socks-loopback --wire-cases
	$(PYTHON) prototype_persistence_test.py $(BUILD)/steer-prototype
	$(PYTHON) prototype_startup_signal_test.py $(BUILD)/steer-prototype-startup-signal
# Kernel loopback only; real upstream is explicit and never downloaded by tests.
XRAY ?=
SING_BOX ?=
.PHONY: lab-socks-interop-test
lab-socks-interop-test: $(BUILD)/socks-loopback
	@test -x "$(XRAY)" -a -x "$(SING_BOX)" || { echo "set XRAY and SING_BOX" >&2; exit 2; }
	$(PYTHON) socks_provider_test.py $(BUILD)/socks-loopback --xray "$(XRAY)" --sing-box "$(SING_BOX)"
.PHONY: lab-loopback-test lab-socks-provider-test lab-socks-xray-test lab-socks-asan-test
lab-loopback-test: $(BUILD)/socks-loopback $(BUILD)/vless-loopback
	$(PYTHON) socks_loopback_test.py $(BUILD)/socks-loopback
	$(PYTHON) vless_loopback_test.py $(BUILD)/vless-loopback
lab-socks-provider-test: $(BUILD)/socks-loopback $(BUILD)/steer-prototype-socks
	$(PYTHON) socks_provider_test.py $(BUILD)/socks-loopback --prototype $(BUILD)/steer-prototype-socks
lab-socks-xray-test: $(BUILD)/socks-loopback
	@test -n "$(XRAY)" -a -x "$(XRAY)" || { echo 'set XRAY to an explicit upstream executable' >&2; exit 2; }
	$(PYTHON) socks_provider_test.py $(BUILD)/socks-loopback --xray "$(XRAY)"
SOCKS_SAN_FLAGS = -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -no-pie
SOCKS_SAN_ENV = ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1
$(BUILD)/socks-loopback-asan $(BUILD)/steer-prototype-socks-asan: $(B2_SRC) $(wildcard *.h $(SDK)/include/steer/draft/*.h) \
    $(PROTOCOLS)/src/socks5/codec.h $(PROTOCOLS)/src/vless/inbound.h ../spec/spec.h ../../src/daemon/loop.h | $(BUILD)
$(BUILD)/socks-loopback-asan: socks_loopback.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(SOCKS_SAN_FLAGS) -DSTEER_LAB_SOCKS_B2 $(B2_SRC) socks_loopback.c $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/steer-prototype-socks-asan: prototype_main.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(SOCKS_SAN_FLAGS) -DSTEER_LAB_SOCKS_B2 $(B2_SRC) prototype_main.c $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/socks-codec-asan-test: $(SOCKS_CODEC) $(PROTOCOLS)/src/socks5/codec.h $(PROTOCOLS)/tests/test_socks5_codec.c | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(SOCKS_SAN_FLAGS) -UNDEBUG $(SOCKS_CODEC) $(PROTOCOLS)/tests/test_socks5_codec.c $(LDFLAGS) -o $@
lab-socks-asan-test: $(BUILD)/socks-loopback-asan $(BUILD)/steer-prototype-socks-asan $(BUILD)/socks-codec-asan-test
	$(SOCKS_SAN_ENV) $(BUILD)/socks-codec-asan-test
	$(SOCKS_SAN_ENV) $(PYTHON) socks_provider_test.py $(BUILD)/socks-loopback-asan --prototype $(BUILD)/steer-prototype-socks-asan
	$(if $(XRAY),$(SOCKS_SAN_ENV) $(PYTHON) socks_provider_test.py $(BUILD)/socks-loopback-asan --xray "$(XRAY)")
	$(if $(SING_BOX),$(SOCKS_SAN_ENV) $(PYTHON) socks_provider_test.py $(BUILD)/socks-loopback-asan --sing-box "$(SING_BOX)")

test: unit-test integration-test

# Explicit privileged fixture; both WireGuard peers and veth live in test namespaces.
socks-vpn-netns-test: $(BUILD)/steer-prototype
	$(PYTHON) prototype_socks_vpn_test.py $(BUILD)/steer-prototype

# Explicit Linux server profile. Verified dependencies are supplied by caller;
# default/client builds retain their existing dependency and feature surface.
NGTCP2_LIB ?=
WOLFSSL_SERVER_LIB ?=
HY2_SRC = socks_datagram.c socks_udp_backend.c socks_udp_transport.c hy2_inbound.c hy2_datagram.c datagram.c datagram_routes.c hy2_stream_backend.c hy2_datagram_backend.c hy2_datagram_backend_io.c inbound_tls.c $(PROTOCOLS)/src/hysteria2/server.c \
    $(PROTOCOLS)/src/hysteria2/auth.c $(PROTOCOLS)/src/hysteria2/inbound.c \
    $(HY2_TCP_SRC)
HY2_INC = $(shell find ../../src -type d -printf '-I%p ')
HY2_TCP_SRC = hy2_tcp_client.c ../../src/proto/hysteria2/hy2wire.c \
    ../../src/proto/quic/quic.c ../../src/proto/quic/qcssl.c
$(BUILD)/socks-udp-backend-test: socks_udp_backend_test.c socks_udp_backend.c socks_udp_transport.c datagram_routes.c binding_lease.c flow_metadata.c buffers.c operations.c ../../src/daemon/loop.c $(PROTOCOLS)/src/socks5/codec.c $(PROTOCOLS)/src/socks5/outbound.c $(wildcard *.h) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -UNDEBUG socks_udp_backend_test.c socks_udp_backend.c socks_udp_transport.c datagram_routes.c binding_lease.c flow_metadata.c buffers.c operations.c ../../src/daemon/loop.c $(PROTOCOLS)/src/socks5/codec.c $(PROTOCOLS)/src/socks5/outbound.c $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/socks-udp-backend-negative-test: socks_udp_backend_negative_test.c socks_udp_backend.c socks_udp_transport.c binding_lease.c flow_metadata.c buffers.c operations.c ../../src/daemon/loop.c $(PROTOCOLS)/src/socks5/codec.c $(PROTOCOLS)/src/socks5/outbound.c $(wildcard *.h) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -UNDEBUG socks_udp_backend_negative_test.c socks_udp_backend.c socks_udp_transport.c binding_lease.c flow_metadata.c buffers.c operations.c ../../src/daemon/loop.c $(PROTOCOLS)/src/socks5/codec.c $(PROTOCOLS)/src/socks5/outbound.c $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/socks-udp-contract-test: socks_udp_contract_test.c socks_udp_backend.c socks_udp_transport.c binding_lease.c flow_metadata.c buffers.c operations.c ../../src/daemon/loop.c $(PROTOCOLS)/src/socks5/codec.c $(PROTOCOLS)/src/socks5/outbound.c $(wildcard *.h) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -UNDEBUG socks_udp_contract_test.c socks_udp_backend.c socks_udp_transport.c binding_lease.c flow_metadata.c buffers.c operations.c ../../src/daemon/loop.c $(PROTOCOLS)/src/socks5/codec.c $(PROTOCOLS)/src/socks5/outbound.c $(LDFLAGS) $(LDLIBS) -o $@
.PHONY: socks-outbound-udp-contract-test
socks-outbound-udp-contract-test: $(BUILD)/socks-udp-contract-test
	unshare -n sh -ec 'ip link set lo up; exec $(PYTHON) -B socks_udp_contract_test.py "$(abspath $(BUILD)/socks-udp-contract-test)"'
.PHONY: socks-outbound-udp-test
socks-outbound-udp-test: $(BUILD)/socks-udp-backend-test $(BUILD)/socks-udp-backend-negative-test
	@test -n "$(XRAY)" || { echo 'set XRAY to independent Xray binary' >&2; exit 2; }
	unshare -n sh -ec 'ip link set lo up; exec $(PYTHON) -B socks_udp_backend_xray_test.py "$(abspath $(BUILD)/socks-udp-backend-test)" "$(abspath $(BUILD)/socks-udp-backend-negative-test)" "$(XRAY)"'
$(BUILD)/socks-datagram-test: socks_datagram_test.c socks_datagram.c hy2_datagram.c datagram_routes.c datagram.c binding_lease.c flow_metadata.c buffers.c operations.c resolver.c ../../src/daemon/loop.c ../../src/proto/hysteria2/hy2wire.c $(PROTOCOLS)/src/socks5/codec.c $(wildcard *.h) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -I../../src/proto/hysteria2 -UNDEBUG \
	    socks_datagram_test.c socks_datagram.c hy2_datagram.c datagram_routes.c datagram.c binding_lease.c flow_metadata.c buffers.c operations.c resolver.c ../../src/daemon/loop.c ../../src/proto/hysteria2/hy2wire.c $(PROTOCOLS)/src/socks5/codec.c $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/hy2-datagram-backend-test: hy2_datagram_backend_test.c hy2_datagram_backend.c \
    hy2_datagram_backend_io.c binding_lease.c flow_metadata.c buffers.c operations.c \
    ../../src/daemon/loop.c $(HY2_TCP_SRC) $(wildcard *.h) \
    $(NGTCP2_LIB) $(WOLFSSL_SERVER_LIB) | $(BUILD)
	@test -r "$(NGTCP2_LIB).cflags" -a -r "$(WOLFSSL_SERVER_LIB).cflags"
	@grep -Eq -- '(^|[[:space:]])-DSTEER_WOLFSSL_POSIX_TIME_SAFE=1([[:space:]]|$$)' "$(WOLFSSL_SERVER_LIB).cflags"
	$(CC) $(CPPFLAGS) $(CFLAGS) $(HY2_INC) -UNDEBUG \
	    $$(cat "$(NGTCP2_LIB).cflags" "$(WOLFSSL_SERVER_LIB).cflags") \
	    hy2_datagram_backend_test.c hy2_datagram_backend.c hy2_datagram_backend_io.c \
	    binding_lease.c flow_metadata.c buffers.c operations.c ../../src/daemon/loop.c $(HY2_TCP_SRC) \
	    "$(NGTCP2_LIB)" "$(WOLFSSL_SERVER_LIB)" $(LDFLAGS) $(LDLIBS) -lm -o $@
$(BUILD)/hy2-tcp-client-test: hy2_tcp_client_test.c hy2_tcp_client.h $(HY2_TCP_SRC) \
    ../../src/proto/hysteria2/hy2wire.h ../../src/proto/quic/quic.h ../../src/proto/quic/qcssl.h \
    $(NGTCP2_LIB) $(WOLFSSL_SERVER_LIB) $(wildcard $(NGTCP2_LIB).cflags $(WOLFSSL_SERVER_LIB).cflags) | $(BUILD)
	@test -r "$(NGTCP2_LIB).cflags" -a -r "$(WOLFSSL_SERVER_LIB).cflags"
	@grep -Eq -- '(^|[[:space:]])-DSTEER_WOLFSSL_POSIX_TIME_SAFE=1([[:space:]]|$$)' "$(WOLFSSL_SERVER_LIB).cflags"
	$(CC) $(CPPFLAGS) $(CFLAGS) $(HY2_INC) -UNDEBUG \
	    $$(cat "$(NGTCP2_LIB).cflags" "$(WOLFSSL_SERVER_LIB).cflags") \
	    $(HY2_TCP_SRC) hy2_tcp_client_test.c "$(NGTCP2_LIB)" "$(WOLFSSL_SERVER_LIB)" \
	    $(LDFLAGS) $(LDLIBS) -lm -o $@
$(BUILD)/hy2-udp-client-test: hy2_udp_client_test.c hy2_datagram_backend_io.c hy2_datagram_backend_io.h hy2_tcp_client.h $(HY2_TCP_SRC) \
    ../../src/proto/hysteria2/hy2wire.h ../../src/proto/quic/quic.h ../../src/proto/quic/qcssl.h \
    $(NGTCP2_LIB) $(WOLFSSL_SERVER_LIB) $(wildcard $(NGTCP2_LIB).cflags $(WOLFSSL_SERVER_LIB).cflags) | $(BUILD)
	@test -r "$(NGTCP2_LIB).cflags" -a -r "$(WOLFSSL_SERVER_LIB).cflags"
	@grep -Eq -- '(^|[[:space:]])-DSTEER_WOLFSSL_POSIX_TIME_SAFE=1([[:space:]]|$$)' "$(WOLFSSL_SERVER_LIB).cflags"
	$(CC) $(CPPFLAGS) $(CFLAGS) $(HY2_INC) -UNDEBUG \
	    $$(cat "$(NGTCP2_LIB).cflags" "$(WOLFSSL_SERVER_LIB).cflags") \
	    -DSTEER_HY2_UDP_TEST $(HY2_TCP_SRC) hy2_datagram_backend_io.c hy2_udp_client_test.c "$(NGTCP2_LIB)" "$(WOLFSSL_SERVER_LIB)" \
	    $(LDFLAGS) $(LDLIBS) -lm -o $@
$(BUILD)/steer-prototype-hy2-fault: HY2_TEST_EXTRA = -DSTEER_PREPARE_WRAP_READ prepare_read_fault.c -Wl,--wrap=read -Wl,--wrap=__read_chk
$(BUILD)/steer-prototype-hy2-fault: prepare_read_fault.c
# Combined acceptance binary with explicit netns gates. Never part of all/Nano.
HY2_WG_TEST_HOSTS = $(BUILD)/steer-prototype-hy2-wg-netns $(BUILD)/named-hy2-peak-probe $(BUILD)/named-hy2-rx-probe
# Separate branch-only Full executable. Neither linking this target nor the
# document alone grants the named TLS tuple; startup opt-in is also required.
NAMED_TLS_HOST = $(BUILD)/steer-prototype-named-vless-tls
NAMED_TLS_PAUSE = $(BUILD)/named-vless-tls-pause-test
NAMED_TLS_SRC = host_worker.c tls_stream_backend.c $(addprefix ../../src/proto/tls/,tls13.c certverify.c reality.c chello.c ech.c)
$(BUILD)/named-tls-crypto.o: ../../src/lib/scrypto.c ../../src/lib/scrypto.h $(WOLFSSL_SERVER_LIB) $(WOLFSSL_SERVER_LIB).cflags | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(HY2_INC) -ffunction-sections -fdata-sections -Wno-switch \
	    $$(cat "$(WOLFSSL_SERVER_LIB).cflags") -c $< -o $@
$(NAMED_TLS_HOST) $(NAMED_TLS_PAUSE) $(BUILD)/named-tls-crypto.o: private CPPFLAGS += -DSTEER_PROTOTYPE_NAMED_VLESS_TLS
$(NAMED_TLS_HOST) $(NAMED_TLS_PAUSE): $(NAMED_TLS_SRC) $(BUILD)/named-tls-crypto.o $(NGTCP2_LIB).cflags
$(NAMED_TLS_HOST) $(NAMED_TLS_PAUSE): NAMED_TLS_INPUTS = $(NAMED_TLS_SRC) $(BUILD)/named-tls-crypto.o
$(HY2_WG_TEST_HOSTS) $(NAMED_TLS_HOST) $(NAMED_TLS_PAUSE): WG_BUILD_FLAGS = -DSTEER_PROTOTYPE_WG_NETNS -ffunction-sections -fdata-sections
$(HY2_WG_TEST_HOSTS) $(NAMED_TLS_HOST) $(NAMED_TLS_PAUSE): WG_BUILD_SRC = $(WG_NETNS_SRC)
$(HY2_WG_TEST_HOSTS) $(NAMED_TLS_HOST) $(NAMED_TLS_PAUSE): WG_LINK_FLAGS = -Wl,--gc-sections
$(HY2_WG_TEST_HOSTS) $(NAMED_TLS_HOST) $(NAMED_TLS_PAUSE): $(WG_NETNS_SRC)
$(NAMED_TLS_PAUSE): named_vless_verified_pause.c prepare_read_fault.c
$(NAMED_TLS_PAUSE): HY2_TEST_EXTRA = named_vless_verified_pause.c -Wl,--wrap=cert_verify_server_prepared,--wrap=steer_draft_vless_stream_backend_create \
    -DSTEER_PREPARE_WRAP_READ prepare_read_fault.c -Wl,--wrap=read,--wrap=__read_chk
$(BUILD)/named-hy2-peak-probe: HY2_TEST_EXTRA = -UNDEBUG named_hy2_peak_probe.c -Wl,--wrap=steer_hy2_tcp_write,--wrap=qc_stream_send,--wrap=qc_free
$(BUILD)/named-hy2-peak-probe: named_hy2_peak_probe.c
# Instrument allocations in the native client only, never inside QUIC, TLS, or libc.
$(BUILD)/rx32-client.o: hy2_tcp_client.c hy2_tcp_client.h ../../src/proto/hysteria2/hy2wire.h ../../src/proto/quic/quic.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(HY2_INC) -ffunction-sections -fdata-sections \
	    -Dmalloc=rx32_malloc -Dcalloc=rx32_calloc -c $< -o $@
$(BUILD)/named-hy2-rx-probe: HY2_TCP_SRC := $(subst hy2_tcp_client.c,$(BUILD)/rx32-client.o,$(HY2_TCP_SRC))
$(BUILD)/named-hy2-rx-probe: HY2_TEST_EXTRA = -UNDEBUG named_hy2_rx32_observer.c \
    -Wl,--wrap=qc_open,--wrap=steer_hy2_tcp_open,--wrap=steer_hy2_tcp_read,--wrap=steer_hy2_tcp_destroy,--wrap=qc_stream_grow_rx
$(BUILD)/named-hy2-rx-probe: named_hy2_rx32_observer.c $(BUILD)/rx32-client.o
HY2_HOSTS = $(BUILD)/steer-prototype-hy2 $(BUILD)/steer-prototype-hy2-fault $(HY2_WG_TEST_HOSTS) $(NAMED_TLS_HOST) $(NAMED_TLS_PAUSE)
$(BUILD)/named-hy2-terminal-peer: named_hy2_terminal_peer.c ../../src/proto/quic/quic.c ../../src/proto/quic/qcssl.c \
    ../../src/proto/quic/quic.h ../../src/proto/quic/qcssl.h $(NGTCP2_LIB) $(WOLFSSL_SERVER_LIB) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(HY2_INC) -DQC_WITH_ENDPOINT -UNDEBUG \
	    $$(cat "$(NGTCP2_LIB).cflags" "$(WOLFSSL_SERVER_LIB).cflags") \
	    $(filter %.c,$^) "$(NGTCP2_LIB)" "$(WOLFSSL_SERVER_LIB)" $(LDFLAGS) $(LDLIBS) -lm -o $@
.PHONY: named-hy2-terminal-test
named-hy2-terminal-test: $(BUILD)/steer-prototype-hy2-wg-netns $(BUILD)/named-hy2-terminal-peer
	@test -x "$(HY2_SERVER)" || { echo 'set HY2_SERVER to independent Hysteria CLI' >&2; exit 2; }
	unshare -n sh -ec 'ip link set lo up; exec $(PYTHON) -B named_hy2_terminal_test.py \
	    --core "$(abspath $<)" --hysteria-cli "$(abspath $(HY2_SERVER))" --terminal-peer "$(abspath $(word 2,$^))"'
# Opt-in: deterministic CA-read pause on the actual prepare worker, two real transports.
.PHONY: named-hy2-prepare-pair-test
named-hy2-prepare-pair-test: $(BUILD)/steer-prototype-hy2-fault
	@test -f "$(HY2_SERVER)" && test -x "$(HY2_SERVER)" || { echo 'set HY2_SERVER to independent Hysteria CLI' >&2; exit 2; }
	timeout --kill-after=5s 90s unshare -n sh -ec 'ip link set lo up; exec "$$@"' sh \
	    "$(PYTHON)" -EB named_hy2_prepare_pair_test.py --core "$(abspath $<)" --hysteria-cli "$(abspath $(HY2_SERVER))"
.PHONY: named-hy2-trust-reload-test
named-hy2-trust-reload-test: $(BUILD)/steer-prototype-hy2-wg-netns
	@test -x "$(HY2_SERVER)" || { echo 'set HY2_SERVER to independent Hysteria CLI' >&2; exit 2; }
	$(PYTHON) -B named_hy2_trust_reload_test.py --core "$(abspath $<)" --hysteria-cli "$(abspath $(HY2_SERVER))"
.PHONY: named-hy2-capacity-test
named-hy2-capacity-test: $(BUILD)/steer-prototype-hy2-wg-netns $(BUILD)/hy2-udp-client-test
	@test -x "$(HY2_SERVER)" || { echo 'set HY2_SERVER to independent Hysteria CLI' >&2; exit 2; }
	@set -e; for n in 16 24 32; do \
	    unshare -n sh -ec 'ip link set lo up; ulimit -n 192; $(PYTHON) -B prototype_hy2_outbound_test.py \
	        --core "$$1" --hysteria-cli "$$2" --capacity "$$3"; exec $(PYTHON) -B hy2_udp_client_test.py \
	        --client "$$4" --server "$$2" --quota "$$3"' sh "$(abspath $<)" "$(abspath $(HY2_SERVER))" "$$n" \
	        "$(abspath $(word 2,$^))"; \
	done
.PHONY: named-hy2-window-test
named-hy2-window-test: $(BUILD)/steer-prototype-hy2-wg-netns $(BUILD)/named-hy2-peak-probe
	@test -x "$(HY2_SERVER)" || { echo 'set HY2_SERVER to independent Hysteria CLI' >&2; exit 2; }
	@set -e; for n in 16 24 32; do \
	    sh named_hy2_peak.sh --core "$(abspath $<)" --hysteria-cli "$(abspath $(HY2_SERVER))" --n $$n --tx-kib 128; \
	    sh named_hy2_peak.sh --core "$(abspath $(word 2,$^))" --hysteria-cli "$(abspath $(HY2_SERVER))" --n $$n --tx-kib 128 --probe; \
	done
.PHONY: named-hy2-rx32-test
named-hy2-rx32-test: $(BUILD)/steer-prototype-hy2-wg-netns $(BUILD)/named-hy2-rx-probe
	@test -x "$(HY2_SERVER)" || { echo 'set HY2_SERVER to independent Hysteria CLI' >&2; exit 2; }
	@set -e; dir=$$(mktemp -d); trap 'rm -rf "$$dir"' EXIT; \
	for cohort in short long; do \
	    sh named_hy2_rx32_netns.sh --core "$(abspath $<)" --hysteria-cli "$(abspath $(HY2_SERVER))" --case "$$cohort"; \
	    sh named_hy2_rx32_netns.sh --core "$(abspath $(word 2,$^))" --hysteria-cli "$(abspath $(HY2_SERVER))" \
	        --case "$$cohort" --diag adaptive --events "$$dir/$$cohort"; \
	done; \
	sh named_hy2_rx32_netns.sh --core "$(abspath $(word 2,$^))" --hysteria-cli "$(abspath $(HY2_SERVER))" \
	    --case long --oom --diag adaptive --events "$$dir/oom"
# Opt-in only. Each fixture has its own loopback network and /proc PID view;
# kill-child also cleans up descendants on timeout. No host-network fallback.
NAMED_TLS_TEST_NS = timeout --kill-after=5s 180s unshare --net --mount --pid --fork --mount-proc \
    --propagation private --kill-child sh -ec 'ip link set lo up; exec "$$@"' sh
# No public networking or automatic downloads. The enhanced Full is needed to
# exercise the mutual exclusion on a binary which recognizes *both* options.
.PHONY: named-hy2-udp24-test named-hy2-udp24-prereqs
named-hy2-udp24-prereqs:
	@test -f "$(HYSTERIA_CLI)" && test -x "$(HYSTERIA_CLI)" || { echo 'set HYSTERIA_CLI to the local upstream Hysteria executable' >&2; exit 2; }
	@test -f "$(NANO_BIN)" && test -x "$(NANO_BIN)" || { echo 'set NANO_BIN to the local steer-nano executable' >&2; exit 2; }
named-hy2-udp24-test: named-hy2-udp24-prereqs $(BUILD)/steer-prototype-hy2-wg-netns $(NAMED_TLS_HOST) $(BUILD)/hy2-udp-client-test
	$(NAMED_TLS_TEST_NS) "$(PYTHON)" -EB named_hy2_udp24_test.py --core "$(abspath $(BUILD)/steer-prototype-hy2-wg-netns)" \
	    --tls-core "$(abspath $(NAMED_TLS_HOST))" --hysteria-cli "$(abspath $(HYSTERIA_CLI))" --nano "$(abspath $(NANO_BIN))" \
	    --native-probe "$(abspath $(BUILD)/hy2-udp-client-test)"

.PHONY: named-vless-verified-test named-vless-verified-xray-test named-vless-verified-guard-test \
    named-vless-verified-prereqs named-vless-verified-nano-prereq
named-vless-verified-test: named-vless-verified-xray-test named-vless-verified-guard-test
named-vless-verified-prereqs:
	@test -f "$(XRAY)" && test -x "$(XRAY)" || { echo 'set XRAY to a local Xray executable' >&2; exit 2; }
	@test -r "$(SDK)/include/steer/draft/provider_v1.h" && test -r "$(PROTOCOLS)/src/vless/outbound.c" || \
	    { echo 'set SDK and PROTOCOLS to the linked source checkouts' >&2; exit 2; }
	@for a in "$(NGTCP2_LIB)" "$(WOLFSSL_SERVER_LIB)"; do test -f "$$a" && test -r "$$a.cflags" || \
	    { echo 'NGTCP2_LIB and WOLFSSL_SERVER_LIB must name local archives with .cflags' >&2; exit 2; }; done
	@for cmd in "$(PYTHON)" openssl ip unshare timeout; do command -v "$$cmd" >/dev/null || \
	    { echo "missing prerequisite: $$cmd" >&2; exit 2; }; done
	@$(PYTHON) -EB -c 'import resource, sys; sys.exit(0 if resource.getrlimit(resource.RLIMIT_NOFILE)[0] >= 128 else "need soft NOFILE >= 128")'
named-vless-verified-nano-prereq:
	@test -f "$(NANO_BIN)" && test -x "$(NANO_BIN)" || { echo 'set NANO_BIN to the local steer-nano executable' >&2; exit 2; }
named-vless-verified-xray-test: named-vless-verified-prereqs named-vless-verified-nano-prereq $(NAMED_TLS_HOST) $(BUILD)/steer-prototype-hy2-wg-netns
	$(NAMED_TLS_TEST_NS) "$(PYTHON)" -EB named_vless_verified_test.py --core "$(abspath $(NAMED_TLS_HOST))" \
	    --base "$(abspath $(BUILD)/steer-prototype-hy2-wg-netns)" --nano "$(abspath $(NANO_BIN))" --xray "$(abspath $(XRAY))"
named-vless-verified-guard-test: named-vless-verified-prereqs $(NAMED_TLS_PAUSE)
	$(NAMED_TLS_TEST_NS) "$(PYTHON)" -EB named_vless_verified_guard_test.py --probe "$(abspath $(NAMED_TLS_PAUSE))" --xray "$(abspath $(XRAY))"

.PHONY: named-vless-verified-state-test
named-vless-verified-state-test: named-vless-verified-prereqs $(NAMED_TLS_HOST) $(NAMED_TLS_PAUSE) $(BUILD)/store-fault.so
	$(NAMED_TLS_TEST_NS) "$(PYTHON)" -EB named_vless_verified_state_test.py --core "$(abspath $(NAMED_TLS_HOST))" \
	    --probe "$(abspath $(NAMED_TLS_PAUSE))" --store-shim "$(abspath $(BUILD)/store-fault.so)" --xray "$(abspath $(XRAY))"
	$(NAMED_TLS_TEST_NS) "$(PYTHON)" -EB named_vless_verified_guard_test.py --durable --probe "$(abspath $(NAMED_TLS_PAUSE))" --xray "$(abspath $(XRAY))"

.PHONY: named-vless-capacity-test
named-vless-capacity-test: $(BUILD)/steer-prototype-hy2-wg-netns
	@test -x "$(XRAY)" -a -x "$(NANO_BIN)" || { echo 'set XRAY and NANO_BIN to local binaries' >&2; exit 2; }
	unshare -n sh -ec 'ip link set lo up; exec $(PYTHON) -B named_vless_capacity_test.py \
	    --core "$(abspath $<)" --nano "$(abspath $(NANO_BIN))" --xray "$(abspath $(XRAY))"'
$(HY2_HOSTS): $(HOST_SRC) $(HY2_SRC) prototype_main.c $(wildcard *.h) | $(BUILD)
	@test -r "$(NGTCP2_LIB).cflags" -a -r "$(WOLFSSL_SERVER_LIB).cflags"
	@grep -q -- '-DSTEER_WOLFSSL_SERVER' "$(WOLFSSL_SERVER_LIB).cflags"
	@grep -q -- '-DWOLFSSL_VALIDATE_ECC_IMPORT' "$(WOLFSSL_SERVER_LIB).cflags"
	@grep -Eq -- '(^|[[:space:]])-DSTEER_WOLFSSL_POSIX_TIME_SAFE=1([[:space:]]|$$)' "$(WOLFSSL_SERVER_LIB).cflags" || { echo 'rebuild wolfSSL archive with current POSIX time-safe profile' >&2; exit 2; }
	$(CC) $(CPPFLAGS) $(CFLAGS) $(HY2_INC) $(WG_BUILD_FLAGS) -DSTEER_PROTOTYPE_HY2 -DSTEER_PROTOTYPE_SOCKS_UDP -DQC_WITH_ENDPOINT \
	    $$(cat "$(NGTCP2_LIB).cflags" "$(WOLFSSL_SERVER_LIB).cflags") \
	    $(HOST_SRC) $(HY2_SRC) $(WG_BUILD_SRC) prototype_main.c $(NAMED_TLS_INPUTS) "$(NGTCP2_LIB)" "$(WOLFSSL_SERVER_LIB)" \
	    $(HY2_TEST_EXTRA) $(WG_LINK_FLAGS) $(LDFLAGS) $(LDLIBS) -lm -o $@
.PHONY: socks-managed-udp-test
socks-managed-udp-test: $(BUILD)/steer-prototype-hy2 $(BUILD)/steer-prototype
	@test -n "$(XRAY)" || { echo 'set XRAY to independent Xray binary' >&2; exit 2; }
	unshare -n sh -ec 'ip link set lo up; exec $(PYTHON) -B prototype_socks_udp_test.py "$(abspath $(BUILD)/steer-prototype-hy2)" "$(XRAY)" "$(abspath $(BUILD)/steer-prototype)"'
	unshare -n sh -ec 'ip link set lo up; exec $(PYTHON) -B prototype_socks_udp_persistence_test.py "$(abspath $(BUILD)/steer-prototype-hy2)"'
.PHONY: socks-managed-udp-http-persistence-test
socks-managed-udp-http-persistence-test: $(BUILD)/steer-prototype-hy2
	@test -n "$(UI_HOST)" -a -n "$(UI_ASSETS)" || { echo 'set UI_HOST and UI_ASSETS' >&2; exit 2; }
	unshare -n sh -ec 'ip link set lo up; exec $(PYTHON) -B prototype_socks_udp_persistence_test.py "$(abspath $(BUILD)/steer-prototype-hy2)" "$(UI_HOST)" "$(UI_ASSETS)"'
.PHONY: socks-managed-udp-outbound-test
socks-managed-udp-outbound-test: $(BUILD)/steer-prototype-hy2 $(BUILD)/steer-prototype
	@test -n "$(XRAY)" -a -n "$(UI_HOST)" -a -n "$(UI_ASSETS)" || { echo 'set XRAY UI_HOST UI_ASSETS' >&2; exit 2; }
	unshare -n sh -ec 'ip link set lo up; exec $(PYTHON) -B prototype_socks_udp_outbound_test.py "$(abspath $(BUILD)/steer-prototype-hy2)" "$(XRAY)" "$(UI_HOST)" "$(UI_ASSETS)" "$(abspath $(BUILD)/steer-prototype)"'
$(HY2_HOSTS): $(wildcard $(PROTOCOLS)/src/hysteria2/*.h $(PROTOCOLS)/src/hysteria2/*.inc) \
    ../../src/proto/quic/quic.h ../../src/proto/quic/qcssl.h ../../src/proto/hysteria2/hy2wire.h ../spec/spec.h \
    $(wildcard $(SDK)/include/steer/draft/*.h) ../../src/daemon/loop.h \
    $(PROTOCOLS)/src/socks5/codec.h $(PROTOCOLS)/src/socks5/outbound.h $(PROTOCOLS)/src/vless/inbound.h $(PROTOCOLS)/src/vless/outbound.h \
    $(if $(NGTCP2_LIB),$(NGTCP2_LIB) $(NGTCP2_LIB).cflags) $(if $(WOLFSSL_SERVER_LIB),$(WOLFSSL_SERVER_LIB) $(WOLFSSL_SERVER_LIB).cflags)
$(BUILD)/prototype-prepare-test: prototype_prepare_test.c prototype_prepare.c inbound_tls.c $(CONFIG_SRC) policy.c \
    ../../src/daemon/loop.c $(HY2_TCP_SRC) $(wildcard *.h) | $(BUILD)
	@test -r "$(NGTCP2_LIB).cflags" -a -r "$(WOLFSSL_SERVER_LIB).cflags"
	@grep -Eq -- '(^|[[:space:]])-DSTEER_WOLFSSL_POSIX_TIME_SAFE=1([[:space:]]|$$)' "$(WOLFSSL_SERVER_LIB).cflags" || { echo 'rebuild wolfSSL archive with current POSIX time-safe profile' >&2; exit 2; }
	$(CC) $(CPPFLAGS) $(CFLAGS) $(HY2_INC) -DQC_WITH_ENDPOINT -DSTEER_PROTOTYPE_HY2 -UNDEBUG \
	    $$(cat "$(NGTCP2_LIB).cflags" "$(WOLFSSL_SERVER_LIB).cflags") \
	    prototype_prepare_test.c prototype_prepare.c inbound_tls.c $(CONFIG_SRC) policy.c \
	    ../../src/daemon/loop.c $(HY2_TCP_SRC) \
	    "$(NGTCP2_LIB)" "$(WOLFSSL_SERVER_LIB)" $(LDFLAGS) $(LDLIBS) -lm -o $@

$(BUILD)/store-fault.so: store_fault.c | $(BUILD)
	$(CC) -O1 -std=c11 -Wall -Wextra -Werror -pedantic -shared -fPIC $< -o $@
store-fault-test: $(BUILD)/steer-prototype $(BUILD)/store-fault.so
	$(PYTHON) prototype_store_fault_test.py $(BUILD)/steer-prototype $(BUILD)/store-fault.so
.PHONY: store-fault-test

$(BUILD)/host-worker-test: host_worker.c host_worker_test.c host_worker.h cancel.h ../../src/daemon/loop.c | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) host_worker.c host_worker_test.c ../../src/daemon/loop.c $(LDFLAGS) $(LDLIBS) -o $@

$(BUILD)/host-worker-namespace-test: host_worker.c host_worker_namespace_test.c host_worker.h cancel.h ../../src/daemon/loop.c | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) host_worker.c host_worker_namespace_test.c ../../src/daemon/loop.c $(LDFLAGS) -Wl,--wrap=setns $(LDLIBS) -o $@

$(BUILD)/host-worker-registration-test: host_worker.c host_worker_registration_test.c host_worker.h cancel.h ../../src/daemon/loop.c | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) host_worker.c host_worker_registration_test.c ../../src/daemon/loop.c $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/host-worker-namespace-actual-test: host_worker.c host_worker_namespace_actual_test.c host_worker.h cancel.h ../../src/daemon/loop.c | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) host_worker.c host_worker_namespace_actual_test.c ../../src/daemon/loop.c $(LDFLAGS) $(LDLIBS) -o $@

.PHONY: store-crash-test recovery-test
store-crash-test: $(BUILD)/steer-prototype $(BUILD)/store-fault.so
	$(PYTHON) -B prototype_store_crash_test.py $(BUILD)/steer-prototype $(BUILD)/store-fault.so
recovery-test: store-fault-test store-crash-test $(BUILD)/steer-prototype-startup-signal
	$(PYTHON) -B prototype_test.py $(BUILD)/steer-prototype
	$(PYTHON) -B prototype_persistence_test.py $(BUILD)/steer-prototype
	$(PYTHON) -B prototype_startup_signal_test.py $(BUILD)/steer-prototype-startup-signal

# Optional, no host network, mounts, service installation or external disk.
POWER_TEST_KERNEL ?= /boot/vmlinuz
.PHONY: store-power-test
store-power-test: $(BUILD)/steer-prototype $(BUILD)/store-fault.so
	$(PYTHON) -B store_power_test.py $^ --kernel "$(POWER_TEST_KERNEL)"

.PHONY: socks-outbound-udp-guest-test
socks-outbound-udp-guest-test: $(BUILD)/socks-udp-contract-test $(BUILD)/socks-udp-backend-test $(BUILD)/socks-udp-backend-negative-test
	@test -n "$(XRAY)" || { echo 'set XRAY to independent Xray binary' >&2; exit 2; }
	$(PYTHON) -B socks_udp_guest_test.py "$(POWER_TEST_KERNEL)" "$(XRAY)" $^

.PHONY: wg-recovery-guest-test
wg-recovery-guest-test: $(BUILD)/steer-prototype-wg-netns $(BUILD)/steer-prototype $(BUILD)/wg-commit-fault.so
	$(PYTHON) -B wg_recovery_guest_test.py "$(POWER_TEST_KERNEL)" $^

# D1. Isolated host-side TLS 1.3, explicit server-enabled wolfSSL only.
D1_SRC = $(HOST_SRC) $(PROTOCOLS)/src/vless/mux.c $(PROTOCOLS)/src/vless/datagram.c vless_loopback.c
D1_HEADERS = lab_mux.inc $(wildcard *.h $(PROTOCOLS)/src/vless/*.h $(PROTOCOLS)/src/socks5/*.h)
D1_LEGACY = $(PROTOCOLS)/legacy/vless/src/proto/vless
$(BUILD)/vless-legacy-client: vless_legacy_client_test.c $(D1_LEGACY)/vless_proto.c $(D1_LEGACY)/vless_proto.h | $(BUILD)
	$(CC) $(CFLAGS) -UNDEBUG -I$(D1_LEGACY) $< $(D1_LEGACY)/vless_proto.c $(LDFLAGS) -o $@
$(BUILD)/vless-loopback-plain: $(D1_SRC) $(D1_HEADERS) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -DSTEER_LAB_VLESS_D1 $(D1_SRC) $(LDFLAGS) $(LDLIBS) -o $@
D1_TLS = lab_venc.c $(PROTOCOLS)/src/vless/encryption.c $(D1_LEGACY)/vision.c lab_tls.c lab_reality.c inbound_tls.c $(PROTOCOLS)/src/vless/reality.c $(BUILD)/named-tls-crypto.o
$(BUILD)/vless-loopback-tls: $(D1_SRC) $(D1_TLS) $(D1_HEADERS) $(WOLFSSL_SERVER_LIB) | $(BUILD)
	@test -s "$(WOLFSSL_SERVER_LIB).cflags"
	$(CC) $(CPPFLAGS) $(CFLAGS) -DSTEER_LAB_VLESS_D1 -DSTEER_LAB_VLESS_TLS -I$(D1_LEGACY) $$(cat "$(WOLFSSL_SERVER_LIB).cflags") \
	    $(D1_SRC) $(D1_TLS) $(LDFLAGS) -Wl,--gc-sections "$(WOLFSSL_SERVER_LIB)" $(LDLIBS) -lm -o $@
.PHONY: lab-vless-inbound-xray-test
lab-vless-inbound-xray-test: $(BUILD)/vless-loopback-plain $(BUILD)/vless-loopback-tls $(BUILD)/vless-legacy-client
	$(PYTHON) -B vless_inbound_xray_test.py --plain $(BUILD)/vless-loopback-plain \
	    --tls $(BUILD)/vless-loopback-tls --legacy $(BUILD)/vless-legacy-client --xray "$(XRAY)"
.PHONY: lab-vless-udp-guest-test
lab-vless-udp-guest-test: $(BUILD)/vless-loopback-plain $(BUILD)/vless-loopback-tls
	$(PYTHON) -B vless_udp_guest_test.py --kernel "$(POWER_TEST_KERNEL)" --xray "$(XRAY)" \
	    --plain $(BUILD)/vless-loopback-plain --tls $(BUILD)/vless-loopback-tls

D1_CLIENT = vless_reality_client_test.c $(D1_LEGACY)/vless_proto.c $(addprefix ../../src/proto/tls/,tls13.c certverify.c reality.c chello.c ech.c)
$(BUILD)/vless-reality-client: $(D1_CLIENT) $(BUILD)/named-tls-crypto.o $(WOLFSSL_SERVER_LIB) | $(BUILD)
	$(CC) $(CFLAGS) -UNDEBUG -I$(D1_LEGACY) $(HY2_INC) -ffunction-sections -fdata-sections \
	    $(D1_CLIENT) $(BUILD)/named-tls-crypto.o $(LDFLAGS) -Wl,--gc-sections "$(WOLFSSL_SERVER_LIB)" $(LDLIBS) -lm -o $@

.PHONY: lab-vless-variants-test
lab-vless-variants-test: $(BUILD)/vless-loopback-plain $(BUILD)/vless-loopback-tls $(BUILD)/vless-reality-client
	$(MAKE) -C ../.. BUILD="$(abspath $(BUILD))" LEGACY_WOLFSSL="$(abspath $(WOLFSSL_SERVER_LIB))" \
	    CFLAGS="$(filter-out -std=c11 -pedantic,$(CFLAGS))" "$(abspath $(BUILD))/vless-dialer-test"
	$(PYTHON) -B vless_variants_test.py --dialer $(BUILD)/vless-dialer-test --plain $(BUILD)/vless-loopback-plain --tls $(BUILD)/vless-loopback-tls --legacy $(BUILD)/vless-reality-client \
	    --xray "$(XRAY)" --sing "$(SING_BOX)"

# External GPL test inputs are loaded inside the disposable guest only.
.PHONY: awg-recovery-guest-test
awg-recovery-guest-test: $(BUILD)/steer-prototype-wg-netns $(BUILD)/steer-prototype $(BUILD)/wg-commit-fault.so
	@test -f "$(AWG_MODULE)" && test -x "$(AWG_TOOL)" || { echo "Set AWG_MODULE and AWG_TOOL"; exit 2; }
	$(PYTHON) -B wg_recovery_guest_test.py "$(POWER_TEST_KERNEL)" $^ "$(AWG_MODULE)" "$(AWG_TOOL)"

D4_LEGACY = $(PROTOCOLS)/legacy/proxy/src/proto/proxy
D4_SRC = proxy_loopback.c proxy_records.c $(PROTOCOLS)/src/proxy/inbound.c $(D4_LEGACY)/pxwire.c
$(BUILD)/proxy-loopback: $(D4_SRC) $(D1_TLS) $(D1_HEADERS) $(PROTOCOLS)/src/proxy/inbound.h $(WOLFSSL_SERVER_LIB) | $(BUILD)
	$(CC) -I../../src/proto/tls $(CPPFLAGS) $(CFLAGS) -ffunction-sections -fdata-sections -I$(D4_LEGACY) -I$(D1_LEGACY) \
	    -I../../src/proto/transport $$(cat "$(WOLFSSL_SERVER_LIB).cflags") \
	    $(D4_SRC) $(D1_TLS) $(LDFLAGS) -Wl,--gc-sections "$(WOLFSSL_SERVER_LIB)" $(LDLIBS) -lm -o $@
.PHONY: proxy-inbound-test
proxy-inbound-test: $(BUILD)/proxy-loopback
	$(PYTHON) -B proxy_inbound_test.py $< "$(XRAY)" "$(SING_BOX)"

# E2. Linux worker, local subscription file and offline package inventory.
MANAGED_SRC = $(HOST_SRC) prototype_main.c management_job.c management_network.c dns_wire.c \
    $(D1_LEGACY)/sub.c $(D1_LEGACY)/sublink.c $(D1_LEGACY)/vless_proto.c ../../src/proto/transport/trpath.c
# E4 links the Linux backend with the same loop, YAML and error implementation.
PAIR_SRC = $(filter-out prototype_main.c ../../src/daemon/loop.c ../../src/lib/% ../../src/third_party/%,$(MANAGED_SRC))
$(BUILD)/pair-managed.o: $(PAIR_SRC) $(wildcard *.h ../spec/*.h) | $(BUILD)
	$(CC) -I../../src/proto/tls $(CPPFLAGS) -I$(D1_LEGACY) -I../../src/proto/transport $(CFLAGS) \
	    -DSTEER_MANAGEMENT -DSTEER_SPEC_LEGACY -ffunction-sections -fdata-sections \
	    -r -nostdlib $(PAIR_SRC) -o $@

$(BUILD)/steer-prototype-managed: $(MANAGED_SRC) $(wildcard *.h) | $(BUILD)
	$(CC) -I../../src/proto/tls $(CPPFLAGS) -I$(D1_LEGACY) -I../../src/proto/transport $(CFLAGS) \
	    -DSTEER_MANAGEMENT -ffunction-sections -fdata-sections $(MANAGED_SRC) \
	    $(LDFLAGS) -Wl,--gc-sections $(LDLIBS) -o $@

.PHONY: lab-reality-record-test
lab-reality-record-test: $(BUILD)/reality-record-test
	$<
$(BUILD)/reality-record-test: reality_record_test.c lab_reality.c $(PROTOCOLS)/src/vless/reality.c $(D1_HEADERS) $(BUILD)/named-tls-crypto.o $(WOLFSSL_SERVER_LIB) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -UNDEBUG $$(cat "$(WOLFSSL_SERVER_LIB).cflags") \
	    reality_record_test.c $(PROTOCOLS)/src/vless/reality.c $(BUILD)/named-tls-crypto.o \
	    $(LDFLAGS) -Wl,--gc-sections "$(WOLFSSL_SERVER_LIB)" $(LDLIBS) -lm -o $@

.PHONY: lab-venc-record-test
lab-venc-record-test: $(BUILD)/venc-record-test
	$<
$(BUILD)/venc-record-test: venc_record_test.c lab_venc.c $(PROTOCOLS)/src/vless/encryption.c $(D1_HEADERS) $(BUILD)/named-tls-crypto.o $(WOLFSSL_SERVER_LIB) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -UNDEBUG $$(cat "$(WOLFSSL_SERVER_LIB).cflags") \
	    venc_record_test.c $(PROTOCOLS)/src/vless/encryption.c $(BUILD)/named-tls-crypto.o \
	    $(LDFLAGS) -Wl,--gc-sections "$(WOLFSSL_SERVER_LIB)" $(LDLIBS) -lm -o $@
