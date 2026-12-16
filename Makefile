# Native build for development and tests. Router builds are static musl via the
# same zig cross-toolchain splify already uses for its 29 architectures — added
# when there is something to ship, not before.
CFLAGS ?= -O2 -Wall -Wextra
BUILD  := build

# Версия — из того же файла, что читает build.sh: `steer --version` на собранном руками
# движке должен называть то же число, что окажется в имени пакета.
VERSION := $(shell cat VERSION 2>/dev/null || echo dev)
# Ревизия: чем эта сборка отличается от релиза с тем же номером версии. Версия между
# релизами не меняется, поэтому движок из релиза и движок из main через два коммита после
# него назывались одним числом — на стенде два разных бинарника отчитывались как
# «0.9.6-r1» (R-045/I-054). `--dirty` здесь, а не в build.sh: локальная сборка идёт по
# рабочему дереву с правками, релизная — по коммиту (см. комментарий там).
# Пустое значение, когда git недоступен: тогда define не даётся вовсе и работает честное
# умолчание из src/cli/cli.c, а не подставленное число.
REV     := $(shell git describe --tags --always --dirty 2>/dev/null)
DEFS    := -DSTEER_VERSION='"$(VERSION)"' $(if $(REV),-DSTEER_REV='"$(REV)"',)

# Списки исходников — из build/sources.mk, единственного места, где они перечислены
# (его же читают build.sh и build/build-ext.sh). Заголовки ядра — зависимостью целиком:
# список файлов сборки они не меняют, а пересобрать движок при их правке нужно всегда.
include build/sources.mk
CORE_HDR := $(wildcard $(addsuffix /*.h,$(CORE_DIRS) $(PROFILE_DIRS) $(THIRD_DIRS)))
# Точки входа модулей (src/modules, шаг 4 выпуска 1.10) — тоже расширенная часть: их main живёт
# только в разделяемой раскладке, и ни один статический профиль их не компилирует.
EXT_ALL_SRC := $(sort $(PLUGMGR_SRC) $(XS_COMMON_SRC) $(EXT_ROUTER_SRC) $(EXT_SERVER_SRC) $(TGWS_MODULE_SRC) $(HY2_MOD_SRC) $(PROXY_MOD_SRC) $(WARP_MOD_SRC) $(OBFS_MOD_SRC) src/proto/obfs/obfs.c $(wildcard src/modules/*.c) $(wildcard src/net1/*.c) $(wildcard src/plugkit/*.c))
# Модель для стендов, которые компонуют её отдельным списком: разбор спрашивает вид у реестра, поэтому
# вместе с моделью идут виды (src/kinds). Без awg.c: он тянет run_quiet из lib/run.c, а стенды
# подменяют run_quiet своим — awg.c берут только те, кому нужен сам вид awg (specmatch, awgmatch).
# Вид, которого в списке нет, у реестра остаётся записью отказа (см. src/kinds/kind.c).
# Дерево ruleset (src/lib/ir.c), которое kind_ops.emit вида block строит напрямую, уже
# в MODEL_SRC (build/sources.mk): без него компоновка падала бы на ir_rule/ir_x и соседях, даже
# если стенд emit не зовёт вовсе, — символ нужен компоновщику.
MODEL_KINDS := $(MODEL_SRC) $(filter-out src/kinds/awg.c,$(KINDS_BASE_SRC))
# -I на все каталоги слоёв — через override, чтобы `make CFLAGS=...` его не терял. Там же
# THIRD_DEFS — определения стороннего кода (libyaml, см. build/sources.mk).
#
# Сторонние файлы собираются ТЕМИ ЖЕ флагами и той же командой, что движок, без отдельных
# правил с приглушёнными предупреждениями: libyaml 0.2.5 чиста под -Wall -Wextra и у gcc 13, и
# у clang из NDK с глобальными флагами Soong и -Werror (проверено при переносе). Появится шум у
# новой версии компилятора — глушить его здесь флагами для LIBYAML_SRC, а не правкой upstream.
override CFLAGS += $(addprefix -I,$(INC_DIRS)) $(THIRD_DEFS)

.PHONY: all test clean ext-syntax ext-test libs-test libs-exports snapshot-record print-inc ndk-check
# The v3 nano profile uses the same source-linked core and revisioned control
# socket; it is not the legacy OpenWrt package or a second daemon implementation.
NANO ?= 0
ifeq ($(NANO),1)
all: nano
NANO_BUILD ?= $(abspath $(BUILD)/nano)
NANO_SDK ?= $(abspath ../plugin-sdk)
NANO_PROTOCOLS ?= $(abspath ../steer-protocols)
STRIP ?= strip
.PHONY: nano nano-test
nano:
	$(MAKE) -C experimental/provider BUILD=$(NANO_BUILD) SDK=$(NANO_SDK) PROTOCOLS=$(NANO_PROTOCOLS) \
		CFLAGS="-Os -std=c11 -Wall -Wextra -Werror -pedantic -ffunction-sections -fdata-sections" \
		LDFLAGS="-Wl,--gc-sections" $(NANO_BUILD)/steer-prototype
	cp $(NANO_BUILD)/steer-prototype $(NANO_BUILD)/steer-nano
	$(STRIP) --strip-unneeded $(NANO_BUILD)/steer-nano
nano-test: nano
	python3 -B experimental/provider/prototype_test.py $(NANO_BUILD)/steer-nano
	python3 -B experimental/provider/prototype_persistence_test.py $(NANO_BUILD)/steer-nano
	$(MAKE) -C experimental/provider BUILD=$(NANO_BUILD) SDK=$(NANO_SDK) PROTOCOLS=$(NANO_PROTOCOLS) \
		CFLAGS="-Os -std=c11 -Wall -Wextra -Werror -pedantic -ffunction-sections -fdata-sections" \
		LDFLAGS="-Wl,--gc-sections" $(NANO_BUILD)/vless-loopback $(NANO_BUILD)/socks-loopback
	python3 -B experimental/provider/prototype_vless_outbound_test.py --core $(NANO_BUILD)/steer-nano --fixture $(NANO_BUILD)/vless-loopback
	python3 -B experimental/provider/prototype_socks_outbound_test.py --core $(NANO_BUILD)/steer-nano --fixture $(NANO_BUILD)/socks-loopback --wire-cases
else ifeq ($(NANO),0)
all: $(BUILD)/steerd $(BUILD)/steer
else
$(error NANO must be 0 or 1)
endif


# Два бинарника, как в пакете (docs/architecture.md, раздел 4а, «Бинарники»): build/steerd — весь
# движок, build/steer — клиент сокета. Стенды зовут ./build/steer, как звали всегда: команды,
# которые не к демону (а без демона — любые), клиент отдаёт движку execv'ом, и steerd он берёт
# рядом с собой. Так каждый стенд заодно проверяет и путь «клиент → движок» с тем же выводом
# и кодом (снимок генератора — 118 вызовов apply --dry-run через клиент), а не только движок.
$(BUILD)/steerd: $(CORE_SRC) $(CORE_HDR) VERSION
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) $(DEFS) -o $@ $(CORE_SRC)

# Клиенту без steerd рядом делать нечего: зависимость порядка, чтобы `make build/steer` давал
# рабочую пару.
$(BUILD)/steer: $(CLIENT_SRC) src/lib/dmap_query.h src/platform/platform.h | $(BUILD)/steerd
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ $(CLIENT_SRC)

# Изолированный клиент и fake Unix socket: без сборки/запуска движка и сетевых правил.
.PHONY: client-delivery-test ctlcall-parse-test ctlcall-parse-asan
client-delivery-test: $(BUILD)/client-delivery-steer ctlcall-parse-test
	python3 tests/client-delivery.py $(BUILD)/client-delivery-steer
ctlcall-parse-test: $(BUILD)/ctlcall-parse-test
	$(BUILD)/ctlcall-parse-test
$(BUILD)/ctlcall-parse-test: tests/ctlcall-parse-test.c src/lib/ctlcall.c src/lib/ctlcall.h $(PLATFORM_SRC)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Wl,--wrap=malloc,--wrap=realloc,--wrap=strndup -o $@ tests/ctlcall-parse-test.c src/lib/ctlcall.c $(PLATFORM_SRC)
ctlcall-parse-asan:
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -g -O1 -fsanitize=address -fno-omit-frame-pointer -Wl,--wrap=malloc,--wrap=realloc,--wrap=strndup -o $(BUILD)/ctlcall-parse-asan tests/ctlcall-parse-test.c src/lib/ctlcall.c $(PLATFORM_SRC)
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 $(BUILD)/ctlcall-parse-asan
$(BUILD)/client-delivery-steer: tests/client-connect.c $(CLIENT_SRC) src/lib/ctlcall.h src/lib/dmap_query.h src/platform/platform.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Wl,--wrap=connect -o $@ tests/client-connect.c $(CLIENT_SRC)

# Серверная половина обфускации (VPS, server/install.sh и архив steer-obfs-<версия>-<арх>.tar.gz в build.sh):
# программа плагина obfs из тех же исходников (PROFILE_plug_obfs) — её команда obfs-server. Ядро (steerd)
# этой команды с 2.1 не несёт, клиент сокета build/steer — тем более; без своей цели установка из исходников
# клала на VPS бинарник, который отвечал «нет такой команды: obfs-server». Ни библиотек steer, ни wolfSSL
# программе не нужно: собирается системным cc без зависимостей.
.PHONY: obfs-server
obfs-server: $(BUILD)/obfs-server
$(BUILD)/obfs-server: $(PROFILE_plug_obfs) $(CORE_HDR) VERSION
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) $(DEFS) -o $@ $(PROFILE_plug_obfs)

# Сборка под Android — тот же движок и те же исходники, у которого только умолчание выбора
# платформы при запуске — телефон (-DSTEER_DEFAULT_PLATFORM=android, src/platform/platform.c):
# своё поле метки (биты 22-27, в 0-21 пишет netd), свои каталоги (/data/misc/steer) и
# приоритет ip rule ниже лестницы netd. Здесь она собирается хостовым компилятором ради стенда
# androidmatch и снимка; тот же вывод обязан давать и обычный build/steer с STEER_PLATFORM=android
# или --platform android — это сверяет tests/platmatch.sh. Настоящая сборка под телефон — не
# здесь (Android.bp).
$(BUILD)/steer-android: $(CORE_SRC) $(CORE_HDR) VERSION
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) $(DEFS) -DSTEER_DEFAULT_PLATFORM=android -o $@ $(CORE_SRC)

.PHONY: spec-source-test spec-source-netns-test dns-resolve-test
test: spec-source-test dns-resolve-test xsteer2-routing
dns-resolve-test: $(BUILD)/steer
	python3 -B tests/dns-resolve.py "$(abspath $(BUILD)/steer)"
spec-source-test: all
	python3 -B tests/spec-source.py "$(abspath $(BUILD)/steer)"
spec-source-netns-test: all
	unshare -n sh tests/spec-source/netns.sh "$(abspath $(BUILD)/steer)"

test: $(BUILD)/tgpickmatch $(BUILD)/clock64match $(BUILD)/loopfairmatch $(BUILD)/hy2rasmbudget hwid-order-test
test: all ext-syntax $(BUILD)/steer-android $(BUILD)/dnsmatch $(BUILD)/dupmatch $(BUILD)/dupconnmatch $(BUILD)/dupfragmatch $(BUILD)/specmatch $(BUILD)/specmatch-ext $(BUILD)/xswirematch $(BUILD)/xsconnmatch $(BUILD)/xsstreammatch $(BUILD)/tungromatch $(BUILD)/tunsteermatch $(BUILD)/spscmatch $(BUILD)/tunnelmatch $(BUILD)/hosttcpmatch $(BUILD)/tunnamematch $(BUILD)/xsconfmatch $(BUILD)/xslinkmatch $(BUILD)/xsroutematch $(BUILD)/chellomatch $(BUILD)/failovermatch $(BUILD)/helpersmatch $(BUILD)/rrkeepmatch $(BUILD)/runmatch $(BUILD)/irmatch $(BUILD)/irmatch-android $(BUILD)/dcmatch $(BUILD)/msgsplitmatch $(BUILD)/warmmatch $(BUILD)/upmatch $(BUILD)/tgwsfailmatch $(BUILD)/h2match $(BUILD)/grpcmatch $(BUILD)/xhupmatch $(BUILD)/wsmatch $(BUILD)/tls13readmatch $(BUILD)/certrootsmatch $(BUILD)/pqfallbackmatch $(BUILD)/submatch $(BUILD)/subfetchmatch $(BUILD)/httpmatch $(BUILD)/tarmatch $(BUILD)/hy2match $(BUILD)/pxsubmatch $(BUILD)/pxdialmatch $(BUILD)/trdialmatch $(BUILD)/fwmatch $(BUILD)/obfsmatch $(BUILD)/visionmatch $(BUILD)/outqmatch $(BUILD)/tlsprobematch $(BUILD)/diagsim $(BUILD)/hwidsum $(BUILD)/awgmatch $(BUILD)/awgmatch-android $(BUILD)/warpmatch $(BUILD)/evmatch $(BUILD)/srsunit $(BUILD)/procscanmatch $(BUILD)/modelmatch $(BUILD)/yamlmatch $(BUILD)/urltestmatch $(BUILD)/urltlsmatch $(BUILD)/nftvmap-tool $(BUILD)/rtnl-tool $(BUILD)/nftdump-tool $(BUILD)/nldonematch $(BUILD)/b3match $(BUILD)/subpq $(BUILD)/abihost $(BUILD)/abihost-static $(BUILD)/steerd-static $(BUILD)/pluginmodel $(BUILD)/pkhooks $(BUILD)/pkmatch $(BUILD)/pmkindmatch $(BUILD)/foprobematch $(BUILD)/tunfloodmatch $(BUILD)/hsdlmatch $(BUILD)/httpcspinmatch
	@$(BUILD)/hy2rasmbudget
	@$(BUILD)/clock64match
	@$(BUILD)/loopfairmatch
	@sh tests/run.sh
	@sh tests/gen.sh
	@sh tests/snapshot.sh
	@sh tests/v2match.sh
	@sh tests/mesh-client-diag.sh "$(BUILD)/steer"
	@sh tests/specschemamatch.sh
	@sh tests/tgwsmatch.sh
	@sh tests/proto-netns-cleanup.sh
	@BUILD=$(BUILD) sh tests/obfsserver.sh
	@BUILD=$(BUILD) sh tests/noforward.sh
	@BUILD=$(BUILD) sh tests/boxenv.sh
	@sh tests/climatch.sh
	@sh tests/errcodematch.sh
	@sh tests/dnsproxy.sh
	@python3 -B tests/dnsmap.py "$(BUILD)/steer"
	@sh tests/dnsgroups.sh
	@sh tests/dnsnft.sh
	@sh tests/dnsdead.sh
	@sh tests/applynft.sh
	@sh tests/v6ns.sh
	@sh tests/v6host.sh
	@sh tests/ingressns.sh
	@sh tests/torrentmatch.sh
	@sh tests/fw4torrentmatch.sh
	@sh tests/androidmatch.sh
	@sh tests/platmatch.sh
	@sh tests/supervisematch.sh
	@sh tests/ctlmatch.sh
	@$(MAKE) client-delivery-test
	@sh tests/pluginlimits.sh
	@sh tests/pluginkindmatch.sh
	@python3 tests/recheckmatch.py
	@if command -v go >/dev/null; then GOCACHE="$${GOCACHE:-$(abspath $(BUILD))/recheck-gocache}" go test tools/recheck-helper/*.go; else echo 'ReCheck: Go не установлен — тесты адаптера пропущены'; fi
	@sh tests/reroutematch.sh
	@sh tests/supdmatch.sh
	@sh tests/modhello.sh
	@sh tests/plugsvc.sh
	@sh tests/reconmatch.sh
	@sh tests/swapmatch.sh
	@sh tests/netrestart.sh
	@$(BUILD)/foprobematch no-child
	@sh tests/foprobe.sh
	@sh tests/watchevents.sh
	@sh tests/daemonmatch.sh
	@sh tests/diagmatch.sh
	@sh tests/statusmatch.sh
	@sh tests/buildmatch.sh
	@sh tests/abimatch.sh
	@sh tests/srsmatch.sh
	@sh tests/fit-output.sh
	@STEERD=$(BUILD)/steerd sh tests/output-sync.sh
	@python3 tests/fit-waste.py
	@$(BUILD)/srsunit
	@$(BUILD)/procscanmatch
	@$(BUILD)/modelmatch
	@$(BUILD)/pluginmodel
	@$(BUILD)/pkmatch
	@$(BUILD)/pmkindmatch
	@sh tests/srsgen.sh
	@sh tests/srsnft.sh
	@sh tests/vpsfetch.sh
	@$(BUILD)/dnsmatch
	@$(BUILD)/dupmatch
	@$(BUILD)/dupconnmatch
	@$(BUILD)/dupfragmatch
	@$(BUILD)/specmatch
	@$(BUILD)/specmatch-ext
	@$(BUILD)/failovermatch
	@$(BUILD)/helpersmatch
	@$(BUILD)/rrkeepmatch
	@$(BUILD)/runmatch
	@$(BUILD)/dcmatch
	@$(BUILD)/msgsplitmatch
	@$(BUILD)/warmmatch
	@$(BUILD)/upmatch
	@$(BUILD)/tgwsfailmatch
	@$(BUILD)/tgpickmatch
	@$(BUILD)/h2match
	@$(BUILD)/grpcmatch
	@$(BUILD)/xhupmatch
	@$(BUILD)/wsmatch
	@$(BUILD)/tls13readmatch
	@$(BUILD)/hsdlmatch
	@$(BUILD)/outqmatch
	@$(BUILD)/certrootsmatch
	@$(BUILD)/pqfallbackmatch
	@$(BUILD)/b3match
	@$(BUILD)/subpq
	@$(BUILD)/submatch
	@$(BUILD)/subfetchmatch
	@$(BUILD)/httpmatch
	@$(BUILD)/httpcspinmatch
	@$(BUILD)/tarmatch
	@$(BUILD)/hy2match
	@$(BUILD)/pxsubmatch
	@$(BUILD)/pxdialmatch
	@$(BUILD)/trdialmatch
	@$(BUILD)/fwmatch
	@$(BUILD)/obfsmatch
	@$(BUILD)/visionmatch
	@$(BUILD)/tlsprobematch
	@$(BUILD)/xswirematch
	@$(BUILD)/xsconnmatch
	@$(BUILD)/xsstreammatch
	@$(BUILD)/tungromatch
	@$(BUILD)/tunsteermatch
	@$(BUILD)/spscmatch
	@R=""; setarch $$(uname -m) -R true 2>/dev/null && R="setarch $$(uname -m) -R"; \
	if echo 'int main(void){return 0;}' | $(CC) -fsanitize=thread -x c - -o $(BUILD)/.tsanprobe 2>/dev/null && $$R $(BUILD)/.tsanprobe 2>/dev/null; then \
		$(MAKE) -s $(BUILD)/spscmatch-tsan && $$R $(BUILD)/spscmatch-tsan; \
	else echo "spscmatch-tsan: ПРОПУСК — компилятор или система не умеет -fsanitize=thread (это не падение)"; fi
	@$(BUILD)/tunnelmatch
	@$(BUILD)/fakeipadmissionmatch
	@$(BUILD)/tunreadermatch
	@$(BUILD)/tunnelmatch --spare-clock
	@$(BUILD)/tunnelmatch --host-bounds
	@$(BUILD)/hosttcpmatch
	@$(MAKE) --no-print-directory rtx-test
	@$(BUILD)/tunfloodmatch
	@$(BUILD)/tunnamematch
	@$(BUILD)/xsconfmatch
	@$(BUILD)/xslinkmatch
	@$(BUILD)/xsroutematch
	@$(BUILD)/chellomatch
	@sh tests/hwidmatch.sh
	@$(BUILD)/awgmatch
	@$(BUILD)/awgmatch-android
	@$(BUILD)/warpmatch
	@sh tests/awgns.sh
	@$(BUILD)/irmatch
	@$(BUILD)/irmatch-android
	@$(BUILD)/evmatch
	@$(BUILD)/yamlmatch
	@$(BUILD)/urltestmatch
	@$(BUILD)/urltlsmatch
	@sh tests/nftvmapmatch.sh
	@STEER=$(BUILD)/steer sh tests/wandevmatch.sh
	@BUILD=$(BUILD) sh tests/rtnlmatch.sh
	@BUILD=$(BUILD) sh tests/nftdumpmatch.sh
	@$(BUILD)/nldonematch
	@sh tests/groupsmatch.sh

# Перезапись снимка генератора (tests/snapshot.sh). Только когда ruleset меняется
# намеренно, и в том же коммите, что и изменение: иначе снимок перестаёт что-либо сторожить.
# Флаги -I для ручной сборки стенда (так их зовут шапки tests/*.c): cc $(make -s print-inc) ...
print-inc:
	@echo $(addprefix -I,$(INC_DIRS))

snapshot-record: all $(BUILD)/steer-android $(BUILD)/pkhooks
	@sh tests/snapshot.sh record

# Сборка под Android тем же NDK, что прошивка (Android.bp, bionic): ни стенды на хосте, ни
# QEMU-роутер (musl) не видят, чего нет в bionic, — так в origin/main однажды ушёл fopencookie.
# Гонять перед пушем. Скрипт живёт в дереве работы над Android-портом; нет его на машине — цель
# пропускается, а не падает.
#
# wolfSSL для телефона. В дереве прошивки она будет своим репозиторием (external/der-wolfssl, форк
# в der-exp — шаг 6 выпуска 1.10) с Android.bp из build/wolfssl/Android.bp.
# Пока форка нет, цель собирает ровно его: исходники того же выпуска, что у роутера (скачивание со
# сверкой суммы — build/wolfssl/fetch.sh, NDK_WOLFSSL переопределяет каталог готовых исходников),
# и тот Android.bp рядом с ними. Так проверяется то, что потом соберёт Soong, а не заменитель.
NDK_BPBUILD ?= /root/der-exp/android_vendor_der/tools/ndk-check/bpbuild.py
NDK_WOLFSSL ?= $(BUILD)/ndk/wolfssl-src
NDK_NGTCP2 ?= $(BUILD)/ndk/ngtcp2
ndk-check:
	@if [ ! -f "$(NDK_BPBUILD)" ]; then echo "ndk-check: нет $(NDK_BPBUILD) — пропуск"; exit 0; fi; \
	if [ ! -f "$(NDK_WOLFSSL)/wolfssl/wolfcrypt/settings.h" ] && ! sh build/wolfssl/fetch.sh "$(NDK_WOLFSSL)"; then \
		echo "ndk-check: нет исходников wolfSSL (не скачались, см. выше) — пропуск"; exit 0; fi; \
	if [ ! -f "$(NDK_NGTCP2)/lib/ngtcp2_brutal.c" ]; then sh build/ngtcp2/fetch.sh "$(NDK_NGTCP2)" || exit 1; fi; \
	cp build/ngtcp2/Android.bp "$(NDK_NGTCP2)/Android.bp" || exit 1; \
	cp build/wolfssl/Android.bp "$(NDK_WOLFSSL)/Android.bp"; \
	for a in aarch64 x86_64; do \
		python3 "$(NDK_BPBUILD)" --static --arch $$a --out $(BUILD)/ndk/$$a . "$(NDK_WOLFSSL)" "$(NDK_NGTCP2)" \
			-- steerd steer > $(BUILD)/ndk-$$a.log 2>&1 || \
			{ echo "ndk-check: $$a не собирается:"; grep -m5 'error:' $(BUILD)/ndk-$$a.log; exit 1; }; \
		echo "ndk-check: $$a — steerd и steer собираются"; \
	done

# Движок с файлом профиля extended: нужен стенду diagmatch. Вид туннеля tunnel:vless приходит из
# манифеста плагина (стенд называет ядру каталог plugins/ дерева), подкоманды плагина не нужны.
$(BUILD)/diagsim: $(CORE_SRC) $(CORE_HDR) src/profile/extended.c VERSION
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) $(DEFS) -o $@ $(CORE_SRC) src/profile/extended.c

.PHONY: hwid-order-test
hwid-order-test: $(BUILD)/steer $(BUILD)/steerd
	python3 -B tests/hwid-order.py $(BUILD)/steer

# SHA-256 движка против sha256sum оболочки. Отдельная цель, потому что стенду нужен ПОЛНЫЙ
# хеш: в самом идентификаторе он обрезан до двадцати знаков, и расхождение в старших байтах
# такой проверкой не поймать. Ни сети, ни криптобиблиотеки — файл вложенный и самодостаточный.
$(BUILD)/hwidsum: tests/hwidsum.c src/tools/hwid.c src/tools/hwid.h src/lib/jsonw.c src/lib/jsonw.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Wl,--wrap=malloc,--wrap=calloc,--wrap=realloc -o $@ tests/hwidsum.c src/tools/hwid.c src/lib/jsonw.c $(PLATFORM_SRC)

# Синтаксическая проверка расширенного движка (R-014/I-024). Полная сборка расширенной части идёт
# только в build.sh через docker с wolfSSL, поэтому локальный make test оставался зелёным,
# даже когда ext не компилировался вовсе — так в main пролез 654e4e6. -fsyntax-only ловит
# ровно тот класс ошибок (несуществующее имя, снесённое объявление). Заглушки заголовков
# библиотеки больше не нужны: протоколы видят только src/lib/scrypto.h, где её типов нет.
# Сам scrypto.c — единственный файл, который включает заголовки wolfSSL, — отсюда исключён:
# в `make test` библиотеки нет по построению, а компилирует его ext-test вместе с ней.
# Компоновку по-прежнему проверяет build.sh.
ext-syntax:
	@for f in $(filter-out $(CRYPTO_SRC),$(EXT_ALL_SRC)); do \
		$(CC) $(CFLAGS) -fsyntax-only $$f || exit 1; \
	done
	@echo "ext-syntax: расширенная часть компилируется"

# Стенды расширенной части, которым нужна НАСТОЯЩАЯ криптобиблиотека: векторы слоя примитивов
# (scryptomatch), xsloop (рукопожатие целиком), spokematch (освобождение ключей под ASan),
# hubmatch (арифметика записи в хабе, I-070) и остальные — список в tests/ext-test.sh. В `make
# test` они не входят — там библиотеки нет по построению (R-014, см. ext-syntax), а роутерная
# сборка ext идёт только docker'ом (build.sh), поэтому первые до запуска 42 не прогонялись ни
# разу и дали I-066/I-067 первым же прогоном. Цель закрывает разрыв (R-058): wolfSSL собирается
# из исходников той же версии и с теми же опциями, что у роутера (build/wolfssl), исходники —
# STEER_WOLFSSL или скачивание со сверкой суммы; не нашлись — ГРОМКИЙ пропуск, а не падение.
# Вся логика — в tests/ext-test.sh, как у прочих *.sh-стендов.
# Зависимости — не для сборки стендов самого ext-test (их он собирает сам), а для последнего шага,
# libs-test: tgwsmatch берёт каталог плагинов у $(BUILD)/pkhooks, specschemamatch и nestlong —
# $(BUILD)/steerd и $(BUILD)/steer. В чистом дереве (свежий worktree) без них ext-test падал
# «не собран», хотя код был в порядке.
ext-test: all $(BUILD)/pkhooks
	@BUILD=$(BUILD) CC="$(CC)" sh tests/ext-test.sh

# Разделяемая раскладка роутера (шаг 4 выпуска 1.10: libsteer.so, libsteer-wolfssl.so, steerd и
# модули) на хосте — тем же build/build-libs.sh, что кладёт файлы в пакеты, и с теми же исходниками
# wolfSSL, что ext-test. В `make test` не входит по той же причине, что ext-test (нужна
# библиотека); ext-test зовёт этот стенд последним шагом. Вся логика — в tests/libs-test.sh.
libs-test: all $(BUILD)/steer-android $(BUILD)/abihost $(BUILD)/pkhooks
	@BUILD=$(BUILD) CC="$(CC)" sh tests/libs-test.sh

# Переписать списки экспорта libsteer.so и libsteer-wolfssl.so по коду (build/libs-exports.sh).
# Нужен, когда модуль или steerd начал брать из libsteer новый символ: сборка раскладки скажет
# неопределённой ссылкой, `sh build/libs-exports.sh check` (его зовёт libs-test) — словами.
libs-exports:
	@BUILD=$(BUILD) CC="$(CC)" sh build/libs-exports.sh gen

# Подбор доменного правила проверяется отдельной программой, а не через движок: подбор
# сам — публичная функция резолвера (ruleset_match), а дотянуться до него иначе значило бы
# добавить в движок подкоманду ради теста. Резолвер (DNSD_SRC) линкуется отдельными
# объектами, как и модель (MODEL_SRC) — см. tests/dnsmatch.c.
$(BUILD)/dnsmatch: tests/dnsmatch.c $(DNSD_SRC) src/lib/dmap_query.h src/lib/utf8text.h src/lib/sindex.h src/lib/nftnl.h src/lib/ctnl.h \
                   src/lib/jsonw.c src/dnsd/dnsd_int.h src/dnsd/tabfmt.h $(MODEL_KINDS) src/model/spec.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Wl,--wrap=realloc -o $@ tests/dnsmatch.c $(DNSD_SRC) src/lib/jsonw.c $(MODEL_KINDS)

# Апстримы резолвера без сети (разбор адреса, спека, таблица, кэш): tests/dupmatch.c.
$(BUILD)/dupmatch: tests/dupmatch.c $(DNSD_SRC) src/dnsd/dup.h src/dnsd/dnsd_int.h src/dnsd/tabfmt.h \
                   src/lib/jsonw.c $(MODEL_KINDS) src/model/spec.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/dupmatch.c $(DNSD_SRC) src/lib/jsonw.c $(MODEL_KINDS) -lpthread

# Соединения апстримов в цикле событий (DoT, DoH/1.1, DoH/2, TCP) без сети: стенд линкуется с dup.c
# (объекты цикла — dupint.h) и подменяет слой TLS очередью записей — tests/dupconnmatch.c.
$(BUILD)/dupconnmatch: tests/dupconnmatch.c tests/unit.h $(DNSD_SRC) src/dnsd/dup.h src/dnsd/dupint.h src/dnsd/dnsd_int.h \
                       src/dnsd/doh2.h src/lib/jsonw.c $(MODEL_KINDS) src/model/spec.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/dupconnmatch.c $(DNSD_SRC) src/lib/jsonw.c $(MODEL_KINDS) -lpthread -Wl,--wrap=calloc

# ClientHello DoT/DoH двумя записями TLS (`fragment: true`): разрез, заголовки, пауза, ключ спеки и
# седьмое поле таблицы без сети — tests/dupfragmatch.c.
$(BUILD)/dupfragmatch: tests/dupfragmatch.c tests/unit.h $(DNSD_SRC) src/dnsd/dup.h src/dnsd/dupint.h src/dnsd/tabfmt.h \
                       src/lib/jsonw.c $(MODEL_KINDS) src/model/spec.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/dupfragmatch.c $(DNSD_SRC) src/lib/jsonw.c $(MODEL_KINDS) -lpthread

# Парсер конфигурации проверяется отдельной программой по той же причине: load_spec
# читает файл и зовёт die()/exit(2) на неверной спеке — перехватить это через подкоманду
# движка нельзя. load_spec ошибку возвращает (правило 5, docs/architecture.md, раздел 2), и
# стенд линкуется с парсером отдельным объектом (MODEL_SRC) — см. tests/specmatch.c.
# Таблица дата-центров Telegram — см. пояснение в самом стенде. Криптографию моста (гамму
# AES-CTR через src/lib/scrypto.h) стенд подменяет своими функциями sc_aesctr_*: настоящей
# библиотеки в `make test` нет по построению (см. ext-syntax).
$(BUILD)/dcmatch: tests/dcmatch.c src/proto/tgws/tgws.c src/lib/jsonw.c src/lib/evline.c src/lib/scrypto.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/dcmatch.c src/lib/jsonw.c src/lib/evline.c $(PLATFORM_SRC)

$(BUILD)/msgsplitmatch: tests/msgsplitmatch.c src/proto/tgws/tgws.c src/lib/jsonw.c src/lib/evline.c src/lib/scrypto.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/msgsplitmatch.c src/lib/jsonw.c src/lib/evline.c $(PLATFORM_SRC)

# Запас поднятых соединений — там же и по той же причине: warm_* статические.
$(BUILD)/warmmatch: tests/warmmatch.c src/proto/tgws/tgws.c src/lib/jsonw.c src/lib/evline.c src/lib/scrypto.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/warmmatch.c src/lib/jsonw.c src/lib/evline.c $(PLATFORM_SRC)

# Исходы пробы браузерным рукопожатием и то, как она их называет (I-272). Там же и по той же
# причине: bind_local и hello12_build статические. Срок пробы подменён секундой — с шестью
# настоящими прогон стоял бы полминуты на ожиданиях, а стенд смотрит не на длительность
# срока, а на то, чем он кончается.
$(BUILD)/tlsprobematch: tests/tlsprobematch.c src/proto/tls/tlsprobe.c src/proto/tls/reality.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -std=c11 -D_POSIX_C_SOURCE=200809L -DPROBE_TIMEOUT_S=1 -o $@ tests/tlsprobematch.c

# Освобождение соединения наверх: чем обозначено «дескриптора нет» (I-204). Там же и по той
# же причине: up_drop статическая.
$(BUILD)/upmatch: tests/upmatch.c src/proto/tgws/tgws.c src/lib/jsonw.c src/lib/evline.c src/lib/scrypto.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/upmatch.c src/lib/jsonw.c src/lib/evline.c $(PLATFORM_SRC)

# Пути отказа моста, которых прогон настоящего бинаря не достаёт: длинная строка списка
# запасных доменов, отказ источника случайности, отказ рукопожатия после разворота ключа
# (I-155, I-196, I-197), срок затишья сессии через веб-сокет и причины её конца. Там же и по
# той же причине: alt_init, ws_upgrade, tls_start и pump статические.
$(BUILD)/tgwsfailmatch: tests/tgwsfailmatch.c src/proto/tgws/tgws.c src/lib/jsonw.c src/lib/evline.c src/lib/scrypto.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/tgwsfailmatch.c src/lib/jsonw.c src/lib/evline.c $(PLATFORM_SRC)

$(BUILD)/specmatch: tests/specmatch.c $(MODEL_KINDS) src/kinds/awg.c src/model/spec.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/specmatch.c $(MODEL_KINDS) src/kinds/awg.c

# Тот же исходник, собранный КАК РАСШИРЕННЫЙ. Нужен потому, что виды выходов vless и
# xsteer в базовой сборке отвергаются реестром видов (и обязаны отвергаться — см.
# src/kinds/kind.c), а значит их положительные случаи в build/specmatch недостижимы: до
# появления этого бинарника kind=vless не проверялся здесь ни одной строкой, только комментарием.
# Один исходник, два бинарника, ветки стенда под его собственным ключом -DSPECMATCH_EXT — так
# «базовая отказывает» и «расширенная разбирает» проверяются одним файлом. Отказ базовой сборки
# даёт реестр видов, а не #ifdef в разборе: здесь виды расширенной части (KINDS_EXT_SRC)
# скомпонованы, в build/specmatch — нет.
$(BUILD)/specmatch-ext: tests/specmatch.c $(MODEL_KINDS) src/kinds/awg.c src/model/spec.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -DSPECMATCH_EXT -o $@ tests/specmatch.c $(MODEL_KINDS) src/kinds/awg.c

# Поддельный TCP проверяется в памяти: сборка и разбор сегмента, контрольные суммы и
# арифметика номеров — чистые функции без сокетов, поэтому стенд не требует ни сети, ни
# прав root. Циклы клиента и сервера сюда не входят намеренно — см. заголовок файла.
$(BUILD)/obfsmatch: tests/obfsmatch.c src/proto/obfs/obfs.c src/proto/obfs/obfs.h src/lib/jsonw.c src/lib/evline.c $(MODEL_KINDS) src/model/spec.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/obfsmatch.c src/lib/jsonw.c src/lib/evline.c $(MODEL_KINDS)

$(BUILD)/awgconf-test.o: src/lib/awgconf.c tests/awgconf-test.h src/kinds/awg.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -include tests/awgconf-test.h -c $< -o $@

# Выход kind=awg без ядра: разбор файла awg-quick, спека, побайтная сборка сообщений netlink.
# Модель (MODEL_SRC) линкуется отдельным объектом, src/kinds/awg.c — по-прежнему #include
# (вне пяти каталогов правила юнит-стендов, docs/architecture.md, раздел 4) — см. шапку
# tests/awgmatch.c.
# Дважды — роутерная и Android-сборка: у них разная метка сокета туннеля без via (0 против
# STEER_SELF_MARK). С ядром — tests/awgns.sh.
$(BUILD)/awgmatch: tests/awgmatch.c $(BUILD)/awgconf-test.o src/kinds/awg.c src/kinds/awgdev.c src/kinds/awg.h src/lib/nlbuf.h $(MODEL_KINDS) src/model/spec.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/awgmatch.c $(BUILD)/awgconf-test.o $(filter-out src/kinds/awgdev.c src/lib/awgconf.c,$(MODEL_KINDS))

# Модуль steer-warpbox без сети: группа kind: warp в спеке, JSON по пути, файл туннеля и маски I1
# через разбор awg ядра (tests/warpmatch.c).
$(BUILD)/warpmatch: tests/warpmatch.c src/kinds/awg.c src/kinds/awg.h src/proto/warp/wbconf.c src/proto/warp/wbconf.h \
                    src/proto/warp/wbjson.c src/proto/warp/wbmask.h src/proto/warp/wbpolicy.h src/proto/warp/wbexpand.c src/plugkit/pkjson.c \
                    $(MODEL_KINDS) src/model/spec.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/warpmatch.c src/kinds/awg.c src/proto/warp/wbconf.c src/proto/warp/wbjson.c \
		src/proto/warp/wbexpand.c src/plugkit/pkjson.c src/lib/jsonw.c $(MODEL_KINDS)

$(BUILD)/awgmatch-android: tests/awgmatch.c $(BUILD)/awgconf-test.o src/kinds/awg.c src/kinds/awgdev.c src/kinds/awg.h src/lib/nlbuf.h $(MODEL_KINDS) src/model/spec.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -DSTEER_DEFAULT_PLATFORM=android -o $@ tests/awgmatch.c $(BUILD)/awgconf-test.o $(filter-out src/kinds/awgdev.c src/lib/awgconf.c,$(MODEL_KINDS))

# Виды — объектами (без awg.c и без парсера: стенд подменяет load_spec своей спекой). С
# src/lib/ir.c — тем же доводом, что у MODEL_KINDS: emit видов зовёт ir_* на
# компоновке, даже когда стенд их не вызывает (модели стенд не компонует, поэтому отдельно). И с
# src/lib/module.c: реестр плагинов (kinds/plugin.c) спрашивает версию ядра. И с
# YAML_SRC: реестр плагинов (kinds/plugin.c) читает манифесты и схемы тем же разбором, что спеку.
FAILOVERMATCH_KINDS := $(filter-out src/kinds/awg.c src/kinds/awgdev.c,$(KINDS_BASE_SRC)) src/lib/ir.c src/lib/module.c $(YAML_SRC)

# Модель v2 и перевод спеки v1 (src/model/v1.c, src/kinds/group.c): каналы → правила, списки,
# клиенты; пул devices → группа — модулями модели, без движка: см. шапку tests/modelmatch.c. С
# awg.c — как у specmatch: перевод отвечает и за отказ пула у kind=awg.
$(BUILD)/modelmatch: tests/modelmatch.c tests/unit.h tests/memcap.h $(MODEL_KINDS) src/kinds/awg.c $(CORE_HDR)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Wl,--wrap=spec_check_outputs -o $@ tests/modelmatch.c $(MODEL_KINDS) src/kinds/awg.c

# Хуки официальных плагинов без сети (tests/pkhooks.c): программа bin/<id> каталога плагинов стендов ядра
# (tests/plugroot.sh) — check и expand те же, что у настоящих программ протоколов.
PKHOOKS_SRC := src/plugkit/plugkit.c src/plugkit/pkjson.c src/plugkit/pktun.c src/proto/xsteer/xshook.c \
               src/proto/tgws/tghook.c src/proto/warp/wbexpand.c src/lib/jsonw.c src/lib/evline.c $(PLATFORM_SRC) src/lib/err.c
$(BUILD)/pkhooks: tests/pkhooks.c $(PKHOOKS_SRC) $(wildcard src/plugkit/*.h)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/pkhooks.c $(PKHOOKS_SRC)

$(BUILD)/tgpickmatch: tests/tgpickmatch.c src/modules/main_tgws.c $(PKHOOKS_SRC) src/lib/monotime.h tests/unit.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Wl,--wrap=waitpid,--wrap=posix_spawn,--wrap=posix_spawn_file_actions_addopen,--wrap=pthread_create,--wrap=sleep,--wrap=clock_gettime -o $@ tests/tgpickmatch.c src/modules/main_tgws.c $(PKHOOKS_SRC) -lpthread

# Сторона плагина в API ядра (src/plugkit): JSON, {conf}, ключи туннеля, точка входа (tests/pkmatch.c).
$(BUILD)/pkmatch: tests/pkmatch.c src/proto/vless/vlmain.c $(PKHOOKS_SRC) $(wildcard src/plugkit/*.h)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -ffunction-sections -fdata-sections -Wl,--gc-sections,--wrap=fputs,--wrap=calloc,--wrap=free \
		-o $@ $(filter %.c,$^)

# Хост стенда tests/abimatch.sh: настоящий загрузчик .so-плагинов (src/daemon/plugso.c) с циклом, подписчиками
# и моделью спеки, без демона (шапка tests/abihost.c). Плагины стенда собирает сам стенд из tests/abi/plugin.c.
# Те же исходники статически (-static): статическая сборка обязана честно отказывать (abimatch.sh, п. 9);
# steerd-static — весь движок статически, как телефон и мини-сборки.
$(BUILD)/abihost-static: tests/abihost.c src/daemon/plugso.c src/daemon/loop.c src/daemon/gaiw.c src/daemon/state.c $(MODEL_KINDS) src/kinds/awg.c $(CORE_HDR)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -static -o $@ tests/abihost.c src/daemon/plugso.c src/daemon/loop.c src/daemon/gaiw.c src/daemon/state.c $(MODEL_KINDS) src/kinds/awg.c 2>/dev/null

$(BUILD)/steerd-static: $(CORE_SRC) $(CORE_HDR) VERSION
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) $(DEFS) -static -o $@ $(CORE_SRC) 2>/dev/null

# Сторожевые проверки abimatch подменяют clock_gettime и pthread_create через --wrap. zig cc (стенды
# расширенной части) такого ключа не знает: там abihost собирается без них, abimatch эти стенды не запускают.
ABIHOST_TEST = $(if $(findstring zig,$(CC)),,-DSTEER_ABI_TEST -Wl,--wrap=clock_gettime,--wrap=pthread_create)
$(BUILD)/abihost: tests/abihost.c src/daemon/plugso.c src/daemon/loop.c src/daemon/gaiw.c src/daemon/state.c $(MODEL_KINDS) src/kinds/awg.c $(CORE_HDR)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) $(ABIHOST_TEST) -o $@ tests/abihost.c src/daemon/plugso.c src/daemon/loop.c src/daemon/gaiw.c src/daemon/state.c $(MODEL_KINDS) src/kinds/awg.c -rdynamic

# Плагинная модель ядра (реестр манифестов, совместимость, помощник вида, {conf}) — тем же набором
# объектов, что у modelmatch; манифесты фальшивых плагинов стенд пишет сам во временный каталог.
$(BUILD)/pluginmodel: tests/pluginmodel.c src/tools/hwid.c src/lib/jsonw.c tests/unit.h tests/memcap.h $(MODEL_KINDS) src/kinds/awg.c $(CORE_HDR)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Wl,--wrap=realloc,--wrap=calloc,--wrap=pipe,--wrap=fork,--wrap=ydoc_free,--wrap=plugin_node_json,--wrap=rename,--wrap=strdup,--wrap=strndup -o $@ tests/pluginmodel.c src/tools/hwid.c src/lib/jsonw.c $(MODEL_KINDS) src/kinds/awg.c

# Обход /proc (src/lib/procscan.c): хвост длинной командной строки.
$(BUILD)/procscanmatch: tests/procscanmatch.c tests/unit.h src/lib/procscan.c src/lib/procscan.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Wl,--wrap=read -o $@ tests/procscanmatch.c src/lib/procscan.c

# Читатель наборов sing-box (src/model/srs.c) и раскладка канала с ними (srsplan.c) — модулями
# модели, без движка: см. шапку tests/srsunit.c.
$(BUILD)/srsunit: tests/srsunit.c tests/unit.h tests/memcap.h $(MODEL_KINDS) $(CORE_HDR)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Wl,--wrap=strdup,--wrap=fopen,--wrap=fstat -o $@ tests/srsunit.c $(MODEL_KINDS)

# Дерево набора правил (src/lib/ir.h): генератор проверяется запросами к дереву, а не текстом —
# см. шапку tests/irmatch.c. Модули компилятора линкуются с моделью отдельными объектами (само
# дерево приходит с моделью, MODEL_SRC). Дважды — роутер и телефон (цепочки на output).
IR_WRAP := -Wl,--wrap=fork,--wrap=waitpid,--wrap=malloc,--wrap=calloc,--wrap=realloc,--wrap=nfd_chain_rules
COMPILE_SRC := $(filter-out $(MODEL_SRC),$(filter src/compile/%,$(CORE_SRC)))
$(BUILD)/irmatch: tests/irmatch.c tests/unit.h tests/memcap.h $(COMPILE_SRC) $(MODEL_KINDS) $(CORE_HDR)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) $(IR_WRAP) -o $@ tests/irmatch.c $(COMPILE_SRC) $(MODEL_KINDS)

$(BUILD)/irmatch-android: tests/irmatch.c tests/unit.h tests/memcap.h $(COMPILE_SRC) $(MODEL_KINDS) $(CORE_HDR)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) $(IR_WRAP) -DSTEER_DEFAULT_PLATFORM=android -o $@ tests/irmatch.c $(COMPILE_SRC) $(MODEL_KINDS)

# Проход сторожа — автомат на цикле событий: с ним компонуются цикл (loop.c), ожидания
# (foprobe.c), рабочий поток имён (gaiw.c) и rtnetlink (rtnl.c). Всё, что из них полезло бы в
# ядро или в сеть, стенд подменяет швами failover_int.h.
FAILOVERMATCH_SRC := src/daemon/failover.c src/daemon/wandev.c src/daemon/loop.c src/daemon/foprobe.c src/daemon/gaiw.c src/lib/rtnl.c \
                     src/lib/nftdump.c src/lib/procscan.c src/daemon/fogroup.c src/daemon/exitview.c src/daemon/urltest.c src/lib/nftvmap.c \
                     src/daemon/folat.c
$(BUILD)/failovermatch: tests/failovermatch.c $(FAILOVERMATCH_SRC) src/daemon/daemon.h src/daemon/fogroup.h src/daemon/folat.h \
                        src/daemon/failover_int.h src/daemon/fostate.h src/daemon/foprobe.h src/daemon/gaiw.h \
                        src/daemon/loop.h src/lib/rtnl.h src/model/spec.h src/lib/err.c $(FAILOVERMATCH_KINDS)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Wl,--wrap=rtnl_device_path,--wrap=rtnl_put_path,--wrap=rtnl_default_devs,--wrap=nfv_map_read,--wrap=nfv_map_write,--wrap=getifaddrs,--wrap=freeifaddrs,--wrap=loop_now_ms,--wrap=rtnl_main6_routes,--wrap=nfv_ifnames_write,--wrap=strdup,--wrap=kind_helper_free,--wrap=loop_timer_set,--wrap=fospawn_start -o $@ tests/failovermatch.c $(FAILOVERMATCH_SRC) src/lib/err.c $(FAILOVERMATCH_KINDS) $(PLATFORM_SRC) -lpthread

# Пауза перезапуска, планы и остановка помощников. С утечками стенда и
# полученного по трубе плана разбирается отдельный прогон LeakSanitizer.
.PHONY: helpersmatch-asan
helpersmatch-asan:
	$(MAKE) BUILD=$(BUILD)/asan CFLAGS="-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer" $(BUILD)/asan/helpersmatch
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 $(BUILD)/asan/helpersmatch

$(BUILD)/helpersmatch: tests/helpersmatch.c src/daemon/helpers.c src/daemon/helpers.h src/daemon/supervise.c $(MODEL_KINDS) src/model/spec.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -DSTEER_HELPERS_FIXTURE -Wl,--wrap=strdup,--wrap=waitpid,--wrap=helpers_launch_free \
	    -Wl,--wrap=load_spec,--wrap=registry_assign -o $@ tests/helpersmatch.c src/daemon/helpers.c src/daemon/supervise.c $(MODEL_KINDS)

# Выбор записей conntrack по интервалам наборов (src/daemon/conns.c, rr_keep) — conns.c целиком.
$(BUILD)/rrkeepmatch: tests/rrkeepmatch.c src/daemon/daemon.h src/compile/groups.h src/model/spec.h src/daemon/conns.c src/daemon/rrkeep.h src/lib/ctnl.c src/lib/jsonw.c src/lib/nftdump.c
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Wl,--wrap=ctnl_evict_mark,--wrap=ctnl_evict_mark_keep,--wrap=nfd_set_elems,--wrap=realloc,--wrap=free -o $@ tests/rrkeepmatch.c src/daemon/conns.c src/lib/ctnl.c src/lib/jsonw.c src/lib/nftdump.c $(PLATFORM_SRC) -lpthread

# run()/run_quiet() — run.c целиком.
$(BUILD)/runmatch: tests/runmatch.c src/lib/run.c src/lib/run.h src/lib/monotime.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Wl,--wrap=poll -o $@ tests/runmatch.c src/lib/run.c -lpthread

# Проба ICMP сторожа (src/daemon/foprobe.c) одним вызовом — для tests/foprobe.sh (потери и задержки
# эхо-ответов в пространствах имён).
$(BUILD)/loopfairmatch: tests/loopfairmatch.c src/daemon/loop.c src/daemon/loop.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Wl,--wrap=waitpid,--wrap=epoll_create1 -o $@ tests/loopfairmatch.c src/daemon/loop.c

.PHONY: loopfd-test
test: loopfd-test
loopfd-test: $(BUILD)/loopfdmatch
	@$(BUILD)/loopfdmatch
$(BUILD)/loopfdmatch: tests/loopfdmatch.c tests/unit.h src/daemon/loop.c src/daemon/loop.h src/lib/monotime.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -UNDEBUG -Wl,--wrap=epoll_wait,--wrap=calloc -o $@ $(filter %.c,$^)

# Real ILP32 can use the same target/toolchain; injected time crosses LONG_MAX
# without changing system time. GC isolates helpers_now_ms from helper startup.
$(BUILD)/clock64match: tests/clock64match.c src/daemon/loop.c src/daemon/loop.h src/daemon/helpers.c src/daemon/helpers.h src/lib/monotime.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -ffunction-sections -fdata-sections -o $@ tests/clock64match.c src/daemon/loop.c src/daemon/helpers.c -Wl,--gc-sections -Wl,--wrap=clock_gettime -Wl,--wrap=timerfd_settime

$(BUILD)/foprobematch: tests/foprobematch.c src/daemon/foprobe.c src/daemon/foprobe.h src/daemon/loop.c \
                       src/daemon/loop.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Wl,--wrap=loop_child,--wrap=waitpid -o $@ tests/foprobematch.c src/daemon/foprobe.c src/daemon/loop.c

# Замер urltest (src/daemon/urltest.c): свой цикл и ответчики на 127.0.0.1 — см. шапку стенда.
$(BUILD)/urltestmatch: tests/urltestmatch.c src/daemon/urltest.c src/daemon/urltest.h src/kinds/grpurl.c \
                       src/kinds/grpurl.h src/daemon/loop.c src/daemon/gaiw.c
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/urltestmatch.c src/daemon/urltest.c src/kinds/grpurl.c src/daemon/loop.c \
		src/daemon/gaiw.c -lpthread

# Hello замера по https:// (src/proto/tls/urltls.c): ALPN только http/1.1 через носитель alpn_http11.
# Модуль линкуется со стендом (без #include .c): замер заводится публичным urltls_start.
$(BUILD)/urltlsmatch: tests/urltlsmatch.c src/proto/tls/urltls.c src/proto/tls/urltls.h src/proto/tls/reality.h src/proto/tls/tlswait.h src/lib/monotime.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/urltlsmatch.c src/proto/tls/urltls.c -lpthread

# Карта вердиктов balance по netlink (src/lib/nftvmap.c) — инструмент стенда tests/nftvmapmatch.sh.
$(BUILD)/nftvmap-tool: tests/nftvmap-tool.c src/lib/nftvmap.c src/lib/nftvmap.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/nftvmap-tool.c src/lib/nftvmap.c

# Выбор шлюза по сообщениям ядра, без сокетов и сетевого пространства.
.PHONY: iface-gateway-test
iface-gateway-test: $(BUILD)/gatewaymatch
	$(BUILD)/gatewaymatch
test: iface-gateway-test
$(BUILD)/gatewaymatch: tests/gatewaymatch.c src/lib/rtnl.c src/lib/rtnl.h src/lib/rtnl_internal.h src/lib/nlbuf.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/gatewaymatch.c src/lib/rtnl.c

# Дампы ядра по netlink (src/lib/rtnl.c) — инструмент стенда tests/rtnlmatch.sh.
$(BUILD)/rtnl-tool: tests/rtnl-tool.c src/lib/rtnl.c src/lib/rtnl.h src/lib/nlbuf.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/rtnl-tool.c src/lib/rtnl.c

# Дампы nftables по netlink (src/lib/nftdump.c) — инструмент стенда tests/nftdumpmatch.sh.
$(BUILD)/nftdump-tool: tests/nftdump-tool.c src/lib/nftdump.c src/lib/nftdump.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/nftdump-tool.c src/lib/nftdump.c

# Конец дампа netlink у читателей ядра steer (nftdump, nftvmap, rtnl, ctnl) — на подставном ядре:
# sendto и recv подменяются ключами компоновщика, исходники собираются как есть (шапка стенда).
$(BUILD)/nldonematch: tests/nldonematch.c src/lib/nftdump.c src/lib/nftvmap.c src/lib/rtnl.c src/lib/ctnl.c src/lib/nftnl.c src/lib/nlbuf.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Wl,--wrap=sendto,--wrap=sendmsg,--wrap=recv,--wrap=__recv_chk -o $@ tests/nldonematch.c src/lib/nftdump.c src/lib/nftvmap.c src/lib/rtnl.c src/lib/ctnl.c src/lib/nftnl.c

# Зависимость выхода от чужого firewall: fw_check судит о конфигурации по тексту дампа
# nft, и проверить эвристику можно только примерами. Стенд включает исходник движка и
# подменяет popen на чтение из памяти — см. tests/fwmatch.c.
$(BUILD)/fwmatch: tests/fwmatch.c $(CORE_SRC) $(CORE_HDR)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Wl,--wrap=rtnl_addrs6 -o $@ tests/fwmatch.c \
		$(filter-out src/daemon/main.c,$(CORE_SRC))

# Управление потоком HTTP/2 проверяется в памяти: h2.c общается с сетью только через
# struct h2_io, поэтому стенд подменяет его целиком. tls13.h, который h2.c тянет ради одной
# константы, криптобиблиотеки не требует: её типов в нём нет (src/lib/scrypto.h).
$(BUILD)/h2match: tests/h2match.c src/proto/tls/h2.c src/proto/tls/h2.h src/proto/tls/tls13.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/h2match.c

# Отказ сервера на выгрузку xhttp (stream-up, packet-up) обязан дойти до отправки (I-219):
# транспорт xhttp (trxhttp.c) включается целиком (up_drain статическая), остальные ярусы
# транспорта и h2.c настоящие и компонуются отдельно, TLS и Reality подменены — связь
# выгрузки голая, на сокетной паре. Подробности — в шапке стенда.
XHUPMATCH_SRC = src/proto/transport/trxmux.c src/proto/tls/h2.c src/proto/transport/transport.c src/proto/transport/trsec.c \
                src/proto/transport/trdial.c src/proto/transport/trgrpc.c src/proto/tls/roots.c \
                src/proto/transport/trws.c src/proto/transport/trupgrade.c src/proto/transport/trpath.c
$(addprefix $(BUILD)/,submatch subpq subfetchmatch pxsubmatch xhupmatch): \
    src/proto/vless/subjson.h src/proto/vless/sublink.h src/lib/utf8text.h
XH_SUB_SRC = src/proto/vless/sub.c src/proto/vless/sublink.c src/proto/vless/vless_proto.c
$(BUILD)/xhupmatch $(BUILD)/wsmatch $(BUILD)/grpcmatch: src/proto/transport/trxmux.h \
    src/proto/transport/trxhttp.c tests/trvenc-stub.c $(PLATFORM_SRC) src/platform/platform.h
$(BUILD)/xhupmatch: tests/xhupmatch.c src/proto/transport/trxhttp.c src/proto/transport/transport.h \
                    src/proto/tls/h2.h src/proto/vless/sublink.h $(XH_SUB_SRC) $(XHUPMATCH_SRC)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Wl,--wrap=calloc -o $@ tests/xhupmatch.c tests/trvenc-stub.c \
		$(XH_SUB_SRC) $(XHUPMATCH_SRC) $(PLATFORM_SRC) -lpthread

.PHONY: xhttp-wire-test
test: xhttp-wire-test
xhttp-wire-test: $(BUILD)/xhupmatch
	python3 -B tests/xhttp-wire.py $<
	python3 -B tests/xhttp-mux.py $<

# Конец потока grpc от сервера (issue 39): данные, отданные вместе с концевыми HEADERS и RST_STREAM одной
# записью, не теряются, а конец виден через transport_has_data. Тот же приём, что у xhupmatch: транспорт
# и h2.c настоящие и компонуются объектами (а не include .c: храповик tests/buildmatch.sh), связь голая на сокетной
# паре, TLS и Reality заглушены.
$(BUILD)/grpcmatch: tests/grpcmatch.c tests/plain-tls-stub.c src/proto/transport/trgrpc.c src/proto/transport/transport.h \
                    src/proto/tls/h2.h $(XHUPMATCH_SRC)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/grpcmatch.c tests/plain-tls-stub.c tests/trvenc-stub.c \
		$(XHUPMATCH_SRC) src/proto/transport/trxhttp.c $(PLATFORM_SRC) -lpthread

# Готовый TUN → VLESS → HTTP/2 или TCP. Вариант -tcp требует только петли Linux.
IDLE_SRC = tests/vless-idle.c tests/plain-tls-stub.c tests/trvenc-stub.c \
           src/tunnel/stack.c src/tunnel/fakeip.c src/tunnel/tun.c src/tunnel/rtx.c src/proto/vless/vldial.c \
           src/proto/vless/client.c src/proto/vless/vision.c src/proto/transport/trxhttp.c \
           $(XH_SUB_SRC) $(XHUPMATCH_SRC) $(PLATFORM_SRC)
$(BUILD)/vless-idle: $(IDLE_SRC) $(wildcard src/tunnel/*.h src/proto/transport/*.h src/proto/vless/*.h src/lib/*.h)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -UNDEBUG -DSTEER_HSDL_TEST -ffunction-sections -fdata-sections -Wl,--gc-sections \
		-Wl,--wrap=clock_gettime,--wrap=getsockopt,--wrap=send -o $@ $(IDLE_SRC) -lpthread

.PHONY: vless-idle-test vless-idle-tcp
test: vless-idle-test
$(BUILD)/xhupmatch $(BUILD)/wsmatch $(BUILD)/grpcmatch $(BUILD)/hosttcpmatch \
$(BUILD)/tunnelmatch $(BUILD)/tunfloodmatch: src/lib/tcpidle.h src/lib/monotime.h

vless-idle-test: $(BUILD)/vless-idle $(BUILD)/dupconnmatch
	$(BUILD)/vless-idle
	$(BUILD)/dupconnmatch --idle

vless-idle-tcp: $(BUILD)/vless-idle
	$< --tcp

# Транспорты ws и httpupgrade (trws.c, trupgrade.c, trpath.c; шаг 5 выпуска 1.10): кадры WebSocket
# в памяти, запрос Upgrade байт в байт против перехвата Xray, путь против net/url Go, ответ 101 и
# отказы, остаток за ответом — на настоящем сокете с security=none и сервером-стендом в потоке.
# Все ярусы транспорта компонуются настоящими, отдельными объектами (без #include .c), TLS и
# Reality подменены заглушками в самом стенде. Поверх tls и reality с настоящей библиотекой —
# vlessmatch в ext-test.
WSMATCH_SRC = src/proto/transport/trws.c src/proto/transport/trupgrade.c src/proto/transport/trpath.c \
              src/proto/transport/transport.c src/proto/transport/trsec.c src/proto/transport/trdial.c \
              src/proto/transport/trgrpc.c src/proto/transport/trxhttp.c src/proto/transport/trxmux.c src/proto/tls/h2.c \
              src/proto/tls/roots.c
# BLAKE3 против Go (lukechampine.com/blake3, как у Xray): src/lib/blake3.h самодостаточен, библиотеки нет.
$(BUILD)/b3match: tests/b3match.c src/lib/blake3.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/b3match.c

$(BUILD)/wsmatch: tests/wsmatch.c tests/trvenc-stub.c src/proto/transport/transport.h src/proto/transport/trpath.h \
                  src/proto/tls/h2.h $(WSMATCH_SRC)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/wsmatch.c tests/trvenc-stub.c $(WSMATCH_SRC) $(PLATFORM_SRC) -Wl,--wrap=recv -lpthread

# Чтение потока TLS не ждёт и не спрашивает poll (tls13.c, rbuf_fill). Стенд линкует настоящий tls13.c,
# а не заглушку, как прочие транспортные стенды; криптографию он не зовёт — служебные записи пропускаются без
# расшифровки, — и её ссылки оставлены неразрешёнными, чтобы не тянуть шифры ради стенда чтения.
# Хранилище корней по пути (I-217): библиотека корней подменена самим стендом, certverify.c — отдельным объектом.
$(BUILD)/certrootsmatch: tests/certrootsmatch.c tests/unit.h src/proto/tls/certverify.c src/proto/tls/certverify.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Isrc/lib -Isrc/proto/tls -o $@ tests/certrootsmatch.c src/proto/tls/certverify.c -Wl,--unresolved-symbols=ignore-all -Wl,--wrap=fread -lpthread

$(BUILD)/outqmatch: tests/outqmatch.c tests/unit.h src/lib/outq.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Isrc/lib -fno-builtin-memcpy -Wl,--wrap=memcpy,--wrap=time,--wrap=clock_gettime -o $@ tests/outqmatch.c

$(BUILD)/tls13readmatch: tests/tls13readmatch.c tests/unit.h src/proto/tls/tls13.c src/proto/tls/tls13.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Isrc/lib -Isrc/proto/tls -o $@ tests/tls13readmatch.c src/proto/tls/tls13.c \
	      -Wl,--unresolved-symbols=ignore-all -ldl

# Общий срок: настоящий tr_dial регистрирует socketpair через тестовый шов;
# TLS использует frozen ClientHello, хеш транскрипта заглушен.
$(BUILD)/hsdlmatch: tests/hsdlmatch.c tests/unit.h tests/chello-frozen.h src/proto/transport/trdial.c src/proto/transport/transport.h src/proto/tls/tls13.c src/proto/tls/tls13.h src/proto/tls/tls13_offered.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -DSTEER_HSDL_TEST -Isrc/lib -Isrc/proto/tls -Isrc/proto/transport -Itests -o $@ tests/hsdlmatch.c \
	      src/proto/transport/trdial.c src/proto/tls/tls13.c -Wl,--unresolved-symbols=ignore-all -lpthread -ldl

# Запасной путь при потере длинного ClientHello (tr_link_open): TLS и Reality — заглушки стенда, трогается
# только выбор Hello; tr_dial подменён самим стендом.
$(BUILD)/pqfallbackmatch: tests/pqfallbackmatch.c src/proto/transport/trsec.c src/proto/transport/transport.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/pqfallbackmatch.c src/proto/transport/trsec.c $(PLATFORM_SRC) -lpthread

# Разбор подписки — единственное место, куда в движок попадает чужой текст из интернета.
# Ни сети, ни криптобиблиотеки он не требует, поэтому стенд включает исходник напрямую и входит
# в обычный make test, в отличие от остальной расширенной части (см. ext-syntax).
# Разбор потока Vision — вторая точка, куда в движок попадают недоверенные байты от
# сервера. Ни сети, ни криптобиблиотеки он не требует, поэтому входит в обычный make test, как и
# разбор подписки; остальная расширенная часть доходит только до ext-syntax.
$(BUILD)/visionmatch: tests/visionmatch.c src/proto/vless/vision.c src/proto/vless/vision.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/visionmatch.c src/proto/vless/vision.c

# vless_proto.c — в предпосылках и в стенде: разбор подписки решает, ПРИГОДЕН ли
# идентификатор, а превращает его в 16 байт vless_proto.c, и правило у них одно (правило
# Xray по длине строки). Без этой строки правка вывода UUID не пересобирала стенд, то есть
# зелёный прогон ничего не значил бы. Библиотек файл не тянет — криптобиблиотеки здесь нет
# по построению (см. ext-syntax).
#
# trpath.c — отдельным объектом: путь ws и httpupgrade подписка отбраковывает тем же правилом, по
# которому транспорт собирает запрос (src/proto/transport/trpath.h), а сам файл — чистые строки.
$(BUILD)/submatch: tests/submatch.c src/proto/vless/sub.c src/proto/vless/sublink.c src/proto/vless/sublink.h \
                  src/model/nodesel.h \
                  src/proto/vless/vless.h src/proto/transport/vencp.h \
                  src/proto/vless/vless_proto.c src/proto/vless/vless_proto.h \
                  src/proto/transport/trpath.c src/proto/transport/trpath.h tests/memcap.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Itests -o $@ tests/submatch.c src/proto/vless/sublink.c src/proto/transport/trpath.c

# Постквантовые поля подписки (encryption, pqv / mldsa65Verify): tests/subpq.c, образцы значений Xray-core
# 26.9.9 — tests/sub-pq-samples.h. Библиотеки нет; sub.c линкуется объектом, а не включается (предел на
# стенды с #include .c из src — buildmatch).
$(BUILD)/subpq: tests/subpq.c tests/sub-pq-samples.h src/proto/vless/sub.c src/proto/vless/sublink.c src/proto/vless/vless.h \
                src/proto/transport/vencp.h src/proto/vless/vless_proto.c src/proto/transport/trpath.c
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Itests -o $@ tests/subpq.c src/proto/vless/sub.c src/proto/vless/sublink.c src/proto/vless/vless_proto.c \
		src/proto/transport/trpath.c

# Скачивание и обработка подписки. Стенд включает исходник и подставляет две вещи: свой
# run_quiet и поддельный curl в PATH (SHA-256 идентификатора устройства — свой, в hwid.c).
# Поэтому ни сети, ни криптобиблиотеки, ни docker он не требует и входит в обычный make test —
# при том что до переноса вся эта работа жила в оболочке объекта rpcd и не проверялась ничем.
$(BUILD)/subfetchmatch: tests/subfetchmatch.c src/proto/vless/subfetch.c src/proto/vless/subfetch.h src/lib/puff.c src/lib/puff.h \
                  src/lib/gz.c src/lib/gz.h src/proto/tls/httpc.h \
                  src/tools/hwid.c src/tools/hwid.h src/lib/jsonw.c src/lib/jsonw.h \
                  src/proto/vless/sub.c src/proto/vless/sublink.c src/proto/vless/vless.h src/proto/vless/vless_proto.c src/proto/vless/vless_proto.h \
                  src/proto/transport/trpath.c src/proto/transport/trpath.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/subfetchmatch.c src/lib/jsonw.c src/lib/puff.c src/lib/gz.c src/proto/vless/sublink.c src/proto/transport/trpath.c $(PLATFORM_SRC)

# HTTP/1.1-клиент libsteer (src/proto/tls/httpc.c) против настоящего сервера на сокете в самом стенде:
# Content-Length, chunked, переадресации, cookie, ETag, сроки, обрывы, тела в десятки мегабайт потоком.
# TLS подменён заглушками (криптобиблиотеки в make test нет); настоящий HTTPS — tests/httpsmatch.sh в
# make ext-test. Потоки сервера — -lpthread.
# Ожидание данных HTTPS в httpc.c — poll до срока, а не холостая петля (аудит 2.1.0, F2): настоящий http_get
# по https:// к серверу на петле, чтение TLS — настоящий tls13.c (записи ChangeCipherSpec — без криптографии);
# рукопожатие, запись и освобождение TLS подменены обёрткой компоновщика, вызовы чтения считаются.
$(BUILD)/httpcspinmatch: tests/httpcspinmatch.c tests/unit.h src/proto/tls/httpc.c src/proto/tls/httpc.h src/proto/tls/tls13.c src/proto/tls/tlswait.h src/lib/monotime.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Itests -o $@ tests/httpcspinmatch.c src/proto/tls/httpc.c src/proto/tls/tls13.c \
	      -Wl,--wrap=tls13_read_ref -Wl,--wrap=tls13_handshake_auth -Wl,--wrap=tls13_write -Wl,--wrap=tls13_free \
	      -Wl,--unresolved-symbols=ignore-all -lpthread -ldl

$(BUILD)/httpmatch: tests/httpmatch.c tests/unit.h src/proto/tls/httpc.c src/proto/tls/httpc.h src/proto/tls/tlswait.h src/lib/monotime.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Itests -o $@ tests/httpmatch.c src/proto/tls/httpc.c -Wl,--wrap=strdup,--wrap=strndup -lpthread

# Распаковка ustar+gzip (src/lib/untar.c, gz.c) на настоящих архивах tests/tarvec. SHA-256 файлов в
# распаковщике — sc_hash_* слоя scrypto; здесь (без криптобиблиотеки) стенд подставляет свои
# (TAR_STUB_HASH, считают независимым steer_sha256), в make ext-test он собирается с настоящим слоем.
$(BUILD)/tarmatch: tests/tarmatch.c tests/unit.h src/lib/untar.c src/lib/untar.h src/lib/gz.c src/lib/gz.h \
                   src/lib/puff.c src/tools/hwid.c src/tools/hwid.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Itests -DTAR_STUB_HASH -o $@ tests/tarmatch.c src/lib/untar.c src/lib/gz.c src/lib/puff.c \
		src/tools/hwid.c src/lib/jsonw.c $(PLATFORM_SRC)

# Провод hysteria2 и узлы (src/proto/hysteria2/hy2wire.c, hy2sub.c): целые QUIC, запрос
# авторизации QPACK и разбор ответа, TCPRequest/Response, UDPMessage, Salamander и BLAKE2b на
# векторах — ни сети, ни QUIC, ни криптобиблиотеки, поэтому входит в обычный make test.
$(BUILD)/hy2match: tests/hy2match.c src/proto/hysteria2/hy2wire.c src/proto/hysteria2/hy2wire.h \
                   src/proto/hysteria2/hy2sub.c src/proto/hysteria2/hy2.h tests/memcap.h $(LIBYAML_SRC)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Itests -Wl,--wrap=ftell -o $@ tests/hy2match.c src/proto/hysteria2/hy2wire.c src/proto/hysteria2/hy2sub.c $(LIBYAML_SRC)

# Разбор ссылок и подписки прокси (src/proto/proxy/pxsub.c) — без сети и криптографии, как submatch.
# sublink.c, sub.c, vless_proto.c и trpath.c — те же общие части, что у разбора vless.
$(BUILD)/pxsubmatch: tests/pxsubmatch.c tests/memcap.h src/proto/proxy/pxsub.c src/proto/proxy/proxy.h src/proto/proxy/pxwire.h \
                   src/proto/vless/sublink.c src/proto/vless/sub.c src/proto/vless/vless_proto.c src/proto/transport/trpath.c
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Itests -Wl,--wrap=ftell -o $@ tests/pxsubmatch.c src/proto/proxy/pxsub.c src/proto/vless/sublink.c \
		src/proto/vless/sub.c src/proto/vless/vless_proto.c src/proto/transport/trpath.c

# Дайлеры прокси (src/proto/proxy: trojan, http) через таблицы dialer_ops — транспорт и хеш подменены
# заглушками в стенде, поэтому без сети и криптобиблиотеки.
$(BUILD)/pxdialmatch: tests/pxdialmatch.c src/proto/proxy/pxdial.c src/proto/proxy/pxwire.c src/proto/proxy/pxtrojan.c src/proto/proxy/pxhttp.c src/proto/proxy/pxvmess.c src/proto/proxy/pxss.c src/proto/proxy/pxsocks.c \
                    src/proto/proxy/proxy.h src/proto/proxy/pxdial.h src/proto/proxy/pxwire.h src/lib/outq.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Itests -o $@ tests/pxdialmatch.c src/proto/proxy/pxdial.c src/proto/proxy/pxwire.c src/proto/proxy/pxtrojan.c src/proto/proxy/pxhttp.c src/proto/proxy/pxvmess.c src/proto/proxy/pxss.c src/proto/proxy/pxsocks.c -pthread

# Установление сокета до узла (trdial.c) по IPv4 и IPv6: литералы, имя только с AAAA, смешанный набор,
# кэш победителя с семейством, scope id, UDP (issue #7). Резолвер и connect подменены в самом стенде,
# сети наружу нет; без IPv6 на петле стенд пропускается вслух.
$(BUILD)/trdialmatch: tests/trdialmatch.c src/proto/transport/trdial.c src/proto/transport/transport.h tests/unit.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Isrc/proto/transport -Itests -o $@ tests/trdialmatch.c src/proto/transport/trdial.c -Wl,--wrap=setsockopt -pthread -ldl

# Арифметика провода xsteer: заголовок записи, вывод nonce, окно приёма, пределы
# соединения. Всё, что она считает, ломается МОЛЧА — пакет отбрасывается стеком той
# стороны, или не расшифровывается, или отвергается как повтор, и ни одного сообщения об
# этом нет. Ни сети, ни криптобиблиотеки стенд не требует (xswire.c намеренно без неё),
# поэтому он входит в обычный make test, как submatch и visionmatch.
$(BUILD)/xswirematch: tests/xswirematch.c src/proto/xsteer/xswire.c src/proto/xsteer/xswire.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ $(filter %.c,$^)

# Стенд поддельного соединения: порог мёртвого пути и учёт своей незанятости. Входит в обычный
# make test по той же причине, что xswirematch: ни сети, ни криптобиблиотеки — время приходит аргументом,
# а сокета у соединения в стенде нет вовсе.
$(BUILD)/xsconnmatch: tests/xsconnmatch.c src/proto/xsteer/xsconn.c src/proto/xsteer/xsconn.h src/proto/obfs/obfs.c src/proto/obfs/obfs.h src/lib/jsonw.c src/lib/evline.c
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/xsconnmatch.c src/proto/obfs/obfs.c src/lib/jsonw.c src/lib/evline.c $(MODEL_KINDS)

# Рамка записей по настоящему потоку TCP: границы записей, смещения (они же nonce) и досылка
# недописанного хвоста. Стенд входит в обычный make test по той же причине, что xswirematch:
# xsstream.c не требует ни криптобиблиотеки, ни сети — обстановка делается из socketpair. Проверять это
# на живом туннеле пришлось бы гигабайтом трафика, а ломается всё здесь молча.
$(BUILD)/xsstreammatch: tests/xsstreammatch.c src/proto/xsteer/xsstream.c src/proto/xsteer/xsstream.h src/proto/xsteer/xswire.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/xsstreammatch.c

# Склейка соседних сегментов в одну запись в устройство: что склеивается, что нет и какими
# байтами уезжает. В make test входит потому, что tun.c не требует ни криптобиблиотеки, ни сети, а
# обстановка делается из socketpair датаграммами — по одной на writev, поэтому видно и число
# записей, и их содержимое. Ошибка здесь либо портит поток клиента (склеили лишнее), либо тихо
# отключает выигрыш (не склеили ничего) — второе тут и случилось на живом прогоне.
$(BUILD)/tungromatch: tests/tungromatch.c src/tunnel/tun.c src/tunnel/tun.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/tungromatch.c $(PLATFORM_SRC)

# Программа раздачи в ядре (tun_steer_attach, R-146): настоящее устройство с несколькими очередями в своём
# сетевом пространстве, каждый пакет — в очереди того рабочего, которого назовёт tun_flow_owner. Без root — пропуск.
$(BUILD)/tunsteermatch: tests/tunsteermatch.c src/tunnel/tun.c src/tunnel/tun.h tests/unit.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/tunsteermatch.c src/tunnel/tun.c $(PLATFORM_SRC)

# Кольцо между читателем TUN и рабочими потоками стека (R-146): порядок, потеря при переполнении,
# побудка спящего. Второй раз то же под -fsanitize=thread: проверяются правила памяти, а не итог.
$(BUILD)/spscmatch: tests/spscmatch.c src/tunnel/spsc.h tests/unit.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/spscmatch.c -lpthread
$(BUILD)/spscmatch-tsan: tests/spscmatch.c src/tunnel/spsc.h tests/unit.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -fsanitize=thread -g -o $@ tests/spscmatch.c -lpthread

# Разбор пакетов туннеля VLESS на подменённом транспорте (I-320, I-321, I-322): стек
# (stack.c) включается целиком, дайлер VLESS (vldial.c) настоящий и компонуется отдельно, а
# соединение с узлом (vless_connect и transport_*) подменено, поэтому криптобиблиотека не нужна —
# её типов в заголовках нет (src/lib/scrypto.h), как у ext-syntax. Подробности — в шапке стенда.
# Второй половиной стенд включает пул узлов выхода (src/tunnel/pool.c) с поддельным протоколом под
# ним: обрыв связи с узлом — RST клиенту, порог молчания на сокете, замена мёртвого узла без
# перезапуска, раздача by. Молчание узла в сети — tests/run-silence.sh (root).
TUNNELMATCH_SRC = src/tunnel/tun.c src/tunnel/fakeip.c src/tunnel/rtx.c src/proto/vless/vless_proto.c src/proto/vless/vision.c \
                  src/proto/vless/vldial.c \
                  src/lib/jsonw.c src/lib/evline.c $(MODEL_KINDS)
.PHONY: rtx-test
rtx-test: $(BUILD)/rtxmatch $(BUILD)/rtxallocmatch
	$(BUILD)/rtxmatch
	$(BUILD)/rtxallocmatch

$(BUILD)/rtxmatch: tests/rtx.c src/tunnel/rtx.c src/tunnel/rtx.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/rtx.c src/tunnel/rtx.c

$(BUILD)/rtxallocmatch: tests/rtxallocmatch.c src/tunnel/rtx.c src/tunnel/rtx.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Wl,--wrap=malloc,--wrap=free,--wrap=mmap,--wrap=munmap -o $@ tests/rtxallocmatch.c src/tunnel/rtx.c

# Готовый TUN хоста: пакетная пара и эхо-узел, без прав и сети.
$(BUILD)/hosttcpmatch: tests/hosttcpmatch.c src/tunnel/stack.c src/tunnel/fakeip.c src/tunnel/tun.c src/tunnel/rtx.c src/tunnel/stack.h src/tunnel/tun.h src/tunnel/dialer.h src/tunnel/rtx.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -DSTEER_HOSTTCP_TEST -o $@ $(filter %.c,$^) -lpthread

$(BUILD)/tunnelmatch: tests/tunnelmatch.c src/tunnel/stack.c src/tunnel/pool.c src/tunnel/pool.h src/tunnel/dialer.h $(TUNNELMATCH_SRC)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/tunnelmatch.c \
		$(TUNNELMATCH_SRC) -lpthread -ldl

# Один клиент LAN не кладёт туннель всем (аудит 2.1.0, T1 и T2): спрей датаграмм на 20 000 адресов, очередь
# установщиков, срок заявки, бюджет памяти при сотнях медленных читателей. Стенд — tunnelmatch.c с его
# подменами (включается целиком), рукопожатие подменено сном; сети и прав не нужно.
$(BUILD)/tunfloodmatch: tests/tunfloodmatch.c tests/tunnelmatch.c src/tunnel/stack.c src/tunnel/pool.c src/tunnel/pool.h src/tunnel/dialer.h $(TUNNELMATCH_SRC)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Itests -o $@ tests/tunfloodmatch.c \
		$(TUNNELMATCH_SRC) -lpthread -ldl

# Имя устройства: движок работает ровно с тем именем, о котором просил, — иначе отказ. Ядро
# усекает имя длиннее 15 символов молча, и разошедшееся имя не видно ниоткуда: очереди
# открыты, туннель жив, а адрес и зона firewall уезжают на несуществующее устройство (I-107).
# Здесь нужно НАСТОЯЩЕЕ устройство (TUNSETIFF — единственный источник выбранного имени),
# поэтому стенд требует CAP_NET_ADMIN и без него пропускается вслух с кодом 0. В make test он
# всё равно входит: стенд, который надо позвать руками, не запускается никогда.
$(BUILD)/tunnamematch: tests/tunnamematch.c src/tunnel/tun.c src/tunnel/tun.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/tunnamematch.c src/tunnel/tun.c $(PLATFORM_SRC)

# Разбор конфигурации xsteer — единственное место, куда в движок попадает текст, который
# человек написал руками, поэтому разбор строгий, а стенд перечисляет каждый отказ.
# Отдельно проверяется, что приватный ключ не попадает в вывод: обещание держится на том,
# что печатающая функция не имеет к нему доступа по построению. Без криптобиблиотеки — это же
# требуется для build/diagsim, который линкует этот файл ради проверок diag.
$(BUILD)/xsconfmatch: tests/xsconfmatch.c src/proto/xsteer/xsconf.c src/proto/xsteer/xsconf.h src/proto/xsteer/xswire.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/xsconfmatch.c

# Ссылка xs:// — второе представление той же настройки, и оно ПЕРЕДАЁТСЯ между людьми и между
# половинами звезды. Расхождение здесь не падает: ссылка «принялась», а туннель молчит, потому что
# маска оказалась другой или keepalive включился сам. Поэтому стенд держит те же векторы, что
# xsteer/conf/link_cross_test.go на стороне Go, и сверяет печать ПОБАЙТОВО.
$(BUILD)/xslinkmatch: tests/xslinkmatch.c src/proto/xsteer/xslink.c src/proto/xsteer/xslink.h \
                  src/proto/xsteer/xsconf.c src/proto/xsteer/xsconf.h src/proto/xsteer/xswire.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/xslinkmatch.c

# Куда отдать пакет. Ошибка здесь не видна снаружи: канал работает, счётчик растёт, а
# пакеты приходят не тому пиру. Три утверждения, без которых звезда небезопасна, стоят
# именно тут — самое длинное совпадение, «нет пира — отбросить» (а не «отдать первому»,
# что было бы утечкой между спицами) и запрет отправлять от чужого имени.
$(BUILD)/xsroutematch: tests/xsroutematch.c src/proto/xsteer/xsroute.c src/proto/xsteer/xsroute.h src/proto/xsteer/xsconf.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/xsroutematch.c

# Разбор ClientHello — граница доверия хаба: это первый код, который смотрит на байты от
# кого угодно из интернета, и ошибка здесь означает чтение за буфером по длине, которой
# доверились. Разбирается НАСТОЯЩИЙ Hello из заморозки (tests/chello-frozen.h), поэтому
# криптобиблиотека не нужна. Байтовую неизменность самого сборщика проверяет tests/hellofreeze.c,
# которому библиотека нужна и который поэтому идёт в make ext-test.
$(BUILD)/chellomatch: tests/chellomatch.c tests/chello-frozen.h src/proto/tls/chello.c src/proto/tls/chello.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/chellomatch.c

# Формат событий помощников (src/lib/evline.h): запись в трубу, разбор обратно, выключенность
# без STEER_EVENT_FD, неблокирующая потеря на полной трубе, экранирование why. Каждый сценарий —
# отдельный дочерний процесс (см. шапку tests/evmatch.c): fork()/waitpid() из libc, без -lpthread.
$(BUILD)/evmatch: tests/evmatch.c src/lib/evline.c src/lib/evline.h src/lib/utf8text.h src/lib/jsonw.c src/lib/jsonw.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Wl,--wrap=write -o $@ tests/evmatch.c src/lib/evline.c src/lib/jsonw.c

# Виды ядра под impl: core и плагины выходов спеки для `steer plugin migrate` (src/pluginmgr/pmkind.c):
# модуль менеджера без менеджера вокруг — только ynode; стенд читает манифесты plugins/<id>/plugin.json.
$(BUILD)/pmkindmatch: tests/pmkindmatch.c tests/unit.h src/pluginmgr/pmkind.c src/pluginmgr/pmkind.h src/kinds/offkinds.h $(YAML_SRC) \
                      src/lib/ynode.h src/lib/err.c src/lib/err.h $(wildcard plugins/*/plugin.json)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/pmkindmatch.c src/pluginmgr/pmkind.c $(YAML_SRC) src/lib/err.c

# Дерево YAML (src/lib/ynode.c) поверх libyaml: модуль и библиотека — отдельными объектами, со
# стендом tests/yamlmatch.c (пример спеки v2, JSON спек v1, отказы и пределы). err.c — ради
# err_set; больше модулю ничего не нужно.
$(BUILD)/yamlmatch: tests/yamlmatch.c tests/unit.h $(YAML_SRC) src/lib/ynode.h src/lib/err.c src/lib/err.h \
                    $(wildcard src/third_party/libyaml/*.h)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/yamlmatch.c $(YAML_SRC) src/lib/err.c

# НЕ rm -rf $(BUILD): в build/ живут отслеживаемые Dockerfile, build-ext.sh и
# лабораторные исходники, без которых ./build.sh из свежего клона не работает —
# .gitignore об этом прямо предупреждает, а clean их сносил (I-023). Удаляются
# только артефакты: то, что здесь же и собирается, плюс упаковка из build.sh.
clean:
	@rm -f $(addprefix $(BUILD)/,client-delivery-steer ctlcall-parse-test ctlcall-parse-asan loopfdmatch watchconfirmmatch tgpickmatch)
	@rm -rf $(BUILD)/hy2-audit
	@rm -f $(BUILD)/hy2connmatch
	rm -rf $(BUILD)/steer $(BUILD)/steerd $(BUILD)/steer-* $(BUILD)/dnsmatch $(BUILD)/specmatch $(BUILD)/specmatch-ext \
	       $(BUILD)/failovermatch $(BUILD)/helpersmatch $(BUILD)/rrkeepmatch $(BUILD)/runmatch $(BUILD)/dcmatch $(BUILD)/msgsplitmatch $(BUILD)/warmmatch $(BUILD)/upmatch $(BUILD)/tgwsfailmatch $(BUILD)/h2match $(BUILD)/grpcmatch $(BUILD)/xhupmatch $(BUILD)/wsmatch $(BUILD)/tls13readmatch $(BUILD)/certrootsmatch $(BUILD)/pqfallbackmatch $(BUILD)/submatch $(BUILD)/subfetchmatch $(BUILD)/httpmatch $(BUILD)/tarmatch $(BUILD)/hy2match $(BUILD)/pxsubmatch $(BUILD)/pxdialmatch $(BUILD)/trdialmatch $(BUILD)/fwmatch $(BUILD)/obfsmatch $(BUILD)/b3match $(BUILD)/subpq \
	       $(BUILD)/visionmatch $(BUILD)/xswirematch $(BUILD)/xsconnmatch $(BUILD)/xsstreammatch $(BUILD)/xsstream-memory $(BUILD)/xsinterop $(BUILD)/xsmemory $(BUILD)/xsdatabench $(BUILD)/xsepochmatch $(BUILD)/tungromatch $(BUILD)/tunnamematch $(BUILD)/xsconfmatch $(BUILD)/xlossless $(BUILD)/xsqosmatch $(BUILD)/xsquicmatch $(BUILD)/xslinkmatch $(BUILD)/xsroutematch $(BUILD)/xsrouting $(BUILD)/chellomatch $(BUILD)/hellofreeze $(BUILD)/xsloop $(BUILD)/xsbench $(BUILD)/xsbench-check \
	       $(BUILD)/steer-hub $(BUILD)/steer-ext $(BUILD)/obfs-server \
	       $(BUILD)/gatewaymatch $(BUILD)/diagsim $(BUILD)/evmatch $(BUILD)/srsunit $(BUILD)/procscanmatch $(BUILD)/yamlmatch $(BUILD)/pmkindmatch $(BUILD)/wolfssl-host \
	       $(BUILD)/scryptomatch $(BUILD)/sigmatch $(BUILD)/vlessmatch $(BUILD)/androidroots $(BUILD)/hubmatch $(BUILD)/spokematch \
	       $(BUILD)/devupmatch $(BUILD)/ndk \
	       $(BUILD)/urltestmatch $(BUILD)/nftvmap-tool $(BUILD)/rtnl-tool $(BUILD)/nftdump-tool \
	       $(BUILD)/*.err $(BUILD)/pkg $(BUILD)/scripts $(BUILD)/dns-prepare-fault $(BUILD)/dns-pending $(BUILD)/table-ack-test $(BUILD)/steerd-registry-test $(BUILD)/steerd-rule-fault $(BUILD)/vlessprobematch $(BUILD)/hy2watchmatch $(BUILD)/watchreadymatch out

$(BUILD)/hy2rasmbudget: tests/hy2rasmbudget.c src/proto/hysteria2/hy2wire.c src/proto/hysteria2/hy2wire.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/hy2rasmbudget.c src/proto/hysteria2/hy2wire.c -pthread -Wl,--wrap=malloc,--wrap=calloc

.PHONY: protocol-test
protocol-test:
	python3 tests/tls13abi.py --baseline v2.1.4
	python3 tests/tls13post.py --wolfssl-library "$(WOLFSSL_LIBRARY)" --sanitize
	python3 tests/hy2response_build.py --wolfssl-library "$(WOLFSSL_LIBRARY)" --ngtcp2-library "$(NGTCP2_LIBRARY)" --sanitize

.PHONY: vless-probe-stream-test
test: vless-probe-stream-test
vless-probe-stream-test: $(BUILD)/vlessprobematch
	@$(BUILD)/vlessprobematch
$(BUILD)/vlessprobematch: tests/vlessprobematch.c src/proto/vless/client.c src/proto/vless/vless_proto.c src/proto/vless/vision.c $(wildcard src/proto/vless/*.h src/proto/transport/*.h)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -UNDEBUG -Wl,--wrap=clock_gettime,--wrap=poll,--wrap=__poll_chk,--wrap=vless_uuid_parse -o $@ $(filter %.c,$^)

.PHONY: dns-cache-generation-test
dns-cache-generation-test: all
	unshare -n sh -c 'ip link set lo up && python3 tests/dns_reused_upstream_cache_test.py --binary $(BUILD)/steer'

.PHONY: registry-test
test: registry-test
registry-test: $(BUILD)/steerd-registry-test
	@python3 tests/registrymatch.py $<
$(BUILD)/steerd-registry-test: tests/registry-backend.c $(CORE_SRC) $(CORE_HDR) VERSION
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) $(DEFS) -o $@ $(CORE_SRC) $< -Wl,--wrap=socket,--wrap=steer_rt_tables_dir,--wrap=steer_tmp_template

.PHONY: apply-rule-fault-test
apply-rule-fault-test: $(BUILD)/steerd-rule-fault
	sh tests/apply-rule-fault.sh
	RULE_TEST_MODE=blackhole4 sh tests/apply-rule-fault.sh
$(BUILD)/steerd-rule-fault: $(CORE_SRC) $(CORE_HDR) tests/apply-rule-fault.c VERSION
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) $(DEFS) -Wl,--wrap=sendto,--wrap=socket -o $@ $(CORE_SRC) tests/apply-rule-fault.c

.PHONY: dns-table-ack-test dns-prepare-fault-test plugin-reopen-test
dns-table-ack-test: $(BUILD)/table-ack-test $(BUILD)/steerd
	$(BUILD)/table-ack-test
	unshare -n sh -ec 'ip link set lo up; exec python3 -B tests/table_ack_integration.py --steerd "$(abspath $(BUILD)/steerd)"'
$(BUILD)/table-ack-test: tests/table_ack_test.c src/dnsd/table_ack.c src/dnsd/table_ack.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Isrc/dnsd -o $@ tests/table_ack_test.c src/dnsd/table_ack.c
$(BUILD)/dns-prepare-fault/steerd: $(CORE_SRC) $(CORE_HDR) tests/dns_prepare_fault_wrap.c VERSION
	@mkdir -p $(BUILD)/dns-prepare-fault
	$(CC) $(CFLAGS) $(DEFS) -Wl,--wrap=tabfmt_feed,--wrap=dch_rules_load,--wrap=strdup -o $@ $(CORE_SRC) tests/dns_prepare_fault_wrap.c
$(BUILD)/dns-prepare-fault/steer: $(CLIENT_SRC) src/platform/platform.h | $(BUILD)/dns-prepare-fault/steerd
	@mkdir -p $(BUILD)/dns-prepare-fault
	$(CC) $(CFLAGS) -o $@ $(CLIENT_SRC)
dns-prepare-fault-test: $(BUILD)/dns-prepare-fault/steer
	unshare -n sh -ec 'ip link set lo up; exec python3 -B tests/dns_prepare_fault_test.py --binary "$(abspath $(BUILD)/dns-prepare-fault/steer)"'
plugin-reopen-test:
	sh tests/pluginmgr-reopen.sh

.PHONY: switch-ready-test
switch-ready-test: $(BUILD)/watchreadymatch $(BUILD)/hy2watchmatch
	@$(BUILD)/watchreadymatch && $(BUILD)/hy2watchmatch
test: switch-ready-test
$(BUILD)/watchreadymatch: tests/watchreadymatch.c src/daemon/watchd.c $(CORE_HDR)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -DSTEER_WATCH_FIXTURE -UNDEBUG -ffunction-sections -fdata-sections -Wl,--gc-sections -o $@ $(filter %.c,$^)
$(BUILD)/hy2watchmatch: tests/hy2watchmatch.c src/proto/hysteria2/hy2main.c $(wildcard src/proto/hysteria2/*.h)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -DSTEER_WATCH_FIXTURE -UNDEBUG -ffunction-sections -fdata-sections -Wl,--gc-sections,--wrap=exit,--wrap=clock_gettime,--wrap=pthread_cond_timedwait -o $@ $(filter %.c,$^) -lpthread

.PHONY: apply-fallback-test
apply-fallback-test: all
	sh tests/apply-fallback.sh

.PHONY: dns-late-upstream-test dns-tcpc-cost-test
dns-late-upstream-test: all
	unshare -n sh -ec 'ip link set lo up; exec python3 -B tests/dns_late_upstream_test.py --binary "$(abspath $(BUILD)/steer)"'
dns-tcpc-cost-test: all
	sh tests/dns-tcpc-cost.sh "$(abspath $(BUILD)/steerd)"

.PHONY: watch-confirm-test supervisor-events-test
test: watch-confirm-test
watch-confirm-test: $(BUILD)/watchconfirmmatch
	@$(BUILD)/watchconfirmmatch
$(BUILD)/watchconfirmmatch: tests/watchconfirmmatch.c tests/unit.h $(CORE_SRC) $(CORE_HDR)
	$(CC) $(CFLAGS) -UNDEBUG -DSTEER_WATCH_FIXTURE -ffunction-sections -fdata-sections \
		-Wl,--gc-sections,--wrap=loop_timer_set,--wrap=status_answer,--wrap=realloc,--wrap=loop_child,--wrap=loop_fd_add -o $@ $< $(filter-out src/daemon/main.c,$(CORE_SRC)) -pthread -ldl
supervisor-events-test: all $(BUILD)/pkhooks
	STEER=$(BUILD)/steer sh tests/supdmatch.sh

.PHONY: hy2-initial-ready-test hy2-watch-recovery-test hy2-supervised-reselect-test
test: hy2-initial-ready-test hy2-watch-recovery-test hy2-supervised-reselect-test
hy2-initial-ready-test:
	@CC="$(CC)" sh tests/hy2initialreadymatch.sh
hy2-watch-recovery-test:
	@CC="$(CC)" sh tests/hy2watchrecovery.sh
hy2-supervised-reselect-test:
	@CC="$(CC)" sh tests/supd-hy2-reselect.sh

# PKG — раскладка build/build-libs.sh; HY2_SERVER — независимый сервер hysteria.
PKG ?= $(BUILD)/libs-host
.PHONY: hy2-ready-netns-test hy2-recovery-netns-test
hy2-ready-netns-test:
	sh tests/hy2-initial-ready-netns.sh "$(PKG)/plugins/hysteria2/bin/hysteria2" "$(HY2_SERVER)" "$(PKG)/plugins/net1/lib" "$(PKG)"
	sh tests/hy2-initial-ready-netns.sh --worker-ready candidate "$(PKG)/plugins/hysteria2/bin/hysteria2" "$(HY2_SERVER)" "$(PKG)/plugins/net1/lib" "$(PKG)"
hy2-recovery-netns-test:
	sh tests/hy2-initial-ready-netns.sh --recover candidate "$(PKG)/plugins/hysteria2/bin/hysteria2" "$(HY2_SERVER)" "$(PKG)/plugins/net1/lib" "$(PKG)"
	sh tests/hy2-initial-ready-netns.sh --recover deny "$(PKG)/plugins/hysteria2/bin/hysteria2" "$(HY2_SERVER)" "$(PKG)/plugins/net1/lib" "$(PKG)"
	sh tests/hy2-supervised-recovery-netns.sh positive "$(PKG)" "$(HY2_SERVER)"
	sh tests/hy2-supervised-recovery-netns.sh negative "$(PKG)" "$(HY2_SERVER)"

.PHONY: pool-active-consumer-test pool-pick-bench vless-recovery-netns-test vless-active-netns-test vless-bulk-netns-test vless-bulk-netem-test
test: pool-active-consumer-test
pool-active-consumer-test: all $(BUILD)/pkhooks
	python3 -B tests/pool-active-consumer.py "$(abspath $(BUILD)/steer)"
pool-pick-bench:
	CC="$(CC)" sh tests/poolpickbench.sh
vless-recovery-netns-test:
	python3 -B tests/vless-pool-recovery-netns.py "$(PKG)"
vless-active-netns-test:
	python3 -B tests/vless-active-netns.py "$(PKG)" "$(XRAY)"
vless-bulk-netns-test:
	sh tests/fixture-cpus.sh python3 -B tests/vless-bulk-bench-netns.py "$(PKG)" --xray "$(XRAY)" --get-mode strict --mib 16
	sh tests/fixture-cpus.sh python3 -B tests/vless-bulk-bench-netns.py "$(PKG)" --xray "$(XRAY)" --negative --mib 4
vless-bulk-netem-test:
	sh tests/fixture-cpus.sh python3 -B tests/vless-bulk-bench-netns.py "$(PKG)" --xray "$(XRAY)" --netem --mib 16

.PHONY: pool-watch-scheduler-test pool-watch-fault-test pool-latency-rebalance-test pool-latency-publication-test pool-refill-sort-test pool-initial-netns-test vless-heap-netns-test pool-scheduler-bench pool-latency-bench pool-refill-bench
test: pool-watch-scheduler-test pool-watch-fault-test pool-latency-rebalance-test pool-latency-publication-test pool-refill-sort-test
pool-watch-scheduler-test:
	@CC="$(CC)" sh tests/poolschedmatch.sh
pool-watch-fault-test:
	@CC="$(CC)" sh tests/poolwatchfaultmatch.sh
pool-latency-rebalance-test:
	@CC="$(CC)" sh tests/poollatrankmatch.sh
pool-latency-publication-test:
	@CC="$(CC)" sh tests/poollatpublishmatch.sh
pool-refill-sort-test:
	@CC="$(CC)" sh tests/poolrefillsortmatch.sh
pool-scheduler-bench:
	@CC="$(CC)" sh tests/poolschedbench.sh
pool-latency-bench:
	@CC="$(CC)" sh tests/poollatrankbench.sh
pool-refill-bench:
	@CC="$(CC)" sh tests/poolrefillsortbench.sh
pool-initial-netns-test:
	@set -e; for protocol in vless socks; do \
	    for mode in '' --auto --initial-down '--down-data drop' '--down-data direct --second-retry'; do \
	        sh tests/fixture-cpus.sh python3 -B tests/pool-initial-watch-netns.py "$(PKG)" "$(XRAY)" "$$protocol" $$mode; \
	    done; \
	done
vless-heap-netns-test:
	python3 -B tests/vless-active-netns.py "$(PKG)" "$(XRAY)" --heap-slots 1024
	python3 -B tests/vless-active-netns.py "$(PKG)" "$(XRAY)" --heap-slots 1056
	python3 -B tests/vless-active-netns.py "$(PKG)" "$(XRAY)" --latency

.PHONY: pool-race-launch-test pool-spare-rr-test pool-race-netns-test
test: pool-race-launch-test pool-spare-rr-test
pool-race-launch-test:
	@CC="$(CC)" sh tests/poolracelaunch.sh
	@CC="$(CC)" sh tests/poolstartreason.sh
pool-spare-rr-test:
	@CC="$(CC)" sh tests/poolspare.sh
pool-race-netns-test:
	@set -e; for protocol in vless socks; do \
	    for mode in allow deny ordinary limit term; do \
	        sh tests/fixture-cpus.sh python3 -B tests/pool-initial-watch-netns.py "$(PKG)" "$(XRAY)" "$$protocol" --race-launch "$$mode"; \
	    done; \
	done

.PHONY: hy2-audit-test tls-cert-test qcbench-audit-test qcbench-drain-test qcbench-netns-test hy2-interop-netns-test qc-close-test
test: qcbench-audit-test
# С теми же локальными архивами, что у hy2-audit-test. Базовый make test не скачивает библиотеки.
ifneq ($(and $(NGTCP2_LIBRARY),$(WOLFSSL_LIBRARY)),)
test: qc-close-test
endif
qc-close-test: $(NGTCP2_LIBRARY) $(WOLFSSL_LIBRARY)
	@test -n "$(NGTCP2_LIBRARY)" && test -n "$(WOLFSSL_LIBRARY)" || \
	    { echo "qc-close-test: задайте NGTCP2_LIBRARY и WOLFSSL_LIBRARY"; exit 1; }
	@mkdir -p "$(BUILD)/ngtcp2-host"
	$(CC) $(CFLAGS) -UNDEBUG -Itests -DSTEER_QUIC_CLOSE_TEST \
	    $$(cat "$(WOLFSSL_LIBRARY).cflags" "$(NGTCP2_LIBRARY).cflags") -o "$(BUILD)/ngtcp2-host/qcclosematch" \
	    tests/qcclosematch.c src/proto/quic/quic.c src/proto/quic/qcssl.c \
	    "$(NGTCP2_LIBRARY)" "$(WOLFSSL_LIBRARY)" -pthread -lm
	"$(BUILD)/ngtcp2-host/qcclosematch"
hy2-audit-test:
	CC="$(CC)" SANITIZE=1 sh tests/hy2-audit-build.sh "$(NGTCP2_LIBRARY)" "$(WOLFSSL_LIBRARY)" "$(BUILD)/hy2-audit"
tls-cert-test:
	CC="$(CC)" python3 -B tests/certprepared.py --wolfssl-library "$(WOLFSSL_LIBRARY)"
	CC="$(CC)" python3 -B tests/certreality.py --wolfssl-library "$(WOLFSSL_LIBRARY)"
	CC="$(CC)" python3 -B tests/tls13post.py --wolfssl-library "$(WOLFSSL_LIBRARY)" --sanitize
qcbench-audit-test:
	python3 -B tests/qcbench-process-test.py sh tests/qcbench-verdict-test.sh
qcbench-drain-test: $(BUILD)/qcserver $(BUILD)/qcbench
	python3 -B tests/qcbench-drain-test.py "$(BUILD)/qcbench" "$(BUILD)/qcserver"
qcbench-netns-test: $(BUILD)/qcserver $(BUILD)/qcbench
	PM_STRICT=1 BUILD="$(BUILD)" python3 -B tests/qcbench-process-test.py sh tests/qcbench.sh check
# Standalone test peers, not compiled into libsteer or net1.
$(BUILD)/qcserver $(BUILD)/qcbench: $(BUILD)/%: tests/%.c src/proto/quic/quic.c src/proto/quic/qcssl.c src/proto/quic/quic.h $(WOLFSSL_LIBRARY) $(NGTCP2_LIBRARY)
	$(CC) $(CFLAGS) -Itests -DQC_WITH_SERVER $$(cat "$(WOLFSSL_LIBRARY).cflags" "$(NGTCP2_LIBRARY).cflags") -o $@ $(filter %.c,$^) "$(NGTCP2_LIBRARY)" "$(WOLFSSL_LIBRARY)" -pthread -lm
hy2-interop-netns-test:
	STEER_TUN_TCP_HALFCLOSE=1 HY2_SERVER="$(HY2_SERVER)" LIBS="$(abspath $(PKG))" sh tests/run-hy2.sh bulk
	HY2_SERVER="$(HY2_SERVER)" LIBS="$(abspath $(PKG))" sh tests/run-hy2.sh
	HY2_SERVER="$(HY2_SERVER)" LIBS="$(abspath $(PKG))" sh tests/run-hy2.sh netem

# Измерительные стенды релиза: не входят в test и не пересобирают переданный пакет.
STEER_BIN ?= $(PKG)/steerd
XRAY ?= /root/.cache/xray/26.11.9/xray
HY2 ?= /root/.cache/upstream/hysteria-linux-amd64
PERF230_ARGS ?=
# $(value ...) сохраняет $ в командной строке make, экспорт не подставляет regex в shell-код.
PERF230_ONLY ?=
.PHONY: perf230-direct perf230-p2p perf230-failover perf230-resources perf230-all
perf230-direct perf230-p2p perf230-failover perf230-resources perf230-all: export PERF230_ONLY_LITERAL := $(value PERF230_ONLY)
perf230-direct perf230-p2p perf230-failover perf230-resources perf230-all:
	@python3 -B tests/perf230/run.py $(@:perf230-%=%) --steer-bin "$(STEER_BIN)" --pkg "$(PKG)" --xray "$(XRAY)" --hy2 "$(HY2)" --only "$${PERF230_ONLY_LITERAL:-.}" $(PERF230_ARGS)

.PHONY: warp-control-test warp-owner-netns-test
$(BUILD)/warpcontrol: tests/warpcontrol.c src/proto/warp/wbclient.c src/proto/warp/wbclient.h src/proto/warp/wbregpolicy.c src/proto/warp/wbcontrol.c src/proto/warp/wbipc.c src/proto/warp/wbexpand.c src/plugkit/pkjson.c src/lib/jsonw.c src/lib/ownerlease.h src/proto/warp/wbcontrol.h src/proto/warp/wbpolicy.h src/proto/warp/wbtask.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ $(filter %.c,$^)
$(BUILD)/warpstate: tests/warpstate.c src/proto/warp/wbowner.h src/proto/warp/wbpolicy.h src/proto/warp/wbmain.c src/proto/warp/wbconf.c src/proto/warp/wbfix.c src/proto/warp/wbbudget.c src/lib/jsonw.c
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -ffunction-sections -fdata-sections -Wl,--gc-sections -o $@ $(filter %.c,$^) -pthread
warp-control-test: $(BUILD)/warpcontrol $(BUILD)/warpstate $(BUILD)/warpmatch $(BUILD)/steerd $(BUILD)/pkhooks
	$(BUILD)/warpmatch
	python3 tests/warpcontrol.py $(BUILD)/warpcontrol $(BUILD)/warpstate
	python3 -B tests/warpbroker.py $(BUILD)
test: warp-control-test

# Explicit, privileged gate; never a prerequisite of ordinary tests.
warp-owner-netns-test:
	@set -e; for t in awg masque; do for f in drop direct; do for a in plain offload; do \
	    sh tests/warp-owner-netns.sh $$t $$f "$(PKG)" $$a; done; done; done
$(BUILD)/warp-masque-frames: tests/warp-masque-frames.c tests/unit.h src/proto/warp/wbmq.c src/proto/warp/wbmq.h src/proto/quic/quic.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -DSTEER_WBMQ_TEST -ffunction-sections -fdata-sections -Wl,--gc-sections -o $@ $(filter %.c,$^) -pthread
.PHONY: warp-masque-frames-test
warp-masque-frames-test: $(BUILD)/warp-masque-frames
	$<
test: warp-masque-frames-test

.PHONY: warp-masque-peer-test
warp-masque-peer-test:
	python3 -B tests/warp-masque-probe.py "$(PKG)"

.PHONY: warp-registration-test
$(BUILD)/warpregistration: tests/warpregistration.c src/proto/warp/wbregpolicy.c src/plugkit/pkjson.c src/proto/warp/wbreg.c src/proto/warp/wbbudget.c src/proto/warp/wbjson.c src/lib/jsonr.c src/lib/err.c src/proto/warp/wbbudget.h src/proto/warp/wbreg.h src/proto/warp/wbhttps.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Wl,--wrap=wb_clock_read,--wrap=clock_gettime -o $@ $(filter %.c,$^)
warp-registration-test: $(BUILD)/warpregistration
	python3 -B tests/warpregistration.py $<
	python3 -B tests/warp-registration-paths.py $<
test: warp-registration-test
.PHONY: warp-registration-conf-test
warp-registration-conf-test: $(BUILD)/steerd $(BUILD)/pkhooks $(BUILD)/warpcontrol
	python3 -B tests/warp-registration-conf.py $(BUILD)
test: warp-registration-conf-test
$(BUILD)/warpcandidates: tests/warpcandidates.c src/proto/warp/wbcandidate.c src/proto/warp/wbcandidate.h src/lib/jsonw.c
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ $(filter %.c,$^)
.PHONY: warp-candidate-test
warp-candidate-test: $(BUILD)/warpcandidates
	$<
test: warp-candidate-test

$(BUILD)/warpscan: tests/warp-scan.c src/proto/warp/wbscan.c src/proto/warp/wbscan.h src/proto/warp/wbpolicy.h src/proto/warp/wbconf.c src/proto/warp/wbconf.h src/proto/warp/wbmask.h src/proto/warp/wbjson.c src/lib/jsonr.c src/lib/err.c
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Wl,--wrap=clock_gettime,--wrap=nanosleep,--wrap=getrandom -o $@ $(filter %.c,$^)
$(BUILD)/warp-ping: tests/warp-ping.c src/proto/warp/wbping.c src/proto/warp/wbping.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -ftrapv -Wl,--wrap=clock_gettime,--wrap=socket,--wrap=close,--wrap=poll,--wrap=__poll_chk,--wrap=sendto,--wrap=recv,--wrap=__recv_chk -o $@ $(filter %.c,$^)
.PHONY: warp-scan-test
warp-scan-test: $(BUILD)/warpscan $(BUILD)/warp-ping
	$<
	$(BUILD)/warp-ping
test: warp-scan-test

.PHONY: warp-scan-owner-test
warp-scan-owner-test:
	python3 -B tests/warp-scan-owner.py "$(PKG)"
$(BUILD)/warpslot: tests/warpslot.c src/proto/warp/wbslot.c src/proto/warp/wbconf.c src/proto/warp/wbslot.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ $(filter %.c,$^)
.PHONY: warp-slot-test
warp-slot-test: $(BUILD)/warpslot
	$<
test: warp-slot-test
$(BUILD)/warpgate: tests/warpgate.c src/proto/warp/wbipc.c src/lib/ownergate.h src/lib/ownerlease.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ $(filter %.c,$^)
.PHONY: warp-gate-test
warp-gate-test: $(BUILD)/warpgate
	$<
test: warp-gate-test
$(BUILD)/warp-route: tests/warp-route.c src/proto/warp/wbhttps.c src/proto/warp/wbregnet.c src/proto/warp/wbjson.c src/lib/jsonr.c src/lib/err.c src/proto/warp/wbdns.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Wl,--wrap=socket,--wrap=close,--wrap=poll,--wrap=__poll_chk,--wrap=sendto,--wrap=recvfrom,--wrap=__recvfrom_chk,--wrap=fopen -o $@ $(filter %.c,$^)
.PHONY: warp-route-test
warp-route-test: $(BUILD)/warp-route
	$<
test: warp-route-test
$(BUILD)/warpfix: tests/warpfix.c src/proto/warp/wbfix.c src/proto/warp/wbfix.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ $(filter %.c,$^)
.PHONY: warp-fix-test
warp-fix-test: $(BUILD)/warpfix
	$<
test: warp-fix-test
.PHONY: warp-transaction-test
warp-transaction-test:
	sh tests/warp-transaction.sh "$(PKG)"

WARP_TXN_SRC := $(addprefix src/proto/warp/,wbslot.c wbconf.c wbscan.c wbfix.c wbbudget.c wbreg.c wbregpolicy.c wbcandidate.c wbreport.c)
WARP_TXN_WRAP := pk_status_write clock_gettime wb_gate wb_gate_info wb_ping_dev awg_scan_stat awg_scan_down wb_trace_dev wb_trace_live if_nametoindex wb_provision_until wb_clock_read wb_mq_reconfigure wb_mq_stats plat wb_https
$(BUILD)/warp-recovery: tests/warp-transaction.c src/plugkit/plugkit.c src/proto/warp/wbmain.c src/proto/warp/wbipc.c $(WARP_TXN_SRC) src/proto/warp/wbpolicy.h src/proto/warp/wbowner.h src/proto/warp/wbfix.h src/proto/warp/wbreg.h src/proto/warp/wbtask.h src/plugkit/pkjson.c src/lib/jsonw.c src/lib/evline.c
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -DWB_TEST_OFFLINE -ffunction-sections -fdata-sections -Wl,--gc-sections $(foreach sym,$(WARP_TXN_WRAP),-Wl,--wrap=$(sym)) \
		-o $@ $(filter-out src/proto/warp/wbmain.c,$(filter %.c,$^)) -pthread
.PHONY: warp-recovery-test
warp-recovery-test: $(BUILD)/warp-recovery $(BUILD)/warpcontrol
	@t=$$(mktemp -d); trap 'rm -rf "$$t"' EXIT; cd "$$t" && "$(abspath $<)"
	python3 -B tests/warp-owner-priority.py $(BUILD)/warp-recovery $(BUILD)/warpcontrol
test: warp-recovery-test

.PHONY: tags-test
tags-test: all
	STEER=$(BUILD)/steer python3 tests/tagmatch.py
test: tags-test

$(BUILD)/exittracematch: tests/exittracematch.c src/lib/exittrace.h
	$(CC) $(CFLAGS) -Isrc/lib $< -o $@
.PHONY: exit-trace-test
exit-trace-test: $(BUILD)/exittracematch
	$(BUILD)/exittracematch
test: exit-trace-test
$(BUILD)/exitwatchmatch: tests/exitwatchmatch.c src/daemon/exitwatch.c src/daemon/exitwatch.h src/lib/exittrace.h
	$(CC) $(CFLAGS) $(filter %.c,$^) -pthread -Wl,--wrap=clock_gettime -o $@
.PHONY: exit-watch-test
exit-watch-test: $(BUILD)/exitwatchmatch
	$(BUILD)/exitwatchmatch
test: exit-watch-test

.PHONY: country-instances-test
country-instances-test: all $(BUILD)/pkhooks
	python3 -B tests/country-instances.py
test: country-instances-test

.PHONY: dnsd-recovery-test
test: dnsd-recovery-test
dnsd-recovery-test: $(BUILD)/dnsd-recovery
	@set -e; d=$$(mktemp -d); trap 'rm -rf "$$d"' EXIT; cp $< "$$d/steerd"; "$$d/steerd" "$$d"
$(BUILD)/dnsd-recovery: tests/dnsd-recovery.c $(CORE_SRC) $(CORE_HDR)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -UNDEBUG -o $@ tests/dnsd-recovery.c $(filter-out src/daemon/main.c,$(CORE_SRC)) \
	    -Wl,--wrap=loop_child,--wrap=open_memstream,--wrap=fcntl -ffunction-sections -fdata-sections -Wl,--gc-sections

# Пачка вопросов не теряется в очереди сокета резолвера, а вопрос к молчащему серверу кончается
# SERVFAIL с записью в журнале (2.4.10). Своё сетевое пространство: unshare -n.
.PHONY: dns-burst-servfail-test
test: dns-burst-servfail-test
dns-burst-servfail-test: all
	@if unshare -n true 2>/dev/null; then \
	    unshare -n sh -ec 'ip link set lo up; exec python3 -B tests/dns_burst_servfail_test.py --binary "$(abspath $(BUILD)/steer)"'; \
	else echo "dns-burst-servfail-test: нет прав на unshare -n — стенд пропущен"; fi

test: hy2-conn-test
.PHONY: hy2-conn-test
hy2-conn-test: $(BUILD)/hy2connmatch
	@$(BUILD)/hy2connmatch
$(BUILD)/hy2connmatch: tests/hy2connmatch.c tests/unit.h src/proto/hysteria2/hy2conn.c \
                       src/proto/hysteria2/hy2wire.c $(wildcard src/proto/hysteria2/*.h) src/proto/quic/quic.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Itests -ffunction-sections -fdata-sections -Wl,--gc-sections -o $@ \
	    -DSTEER_HY2_CONN_TEST tests/hy2connmatch.c src/proto/hysteria2/hy2conn.c \
	    src/proto/hysteria2/hy2wire.c -pthread

# Обе реализации сервера на loopback, без TUN и загрузки зависимостей.
.PHONY: hy2-interop-local-test
hy2-interop-local-test: $(NGTCP2_LIBRARY) $(WOLFSSL_LIBRARY)
	@test -x "$(HY2_SERVER)" && test -x "$(SING_BOX)" && test -r "$(NGTCP2_LIBRARY).cflags" && test -r "$(WOLFSSL_LIBRARY).cflags"
	@mkdir -p "$(BUILD)/hy2-audit"
	$(CC) $(CFLAGS) $$(cat "$(NGTCP2_LIBRARY).cflags" "$(WOLFSSL_LIBRARY).cflags") \
	    -ffunction-sections -fdata-sections -Wl,--gc-sections -o "$(BUILD)/hy2-audit/hy2local" \
	    tests/hy2local.c $(filter-out %/hy2main.c,$(HY2_MOD_SRC)) src/proto/quic/quic.c src/proto/quic/qcssl.c \
	    src/lib/scrypto.c $(LIBYAML_SRC) "$(NGTCP2_LIBRARY)" "$(WOLFSSL_LIBRARY)" -lpthread -lm
	python3 -B tests/hy2local.py "$(BUILD)/hy2-audit/hy2local" "$(HY2_SERVER)" "$(SING_BOX)"

.PHONY: dns-pending-test
test: dns-pending-test
dns-pending-test: $(BUILD)/dns-pending
	python3 -B tests/dns_pending.py "$(abspath $(BUILD)/dns-pending)"
$(BUILD)/dns-pending: tests/dns_pending.c $(DNSD_SRC) $(wildcard src/dnsd/*.h) src/lib/jsonw.c $(MODEL_KINDS)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Wl,--wrap=getrandom,--wrap=send,--wrap=sendmsg,--wrap=epoll_ctl,--wrap=dup_ask,--wrap=connect,--wrap=accept,--wrap=getsockopt,--wrap=setsockopt,--wrap=clock_gettime,--wrap=epoll_wait -o $@ $< $(DNSD_SRC) src/lib/jsonw.c $(MODEL_KINDS) -lpthread

.PHONY: dns-tools-test
test: dns-tools-test
dns-tools-test: $(BUILD)/dnsload $(BUILD)/legacy49-dnstool
	python3 -B tests/dns_tools.py $^
$(BUILD)/dnsload $(BUILD)/legacy49-dnstool: $(BUILD)/%: tests/%.c
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ $<

.PHONY: xlossless-test
test: xlossless-test
xlossless-test: $(BUILD)/xlossless $(BUILD)/xsqosmatch $(BUILD)/xsquicmatch
	@$(BUILD)/xlossless tests/xlossless.json
	@$(BUILD)/xsqosmatch
	@$(BUILD)/xsquicmatch

$(BUILD)/xsquicmatch: tests/xsquicmatch.c src/proto/xsteer/xsquic.c src/proto/xsteer/xsquic.h src/proto/xsteer/xsrate.h src/proto/quic/quic.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -UNDEBUG -ffunction-sections -fdata-sections -Wl,--gc-sections,--wrap=send,--wrap=clock_gettime -o $@ $< -lpthread

$(BUILD)/xsqosmatch $(BUILD)/xlossless: $(BUILD)/%: tests/%.c src/proto/xsteer/xsqos.c src/proto/xsteer/xsqos.h src/proto/xsteer/xsconf.h src/proto/xsteer/xsrate.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ $(filter %.c,$^) -lpthread
$(BUILD)/xlossless: $(YAML_SRC) src/lib/err.c src/lib/ynode.h

# Стенды xsteer 2. Эталон Go лежит рядом или в XSTEER_GO.
# Первый запуск без локальных исходников скачивает wolfSSL и ngtcp2.
.PHONY: xsteer2-build xsteer2-memory xsteer2-interop xsteer2-android xsteer2-perf xsteer2-perf-memory xsteer2-routing
xsteer2-routing: $(BUILD)/xsrouting
	@$< tests/xlink/routing.json
$(BUILD)/xsrouting: tests/xsrouting.c src/proto/xsteer/xspath.c src/proto/xsteer/xsmesh.c \
                    src/proto/xsteer/xscert.c src/plugkit/pkjson.c src/lib/xsipc.h \
                    $(wildcard src/proto/xsteer/*.h) src/plugkit/pkjson.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -ffunction-sections -fdata-sections -Wl,--gc-sections $(filter %.c,$^) -lpthread -o $@

xsteer2-perf-memory: xsteer2-build
	@BUILD="$(BUILD)" sh tests/xsdatabench.sh
	@BUILD="$(BUILD)" sh tests/xsinterop.sh memory perf

xsteer2-perf: xsteer2-build
	@BUILD="$(BUILD)" sh tests/xsdatabench.sh
	@BUILD="$(BUILD)" sh tests/xsfdlive.sh perf

xsteer2-android:
	@BUILD="$(BUILD)" sh tests/xsandroid.sh

xsteer2-build:
	@BUILD="$(BUILD)" CC="$(CC)" sh tests/xsbuild.sh

xsteer2-memory: xsteer2-routing xsteer2-build $(BUILD)/xsconfmatch $(BUILD)/xsconnmatch $(BUILD)/xslinkmatch $(BUILD)/xsroutematch $(BUILD)/xswirematch
	@set -e; for t in xsconfmatch xsconnmatch xslinkmatch xsroutematch xswirematch; do "$(BUILD)/$$t"; done
	@$(CC) $(CFLAGS) tests/xsstreammatch.c tests/xsmemory-io.c -Wl,--wrap=send -o "$(BUILD)/xsstream-memory"
	@"$(BUILD)/xsstream-memory"
	@BUILD="$(BUILD)" sh tests/xsnode.sh build
	@BUILD="$(BUILD)" sh tests/xsplateau.sh build
	@BUILD="$(BUILD)" sh tests/xsprovider-suite.sh memory
	@BUILD="$(BUILD)" sh tests/xsinterop.sh memory
	@BUILD="$(BUILD)" sh tests/xsdatabench.sh
	@BUILD="$(BUILD)" sh tests/xsfdmatch.sh
	@BUILD="$(BUILD)" sh tests/xsfdlive.sh build
	@BUILD="$(BUILD)" sh tests/xsfdlive.sh perf-build

xsteer2-interop: xsteer2-memory
	@BUILD="$(BUILD)" sh tests/xsfdlive.sh
	@BUILD="$(BUILD)" sh tests/xsprovider-suite.sh
	@BUILD="$(BUILD)" sh tests/xsnode.sh
	@BUILD="$(BUILD)" sh tests/xsplateau.sh

# Эталон amneziawg-go в соседнем дереве или AMNEZIAWG_GO. Сокеты нужны
# только второй цели. Можно передать готовый WOLFSSL_LIBRARY с .cflags.
.PHONY: awg-userspace-memory awg-userspace-interop awg-wolf
awg-wolf:
	@if [ -z "$(WOLFSSL_LIBRARY)" ]; then \
	    src="$${STEER_WOLFSSL:-$(BUILD)/wolfssl-host/src}"; \
	    test -f "$$src/wolfssl/wolfcrypt/settings.h" || sh build/wolfssl/fetch.sh "$$src"; \
	    sh build/wolfssl/build.sh "$$src" "$(BUILD)/wolfssl-host/awg.a" noasm; \
	fi
.PHONY: amnezia-import-test
amnezia-import-test: all
	@python3 tests/amnezia-import.py $(BUILD)/steer
test: amnezia-import-test
awg-userspace-memory: awg-wolf amnezia-import-test
	@BUILD="$(BUILD)" AWG_SRCS="$(AWG_WIRE_SRC)" STEER_INC="$(addprefix -I,$(INC_DIRS))" sh tests/awg-cross.sh
awg-userspace-interop: awg-userspace-memory
	@$(BUILD)/awg-cross/cross udp

# Дополнительные проверки ветки 3.0
.PHONY: named-hy2-rx-ring-test spare-clock-test dns-reused-upstream-cache-test
test: capabilities-test named-hy2-rx-ring-test $(BUILD)/fakeipadmissionmatch $(BUILD)/tunreadermatch
named-hy2-rx-ring-test:
	@CC="$(CC)" sh experimental/provider/named_hy2_rx_window_test.sh
spare-clock-test: $(BUILD)/tunnelmatch
	@$(BUILD)/tunnelmatch --spare-clock
dns-reused-upstream-cache-test: $(BUILD)/steer
	unshare -n sh -ec 'ip link set lo up; exec python3 -B tests/dns_reused_upstream_cache_test.py --binary "$(abspath $(BUILD)/steer)"'

# Standalone inventory foundation: no net1 linkage or runtime platform selection.
.PHONY: capabilities-test
capabilities-test: $(BUILD)/capabilitiesmatch
	@$(BUILD)/capabilitiesmatch
$(BUILD)/capabilitiesmatch: tests/capabilitiesmatch.c src/platform/capabilities.c src/platform/capabilities.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Isrc/platform -o $@ tests/capabilitiesmatch.c src/platform/capabilities.c

# Actual shared-reader/SPSC overload gate; default fd mode needs no privileges.
# Kernel driver mode: isolated root netns + STEER_TEST_READER_NETNS=1 reader --tun.
$(BUILD)/tunreadermatch: tests/tunreadermatch.c src/tunnel/stack.c src/tunnel/tun.c $(CORE_HDR)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -ffunction-sections -fdata-sections -o $@ tests/tunreadermatch.c src/tunnel/tun.c -pthread -Wl,--gc-sections

$(BUILD)/fakeipadmissionmatch: tests/fakeipadmissionmatch.c src/tunnel/fakeip.c src/tunnel/fakeip.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/fakeipadmissionmatch.c src/tunnel/fakeip.c -lpthread

# Source-only _ex lifecycle gate. Requires task-owned netns (root):
# STEER_FLOW_HOST=./build/tunnel-flow-host sh tests/run-tunnel-halfclose.sh
TUNNEL_FLOW_SRC = src/tunnel/stack.c src/tunnel/fakeip.c src/tunnel/tun.c src/tunnel/rtx.c src/lib/run.c \
                  src/lib/jsonw.c src/lib/evline.c $(MODEL_KINDS)
$(BUILD)/tunnel-flow-host: tests/tunnel-flow-host.c src/tunnel/stack.c src/tunnel/stack.h src/tunnel/dialer.h $(TUNNEL_FLOW_SRC)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/tunnel-flow-host.c $(TUNNEL_FLOW_SRC) -lpthread

# Explicit disposable Linux lab targets; absent from production/all/test lists.
LAB_LOOPBACK_SRC := experimental/provider/loopback_host.c experimental/provider/stream.c \
    experimental/provider/stream_backend.c experimental/provider/route_stream.c \
    experimental/provider/native_stream_backend.c experimental/provider/binding_lease.c experimental/provider/flow_metadata.c \
    experimental/provider/buffers.c experimental/provider/operations.c experimental/provider/route_dial.c experimental/provider/resolver.c \
    experimental/provider/policy.c experimental/provider/policy_route.c src/daemon/loop.c \
    experimental/provider/prototype_config.c experimental/provider/prototype_prepare.c experimental/provider/prototype_store.c \
    experimental/spec/spec.c $(YAML_SRC) src/lib/err.c src/lib/jsonw.c \
    ../steer-protocols/src/socks5/codec.c ../steer-protocols/src/vless/inbound.c
LAB_LOOPBACK_HDR := experimental/provider/loopback_host.h experimental/provider/stream.h \
    experimental/provider/client_slots.h experimental/provider/client_ready.h \
    experimental/provider/buffers.h experimental/provider/operations.h experimental/provider/route_dial.h experimental/provider/resolver.h \
    experimental/provider/policy.h experimental/provider/policy_route.h experimental/provider/prototype_config.h experimental/provider/prototype_prepare.h \
    experimental/provider/prototype_store.h experimental/spec/spec.h src/daemon/loop.h \
    ../steer-protocols/src/socks5/codec.h ../steer-protocols/src/vless/inbound.h \
    ../plugin-sdk/include/steer/draft/provider_v1.h ../plugin-sdk/include/steer/draft/stream_v1.h
LAB_LOOPBACK_INC := -I../plugin-sdk/include -Isrc/daemon -Isrc/lib -Isrc/third_party/libyaml -DHAVE_CONFIG_H -D_POSIX_C_SOURCE=200809L -I../steer-protocols/src -I../steer-protocols/src/socks5
LAB_CFLAGS ?= -O2 -std=c11 -pedantic -Wall -Wextra -Werror
$(BUILD)/socks-loopback: experimental/provider/socks_loopback.c $(LAB_LOOPBACK_SRC) $(LAB_LOOPBACK_HDR)
	@mkdir -p $(BUILD)
	$(CC) $(LAB_CFLAGS) $(LAB_LOOPBACK_INC) $< $(LAB_LOOPBACK_SRC) -pthread -o $@
$(BUILD)/vless-loopback: experimental/provider/vless_loopback.c $(LAB_LOOPBACK_SRC) $(LAB_LOOPBACK_HDR)
	@mkdir -p $(BUILD)
	$(CC) $(LAB_CFLAGS) $(LAB_LOOPBACK_INC) $< $(LAB_LOOPBACK_SRC) -pthread -o $@
$(BUILD)/steer-prototype: experimental/provider/prototype_main.c $(LAB_LOOPBACK_SRC) $(LAB_LOOPBACK_HDR)
	@mkdir -p $(BUILD)
	$(CC) $(LAB_CFLAGS) $(LAB_LOOPBACK_INC) $< $(LAB_LOOPBACK_SRC) -pthread -o $@
lab-loopback: $(BUILD)/socks-loopback $(BUILD)/vless-loopback
lab-loopback-test: lab-loopback
	python3 experimental/provider/socks_loopback_test.py $(BUILD)/socks-loopback
	python3 experimental/provider/vless_loopback_test.py $(BUILD)/vless-loopback
.PHONY: lab-loopback lab-loopback-test
$(BUILD)/policy-test: experimental/provider/policy.c experimental/provider/policy_test.c experimental/provider/policy_route.c experimental/provider/policy.h experimental/provider/policy_route.h experimental/provider/route_dial.h ../plugin-sdk/include/steer/draft/provider_v1.h
	@mkdir -p $(BUILD)
	$(CC) $(LAB_CFLAGS) -UNDEBUG -I../plugin-sdk/include experimental/provider/policy.c experimental/provider/policy_test.c experimental/provider/policy_route.c -o $@
policy-test: $(BUILD)/policy-test
	$(BUILD)/policy-test
.PHONY: policy-test
prototype-test: $(BUILD)/steer-prototype
	python3 experimental/provider/prototype_test.py $(BUILD)/steer-prototype
.PHONY: prototype-test

# §9 A1. Проверка двух репозиториев требует исходников SDK и jsonschema.
PROVIDER_SDK ?= $(abspath ../plugin-sdk)
.PHONY: sdk-spec-test
sdk-spec-test:
	@cd "$(PROVIDER_SDK)" && test -f cmd/s2p/spec_v3_draft_test.go && \
	    go test -count=1 -v -run '^Test(SpecV3Draft|PluginLockDraft|Draft)' ./cmd/s2p && \
	    sh tests/run.sh
	PROVIDER_SDK="$(abspath $(PROVIDER_SDK))" $(MAKE) -C experimental/spec test-schema

# §9 A2. Сохраняет обе сборки и протоколы для сверки.
.PHONY: release-baseline-test
release-baseline-test:
	@set -e; mkdir -p "$(BUILD)/baseline-27"; \
	    run=$$(mktemp -d "$(BUILD)/baseline-27/check.XXXXXXXX"); \
	    python3 tests/release-baseline.py "$$run/base"; \
	    python3 tests/release-baseline.py "$$run/repeat" --reference "$$run/base"

# §9 A3. Сравнение C/Rust и проверка менеджера из чистой сборки A2.
.PHONY: provider-abi-test
provider-abi-test:
	@SDK="$(abspath $(PROVIDER_SDK))" sh tests/provider-abi.sh "$(BASELINE)"

# §9 A4. Адаптер только для чтения. К ядру и Nano не подключается.
LEGACY_PLAN_SRC = experimental/spec/legacy.c experimental/spec/legacy_test.c experimental/spec/spec.c \
                  $(MODEL_KINDS) src/kinds/awg.c src/lib/jsonw.c
$(BUILD)/legacy-plan-test: $(LEGACY_PLAN_SRC) experimental/spec/legacy.h experimental/spec/spec.h $(CORE_HDR)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -DSTEER_SPEC_LEGACY -UNDEBUG -o $@ $(LEGACY_PLAN_SRC)
.PHONY: legacy-plan-test
legacy-plan-test: all $(BUILD)/legacy-plan-test
	python3 tests/legacy-plan.py $(BUILD)/steer $(BUILD)/legacy-plan-test

# §9 C1. Офлайн-проверка с неизменёнными программами из архива A2.
.PHONY: net1-coexistence-test
net1-coexistence-test:
	@test -f "$(BASELINE)/rollback.tar" || { echo 'Укажите BASELINE из release-baseline-test' >&2; exit 1; }
	$(MAKE) libs-test
	$(MAKE) NANO=1 nano
	@set -e; tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	(cd "$(PROVIDER_SDK)" && go build -o "$$tmp/s2p" ./cmd/s2p); \
	python3 -B tests/net1-coexistence.py "$(BASELINE)" "$(BUILD)/libs-host" "$(BUILD)/nano/steer-nano" "$$tmp/s2p"

# §9 C2. Чистый экспорт ядра 2.7.1 с семействами из отдельного клона Protocols.
LEGACY_PROTOCOLS ?= $(abspath ../protocols-integration)
LEGACY_WOLFSSL ?= $(abspath $(BUILD)/wolfssl-host/libwolfssl-cc.a)
.PHONY: protocols-legacy-test
protocols-legacy-test:
	$(MAKE) -C "$(LEGACY_PROTOCOLS)" test
	python3 -B "$(LEGACY_PROTOCOLS)/tools/legacy.py" "$(CURDIR)" --wolfssl "$(LEGACY_WOLFSSL)"

# §9 D1. Закреплённый Xray выступает клиентом. Используются только адреса loopback.
.PHONY: vless-record-test
vless-record-test:
	$(MAKE) -C experimental/provider lab-reality-record-test lab-venc-record-test \
	    SDK="$(abspath $(PROVIDER_SDK))" PROTOCOLS="$(abspath $(LEGACY_PROTOCOLS))" \
	    WOLFSSL_SERVER_LIB="$(abspath $(LEGACY_WOLFSSL))"

.PHONY: vless-inbound-xray-test vless-udp-guest-test vless-variants-test
vless-inbound-xray-test vless-udp-guest-test vless-variants-test:
	$(MAKE) -C experimental/provider lab-$@ \
	    SDK="$(abspath $(PROVIDER_SDK))" PROTOCOLS="$(abspath $(LEGACY_PROTOCOLS))" \
	    WOLFSSL_SERVER_LIB="$(abspath $(LEGACY_WOLFSSL))" XRAY="$(XRAY)" SING_BOX="$(SING_BOX)"

# Собираем штатный дайлер отдельно от стенда, со своими заголовками транспорта.
D1_DIALER_SRC = experimental/provider/vless_dialer_test.c \
    $(filter-out src/proto/vless/vlmain.c,$(VLESS_MOD_SRC)) $(TRANSPORT_SRC) \
    $(addprefix src/proto/tls/,chello.c tls13.c certverify.c reality.c h2.c) \
    src/proto/vless/sublink.c src/tunnel/tun.c src/tunnel/rtx.c src/tunnel/stack.c $(PLATFORM_SRC)
$(BUILD)/vless-dialer-test: $(D1_DIALER_SRC) $(BUILD)/named-tls-crypto.o $(LEGACY_WOLFSSL) $(CORE_HDR) $(wildcard $(addsuffix /*.h,$(EXT_DIRS)))
	$(CC) $(CFLAGS) -UNDEBUG -ffunction-sections -fdata-sections -o "$@" $(filter-out %.h,$^) \
	    -Wl,--gc-sections -lpthread -lm

# §9 D2. Исходники Hysteria нужны только для независимого тестового клиента.
INBOUND_NGTCP2 ?= $(if $(NGTCP2_LIBRARY),$(NGTCP2_LIBRARY),$(BUILD)/ngtcp2-host/libngtcp2-cc.a)
.PHONY: hy2-inbound-test
hy2-inbound-test:
	$(MAKE) -C experimental/provider build/steer-prototype-hy2 build/steer-prototype \
	    SDK="$(abspath $(PROVIDER_SDK))" PROTOCOLS="$(abspath $(LEGACY_PROTOCOLS))" \
	    WOLFSSL_SERVER_LIB="$(abspath $(LEGACY_WOLFSSL))" NGTCP2_LIB="$(abspath $(INBOUND_NGTCP2))"
	SDK="$(abspath $(PROVIDER_SDK))" PROTOCOLS="$(abspath $(LEGACY_PROTOCOLS))" \
	    sh tests/hy2_inbound_test.sh "$(HYSTERIA_SOURCE)" "$(abspath $(INBOUND_NGTCP2))" \
	    "$(abspath $(LEGACY_WOLFSSL))" experimental/provider/build/steer-prototype-hy2 experimental/provider/build/steer-prototype

# §9 D4. Все внешние клиенты и исходники подаются явно.
.PHONY: proxy-inbound-test protocol-families-test
proxy-inbound-test:
	$(MAKE) -C experimental/provider proxy-inbound-test SDK="$(abspath $(PROVIDER_SDK))" \
	    PROTOCOLS="$(abspath $(LEGACY_PROTOCOLS))" WOLFSSL_SERVER_LIB="$(abspath $(LEGACY_WOLFSSL))" \
	    XRAY="$(XRAY)" SING_BOX="$(SING_BOX)"
protocol-families-test: proxy-inbound-test
	@test -n "$(XSTEER_GO)" || { echo "Set XSTEER_GO"; exit 2; }
	PYTHONPATH="$(abspath $(LEGACY_PROTOCOLS))/tools" python3 -B tests/d4-families.py \
	    "$(CURDIR)" "$(XSTEER_GO)" "$(LEGACY_WOLFSSL)" "$(INBOUND_NGTCP2)" "$(XRAY)" "$(SING_BOX)"

# §9 E1. Отдельный локальный UI с обязательным входом администратора.
MANAGED_UI ?= ../ui-integration
.PHONY: managed-ui-test
managed-ui-test:
	$(MAKE) -C experimental/provider build/steer-prototype SDK="$(abspath $(PROVIDER_SDK))" \
	    PROTOCOLS="$(abspath $(LEGACY_PROTOCOLS))"
	$(MAKE) -C "$(MANAGED_UI)" managed-test CORE="$(CURDIR)"

.PHONY: managed-jobs-test
MANAGER_DIR ?= $(abspath $(BUILD)/libs-host)
managed-jobs-test:
	$(MAKE) -C experimental/provider build/steer-prototype-managed SDK="$(abspath $(PROVIDER_SDK))" \
	    PROTOCOLS="$(abspath $(LEGACY_PROTOCOLS))"
	$(MAKE) -C "$(MANAGED_UI)" jobs-test CORE="$(CURDIR)" MANAGER_DIR="$(abspath $(MANAGER_DIR))"

.PHONY: managed-recovery-test
managed-recovery-test: managed-jobs-test
	$(CC) $(CFLAGS) -Werror -Iexperimental/provider experimental/provider/management_network_test.c \
	    src/lib/jsonw.c -o "$(BUILD)/steer-management-network-test"
	"$(BUILD)/steer-management-network-test"
	$(MAKE) -C "$(MANAGED_UI)" recovery-test CORE="$(CURDIR)"
	$(MAKE) -C "$(MANAGED_UI)" observe-test lists-test splify2-test CORE="$(CURDIR)"

.PHONY: linux-pair-core linux-pair-test
PAIR_LINUX_SRC = experimental/offline-bundle/pair_core.c experimental/spec/legacy.c \
    $(filter-out src/daemon/main.c,$(CORE_SRC)) $(TLS_CORE_SRC) $(QUIC_SRC)
PAIR_LIBS = $(INBOUND_NGTCP2) $(LEGACY_WOLFSSL)
linux-pair-core:
	$(MAKE) -C experimental/provider build/pair-managed.o SDK="$(abspath $(PROVIDER_SDK))" \
	    PROTOCOLS="$(abspath $(LEGACY_PROTOCOLS))"
	$(MAKE) $(BUILD)/steer-pair-core

$(BUILD)/steer-pair-core: experimental/provider/build/pair-managed.o $(PAIR_LINUX_SRC) $(CORE_HDR) VERSION Makefile $(PAIR_LIBS) $(addsuffix .cflags,$(PAIR_LIBS))
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) $(DEFS) -DSTEER_PAIR_LINUX -ffunction-sections -fdata-sections \
	    -I$(BUILD)/wolfssl-host/src $$(cat $(addsuffix .cflags,$(PAIR_LIBS))) \
	    $(PAIR_LINUX_SRC) $< $(PAIR_LIBS) -Wl,--gc-sections -pthread -lm -o $@

linux-pair-test: linux-pair-core
	@test -f "$(BASELINE)/rollback.tar" || { echo 'Укажите BASELINE из release-baseline-test' >&2; exit 1; }
	$(MAKE) -C "$(MANAGED_UI)" managed CORE="$(CURDIR)"
	python3 -B -m unittest discover -s experimental/offline-bundle -p test_bundle.py
	PYTHONPATH="$(CURDIR)/experimental/provider:$(abspath $(MANAGED_UI))/tests" \
	    python3 -B experimental/offline-bundle/pair_test.py "$(BASELINE)" \
	    $(BUILD)/steer-pair-core "$(MANAGED_UI)/build/steer-ui-managed" "$(MANAGED_UI)/assets"

.PHONY: linux-pair-power-test
POWER_TEST_KERNEL ?= /boot/vmlinuz
linux-pair-power-test: linux-pair-test
	PYTHONPATH="$(CURDIR)/experimental/provider:$(CURDIR)/tests" python3 -B experimental/offline-bundle/pair_power_test.py \
	    "$(POWER_TEST_KERNEL)" "$(BASELINE)" $(BUILD)/steer-pair-core \
	    "$(MANAGED_UI)/build/steer-ui-managed" "$(MANAGED_UI)/assets"

.PHONY: openwrt-retention-test
openwrt-retention-test:
	python3 -B tests/openwrt-retention.py "$(BASELINE)"

.PHONY: openwrt-guest-test
OPENWRT_SPEC ?= json
openwrt-guest-test: openwrt-retention-test
	@test -f "$(OPENWRT_IMAGE)" && test -d "$(SPLIFY2_SOURCE)" || { echo 'Укажите OPENWRT_IMAGE и SPLIFY2_SOURCE' >&2; exit 1; }
	$(MAKE) -C experimental/provider build/steer-prototype-managed SDK="$(abspath $(PROVIDER_SDK))" \
	    PROTOCOLS="$(abspath $(LEGACY_PROTOCOLS))"
	$(MAKE) -C "$(MANAGED_UI)" managed CORE="$(CURDIR)"
	python3 -B tests/openwrt-guest.py --spec-format "$(OPENWRT_SPEC)" "$(OPENWRT_IMAGE)" "$(BASELINE)" "$(SPLIFY2_SOURCE)" "$(MANAGED_UI)"

WINCC ?= x86_64-w64-mingw32-gcc
.PHONY: windows-iocp-build
windows-iocp-build:
	mkdir -p "$(BUILD)"
	$(WINCC) -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I"$(PROVIDER_SDK)/include" \
	    -Iexperimental/provider experimental/windows/iocp_stream.c experimental/provider/buffers.c \
	    experimental/windows/iocp_endpoint.c experimental/windows/service.c experimental/windows/service_test.c \
	    experimental/windows/iocp_test.c -lws2_32 -ladvapi32 -o "$(BUILD)/steer-windows-iocp-test.exe"

.PHONY: windows-iocp-guest-test
windows-iocp-guest-test: windows-iocp-build
	@test -f "$(WINE_TEST_DISK)" || { echo 'Укажите WINE_TEST_DISK с Wine x86-64 для гостя'; exit 1; }
	python3 -B tests/windows-iocp-guest.py "$(POWER_TEST_KERNEL)" "$(WINE_TEST_DISK)" "$(BUILD)/steer-windows-iocp-test.exe"

.PHONY: mobile-channel-test
mobile-channel-test: $(BUILD)/hosttcpmatch $(BUILD)/trdialmatch $(BUILD)/steer-android
	$(CC) $(CFLAGS) -std=c11 -Werror experimental/mobile/android_channel.c \
	    experimental/mobile/android_channel_test.c -pthread -o "$(BUILD)/steer-android-channel-test"
	"$(BUILD)/steer-android-channel-test"
	"$(BUILD)/hosttcpmatch"
	"$(BUILD)/trdialmatch"
	BUILD="$(BUILD)" sh tests/androidmatch.sh

.PHONY: mobile-packet-flow-test
mobile-packet-flow-test:
	mkdir -p "$(BUILD)"
	$(CC) -std=c11 -O2 -Wall -Wextra -Werror -pedantic experimental/mobile/packet_flow.c \
	    experimental/mobile/packet_flow_test.c -o "$(BUILD)/steer-packet-flow-test"
	"$(BUILD)/steer-packet-flow-test"

# Optional independent peer. No link to lwIP from any shipped binary.
.PHONY: mobile-lwip-test
LWIP_CFLAGS ?= -I/usr/include/lwip
LWIP_LIBS ?= -llwip
.PHONY: mobile-flow-lwip-test
mobile-flow-lwip-test: FLOW_TEST_FLAGS=-DSTEER_MOBILE_FLOW experimental/mobile/packet_flow.c
mobile-flow-lwip-test mobile-lwip-test:
	mkdir -p "$(BUILD)"
	$(CC) $(CFLAGS) $(LWIP_CFLAGS) -Werror -DSTEER_HOSTTCP_TEST -DSTEER_MOBILE_LWIP \
	    tests/hosttcpmatch.c tests/mobile-lwip.c $(FLOW_TEST_FLAGS) src/tunnel/stack.c src/tunnel/fakeip.c \
	    src/tunnel/tun.c src/tunnel/rtx.c -pthread $(LWIP_LIBS) -o "$(BUILD)/steer-$@"
	"$(BUILD)/steer-$@"

.PHONY: mobile-jni-test
JAVA_HOME ?= $(shell dirname "$$(dirname "$$(readlink -f "$$(command -v javac)")")")
mobile-jni-test:
	mkdir -p "$(BUILD)/jni"
	"$(JAVA_HOME)/bin/javac" -h "$(BUILD)/jni" -d "$(BUILD)/jni" experimental/mobile/ChannelTest.java
	$(CC) $(CFLAGS) -std=c11 -Werror -fPIC -shared -pthread -I"$(JAVA_HOME)/include" \
	    -I"$(JAVA_HOME)/include/linux" -I"$(BUILD)/jni" experimental/mobile/android_channel.c \
	    experimental/mobile/android_jni.c experimental/mobile/android_jni_test.c -o "$(BUILD)/jni/libsteer-channel-test.so"
	"$(JAVA_HOME)/bin/java" -Xcheck:jni -Djava.library.path="$(abspath $(BUILD))/jni" -cp "$(BUILD)/jni" ChannelTest

.PHONY: native-runner-test
test: native-runner-test
native-runner-test:
	sh -n tests/native/openwrt.sh
	python3 -B tests/native/test_run.py
