#!/bin/sh
# Разделяемая раскладка роутера под ОДНУ архитектуру (шаг 4 выпуска 1.10, docs/architecture.md,
# «Сборки»): libsteer.so, steerd, библиотека net1 и программы плагинов.
#
#     sh build/build-libs.sh ВЫХОДНОЙ_КАТАЛОГ ВЕРСИЯ [РЕВИЗИЯ]
#
# Компилятор и цель — из окружения: CC (по умолчанию cc; zig — «zig cc -target … -mcpu=…»), AR
# (у zig — «zig ar»), INTERP (путь загрузчика musl этой архитектуры, см. ниже; пусто — как у
# компилятора: хостовая сборка стендов), LIBS (добавочные системные библиотеки: на glibc хоста
# нужен -lpthread -ldl -lm, на musl — ничего), NGTCP2_DIR (исходники ngtcp2 с патчем; в образе сборщика —
# /opt/ngtcp2), JOBS (параллельность). Зовут этот скрипт build.sh (внутри образа сборщика, по разу
# на архитектуру) и tests/libs-test.sh (на хосте, gcc).
#
# ЧТО В КАКОМ ФАЙЛЕ — build/sources.mk (PROFILE_libsteer, PROFILE_steerd, PROFILE_net1, PROFILE_plug_*);
# здесь
# только рецепт. Файлы на выходе называются по SONAME, а не по «libсteer.so»: у libsteer версия
# движка (ABI между версиями не обещается, и бинарник, слинкованный с чужой версией, должен не
# запуститься с понятной ошибкой загрузчика, а не молча взять несовместимую), у net1 — мажор её ABI.
#
# ИНТЕРПРЕТАТОР. У статического бинарника загрузчика нет, у динамического он вшит по абсолютному
# пути, и умолчание zig для musl — путь без поправок на мягкую плавающую точку и разные ABI ARM,
# то есть не тот файл, что лежит на роутере. Поэтому build.sh задаёт INTERP на каждую
# архитектуру по имени загрузчика musl (ld-musl-mipsel-sf.so.1 для mipsel soft-float,
# ld-musl-armhf.so.1 для hard-float ARM, и т. д.). RPATH не нужен: библиотеки лежат в /usr/lib,
# где musl ищет по умолчанию.
#
# РАСКЛАДКА 2.1 (единственная; build/sources.mk, «РАСКЛАДКА 2.1»): libsteer без стека протоколов,
# steerd, net1 (с 2.8 — библиотека ядра) и программы плагинов (модулей ядра больше нет):
#
#     ВЫХОД/libsteer.so.<версия> steerd
#     ВЫХОД/libs2p-net.so.1                (и ссылка ВЫХОД/plugins/net1/lib/libs2p-net.so.1)
#     ВЫХОД/plugins/<id>/bin/<id>          vless hysteria2 proxy xsteer
#
# net1 в раскладке лежит по-прежнему в plugins/net1/lib (стенды и тесты), на роутере — в /usr/lib рядом с
# libsteer (пакет steer-core, build.sh). RUNPATH плагинов $ORIGIN/../../net1/lib остался ради ядер 2.1–2.7 (s2p
# его требует); на ядре 2.8 каталога нет, и SONAME libs2p-net.so.1 находится в /usr/lib. Прежней раскладки 2.0 (модули steer-<m> на
# libsteer со стеком) больше нет: виды и подкоманды протоколов ядро берёт только у плагинов.
set -eu

OUT="${1:?нужен выходной каталог}"
VERSION="${2:?нужна версия}"
REV="${3:-неизвестна}"
CC="${CC:-cc}"
AR="${AR:-ar}"
INTERP="${INTERP:-}"
LIBS="${LIBS:-}"
J="${JOBS:-$(nproc 2>/dev/null || echo 4)}"
export CC

. build/sources.sh
STEER_INC="$(for d in $(profile_var INC_DIRS); do printf -- '-I%s ' "$d"; done)"
THIRD_DEFS="$(profile_var THIRD_DEFS)"

# РАЗМЕР И СКОРОСТЬ (2.1.4). Горячий путь — шифры, TLS и QUIC, стек туннеля, транспорты, данные протоколов,
# резолвер (HOT_SRC в build/sources.mk) — собирается -O2; всё остальное (компилятор спеки, разбор YAML и JSON,
# команды, менеджер плагинов, подписки, doctor и diag) — -Os: там важен размер, а не такты. STEER_OPT=O2 — всё
# -O2 (сравнительный замер), STEER_OPT=Os — всё -Os.
HOT=" $(profile_var HOT_SRC) "
OPT="${STEER_OPT:-split}"
# Символы в файлах — только для разбора размера (STEER_NOSTRIP=1: «что сколько весит» по llvm-nm -S); в пакет не идёт.
STRIPF="-s"
[ -z "${STEER_NOSTRIP:-}" ] || STRIPF=""
# MIPS: clang кладёт в каждый объект .pdr (описатели процедур для отладчика) — секцию без SHF_ALLOC, которую -s
# не снимает: 0,64 МБ во всех файлах 2.1.3 на mipsel (net1 158 КБ, tgws 131 КБ, libsteer 75 КБ…),
# и роутеру она не нужна.
# Отбрасывает её скрипт компоновщика (INSERT — дополнение к стандартной раскладке, а не замена).
case "$CC" in *mips*) LDX="-Wl,-T,build/nopdr.ld" ;; *) LDX="" ;; esac
# Таблицы раскрутки стека (.eh_frame, .eh_frame_hdr) коду на C без исключений не нужны: ни backtrace, ни отмены
# потоков с раскруткой у musl нет. На aarch64 2.1.3 — 0,38 МБ во всех файлах (net1 108 КБ из 1,27 МБ).
NOUNW="-fno-asynchronous-unwind-tables -fno-unwind-tables"
# Страница 4 КБ. lld по умолчанию выравнивает сегменты под 64 КБ на MIPS, ARM и aarch64 (ядра со страницами 64 КБ), и
# смещение сегмента в ФАЙЛЕ обязано совпадать с адресом по модулю этой страницы: где TLS и RELRO сдвигают адрес, файл
# получал до 64 КБ нулей (libsteer и tgws 2.1.3 на mipsel — по 66 КБ). Ядра OpenWrt всех архитектур пакета
# (build/arches.sh) — со страницей 4 КБ, и загрузчик musl требует совпадения только по ней. Ко всем компоновкам файла.
PAGE="-Wl,-z,max-page-size=4096"
LDX="$LDX $PAGE"

mkdir -p "$OUT"
OBJ="$OUT/obj"
rm -rf "$OBJ"
mkdir -p "$OBJ/lib" "$OBJ/steerd" "$OBJ/mod"

# Версия и ревизия — заголовком, а не -D: значение со строкой в кавычках через переменную оболочки
# не передать (кавычки не переразбираются), а прежний приём — литерал в самой командной строке — не
# годится для общей переменной флагов.
{
    printf '#define STEER_VERSION "%s"\n' "$VERSION"
    printf '#define STEER_REV "%s"\n' "$REV"
} > "$OBJ/steer_version.h"

N1MAP=build/net1/libs2p-net.map
# Заголовок переименования: по строке `#define имя s2p_имя` на каждое имя карты, кроме родных
# s2p_net_* (src/net1/s2pnet.h). Подключается ключом -include и к net1, и к плагинам на ней: те и
# другие видят одни и те же имена, а исходники не меняются.
N1H="$OBJ/s2p-names.h"
{
    echo "/* Порождён build/build-libs.sh из $N1MAP — не править. */"
    sed -n 's/^ *s2p_\([A-Za-z0-9_]*\);$/\1/p' "$N1MAP" | grep -v '^net_' |
        awk '{print "#define " $1 " s2p_" $1}'
} > "$N1H"

# ---- ngtcp2: статический архив с -fPIC (шаг 7) ---------------------------------------------------
# Исходники — с нашим патчем Brutal (build/ngtcp2/fetch.sh; в образе сборщика — /opt/ngtcp2), рецепт —
# build/ngtcp2/build.sh. Архив целиком остаётся внутри net1, скрытый её картой: с 2.8 QUIC зовёт только обёртка
# src/proto/quic, а она лежит там же. Криптобэкенд — наш (src/proto/quic/qccrypto.c), поэтому в самом архиве
# ngtcp2_crypto_* не определены: их даёт net1 при компоновке. -ffunction-sections и --gc-sections оставляют в .so
# только достижимое.
WTAG="$(echo "$CC" | tr -c 'a-zA-Z0-9' '_')"
NGTCP2_DIR="${NGTCP2_DIR:-/opt/ngtcp2}"
NGLIB="$OUT/ngtcp2-pic/$WTAG/libngtcp2.a"
env CC="$CC" AR="$AR" CFLAGS="-Os -fPIC -ffunction-sections -fdata-sections $NOUNW" \
    sh build/ngtcp2/build.sh "$NGTCP2_DIR" "$NGLIB"
NGCFLAGS="$(cat "$NGLIB.cflags")"

# ---- libsteer.so ---------------------------------------------------------------------------------
# Оптимизация — по файлу (optf, HOT_SRC выше): через TLS, QUIC и шифры этой библиотеки идёт резолвер (DoH, DoQ),
# а модель спеки, виды и команды — холодный код.
# -ftls-model=initial-exec: __thread в библиотеке без него ходят через __tls_get_addr на каждое
# обращение — на mipsel это заметно, а библиотека всегда грузится при запуске процесса (DT_NEEDED,
# не dlopen), где initial-exec допустим и стоит одну загрузку из GOT.
# -DSTEER_LIBSTEER: реестр видов (kinds/kind.c) отвечает по наличию модулей.
#
# ВИДИМОСТЬ. Экспорт задаёт version-script (build/libsteer.map), порождённый из того, что
# действительно берут потребители (build/libs-exports.sh): всё, чего в нём нет, компоновщик
# делает локальным, и в .dynsym остаётся ровно список. -fvisibility=hidden поверх него дал бы
# ту же таблицу, но потребовал бы пометить `visibility("default")` каждое из 240 определений
# (иначе скрытое нельзя экспортировать даже из version-script), то есть второй список в
# исходниках, который разъезжается с первым. Потеря — только в том, что компилятор не знает
# заранее о локальности символов; её возвращают -fno-semantic-interposition (вызовы внутри
# библиотеки не идут через PLT) и -Bsymbolic-functions при компоновке.
LIBF="$NOUNW -fPIC -fno-semantic-interposition -ftls-model=initial-exec -ffunction-sections -fdata-sections \
      -DSTEER_LIBSTEER -Wno-address -Wall -Wextra -include $OBJ/steer_version.h -include $N1H $STEER_INC $THIRD_DEFS"
# Программы ядра и плагины на net1 — с тем же заголовком переименования (s2p_*), что у net1: имена общего кода
# у всех одни.
APPF="$NOUNW -Wno-address -Wall -Wextra -include $OBJ/steer_version.h -include $N1H $STEER_INC $THIRD_DEFS -ffunction-sections -fdata-sections"

# optf ФАЙЛ — ключ оптимизации файла: -O2 горячему пути (HOT_SRC), -Os остальному (STEER_OPT — выше).
optf() {
    case "$OPT" in
        O2) echo -O2 ;;
        Os) echo -Os ;;
        *) case "$HOT" in *" $1 "*) echo -O2 ;; *) echo -Os ;; esac ;;
    esac
}

# compile ФЛАГИ КАТАЛОГ ФАЙЛЫ… — параллельно; отказ любого файла — отказ сборки. Ключ оптимизации — по файлу
# (optf); -O во ФЛАГАХ стоит после него и побеждает (внешние модули — как прежде, -O2).
compile() {
    _f="$1"; _d="$2"; shift 2
    printf '%s\n' "$@" | CCF="$_f" OD="$_d" HOT="$HOT" OPT="$OPT" xargs -P "$J" -I{} sh -c '
        case "$OPT" in O2) o=-O2 ;; Os) o=-Os ;; *) case "$HOT" in *" $1 "*) o=-O2 ;; *) o=-Os ;; esac ;; esac
        $CC $o $CCF -c "$1" -o "$OD/$(echo "$1" | tr / _).o"' _ {}
}

# ---- memcpy, memmove, memset musl в каждом файле (zig) ---------------------------------------------
# Второй изъян compiler_rt zig: в том же единственном объекте лежат слабые memcpy, memmove и memset — побайтовые
# циклы. Где compiler_rt подтягивается (на mipsel — в каждый файл: деление 64-битных чисел, мягкая плавающая
# точка), его слабое определение побеждает memcpy из libc.so (определение в самой компоновке сильнее чужой .so), и
# весь горячий путь — буферы стека, записи TLS, датаграммы QUIC — копировал по байту (2.1.3: libsteer, net1
# и плагины на mipsel). Здесь те же функции из исходников musl, которые zig несёт с собой (на aarch64, arm и
# x86_64 — ассемблер musl, на mips — его C пословно), собираются в каждый файл: сильные определения побеждают
# compiler_rt, а в .so они локальны (version-script). Код — тот же, что в libc.so роутера.
MEMOPS=""
if [ -n "${ZIG:-}" ]; then
    _ms="$(zig env | sed -n 's/.*"lib_dir": *"\([^"]*\)".*/\1/p')/libc/musl/src/string"
    case "$CC" in *aarch64*) _ma=aarch64 ;; *x86_64*) _ma=x86_64 ;; *" arm"*) _ma=arm ;; *) _ma="" ;; esac
    mkdir -p "$OBJ/memops"
    # The integrated assembler keeps CPU-default FP/NEON attributes even
    # when -mcpu disables those features. For soft-float ARM, forbid them
    # explicitly in the musl assembly too (and reject any such instruction).
    _maf=""
    case "$CC " in *"arm-linux-musleabi "*) _maf="-mfpu=none" ;; esac
    _mf="memcpy memmove memset"
    [ "$_ma" = arm ] && _mf="$_mf __aeabi_memcpy __aeabi_memset"
    for _f in $_mf; do
        _src="$_ms/$_f.c"
        for _e in S s; do [ -n "$_ma" ] && [ -f "$_ms/$_ma/$_f.$_e" ] && _src="$_ms/$_ma/$_f.$_e"; done
        [ -f "$_src" ] || { echo "build-libs: нет $_src (исходники musl в zig)" >&2; exit 1; }
        # shellcheck disable=SC2086
        $CC -O2 -fPIC -ffreestanding -fno-builtin $NOUNW $_maf -c "$_src" -o "$OBJ/memops/$_f.o"
        MEMOPS="$MEMOPS $OBJ/memops/$_f.o"
    done
fi

QUIC_ALL="$(profile_var QUIC_SRC)"
LIB_PROFILE=PROFILE_libsteer; LIB_MAP=build/libsteer.map
LIB_SRC=""
for f in $(profile_var "$LIB_PROFILE"); do
    case " $QUIC_ALL " in *" $f "*) ;; *) LIB_SRC="$LIB_SRC $f" ;; esac
done
# shellcheck disable=SC2086
compile "$LIBF" "$OBJ/lib" $LIB_SRC
# Слой примитивов и обёртка QUIC — в net1 (ниже); у ядра из QUIC только шов DoQ резолвера (qcdoq.c).
# Заголовки ngtcp2 — только файлам QUIC.
for f in $QUIC_ALL; do
    case " $(profile_var "$LIB_PROFILE") " in *" $f "*) ;; *) continue ;; esac
    # shellcheck disable=SC2086
    $CC $(optf "$f") $LIBF $NGCFLAGS -c "$f" -o "$OBJ/lib/$(echo "$f" | tr / _).o"
done

# -z defs (библиотека не оставляет неопределённых символов) по умолчанию включён: он превращает
# забытый экспорт или файл, выпавший из списка, в ошибку сборки, а не в падение на роутере. Но
# libc, с которой zig линкует общие библиотеки под musl, — заглушка, собранная из перечня
# «стабильных» символов, и в ней нет служебных __time64 и __gmtime64, которые заголовки musl
# подставляют вместо time() и gmtime() на 32-битных архитектурах (в настоящем libc.so на роутере они
# есть — любая динамическая программа под 32-битный musl зовёт их же). Поэтому кросс-сборка
# отключает проверку переменной ZIG=1, а замену ей даёт запуск на самих архитектурах
# (qemu-user, ВМ): неопределённый символ там — отказ загрузчика при первом запуске. ZIG=1 же
# убирает -rpath-link, которого драйвер zig не знает (зависимости библиотек lld ищет сам).
if [ -n "${ZIG:-}" ]; then
    ZDEFS=""
    RPL=""
else
    ZDEFS="-Wl,-z,defs"
    RPL="-Wl,-rpath-link,$OUT"
fi

# ---- net1: libs2p-net.so.1 (2.8 — библиотека ядра) ---------------------------------------------
# Раньше libsteer: ядро (libsteer, steerd) берёт у net1 общее — платформу, ошибки, JSON, линию событий,
# AmneziaWG, TLS, слой примитивов и QUIC (PROFILE_libsteer в build/sources.mk этих файлов не несёт). Файл лежит
# в корне раскладки рядом с libsteer, как в /usr/lib пакета steer-core (build.sh): стендам хватает
# LD_LIBRARY_PATH=<раскладка>. plugins/net1/lib/libs2p-net.so.1 — ссылка на него для стендов прежней раскладки.
N1DIR="$OUT"
mkdir -p "$OUT/plugins/net1/lib" "$OBJ/net1"
# Флаги — как у libsteer (тот же стек, тот же горячий путь), без STEER_LIBSTEER: реестра видов в
# net1 нет. Видимость задаёт карта (local: *): криптография и ngtcp2 внутри и наружу не торчат. Чужих
# библиотек, кроме libc, у net1 нет — это и значит ось compat.steer-crypto 4.0 (build/crypto.lst).
# -Wno-address: src/lib/sockmark.h спрашивает слабую `plat` (стенды без платформы), а под
# переименованием это уже сильная s2p_plat — проверка верна, но gcc предупреждает о ней.
# TLS — модель по умолчанию (global-dynamic), а НЕ initial-exec, как у libsteer: net1 грузят не
# только программы протоколов при запуске (DT_NEEDED), но и steerd dlopen'ом — вместе с .so-плагином
# ядра, которому net1 нужен (steer-abi). У библиотеки, загруженной dlopen, места в статическом блоке
# TLS процесса нет (__thread net1 — десятки КиБ: буферы рукопожатия TLS), и initial-exec там — отказ
# загрузчика «cannot allocate memory in static TLS block» (glibc) или порча (musl). Цена невелика:
# __thread в net1 — static, и для них компилятор берёт local-dynamic (одна база модуля на функцию,
# дальше смещения), а таблицы потока стека и без того — указатели в куче (src/tunnel/stack.c).
# Проверка — tests/libs-test.sh, «net1 в процессе steerd».
N1F="-Wno-address $NOUNW -fPIC -fno-semantic-interposition -ffunction-sections -fdata-sections \
     -Wall -Wextra -include $OBJ/steer_version.h -include $N1H $STEER_INC $THIRD_DEFS"
N1_PLAIN=""
for f in $(profile_var PROFILE_net1); do
    case " $QUIC_ALL " in *" $f "*) ;; *) N1_PLAIN="$N1_PLAIN $f" ;; esac
done
# shellcheck disable=SC2086
compile "$N1F" "$OBJ/net1" $N1_PLAIN
for f in $(profile_var NET1_QUIC_SRC); do
    # shellcheck disable=SC2086
    $CC $(optf "$f") $N1F $NGCFLAGS -c "$f" -o "$OBJ/net1/$(echo "$f" | tr / _).o"
done
N1SO="$N1DIR/libs2p-net.so.1"
# -z defs: ссылки наружу — только libc.
# shellcheck disable=SC2086
$CC -shared -o "$N1SO" "$OBJ"/net1/*.o "$NGLIB" $MEMOPS \
    -Wl,-soname,libs2p-net.so.1 -Wl,--version-script="$N1MAP" \
    -Wl,-Bsymbolic -Wl,--gc-sections $ZDEFS -Wl,-z,relro $LDX $STRIPF $LIBS
ln -sf ../../../libs2p-net.so.1 "$OUT/plugins/net1/lib/libs2p-net.so.1"

SO="$OUT/libsteer.so.$VERSION"
# shellcheck disable=SC2086
# Только net1: криптографию, TLS и QUIC libsteer берёт через неё.
$CC -shared -o "$SO" "$OBJ"/lib/*.o $MEMOPS "$N1SO" $RPL \
    -Wl,-soname,"libsteer.so.$VERSION" -Wl,--version-script="$LIB_MAP" \
    -Wl,-Bsymbolic -Wl,--gc-sections $ZDEFS -Wl,-z,relro $LDX $STRIPF $LIBS

# ---- программы: компоновка без чужих экспортов ----------------------------------------------------
# link_exe ВЫХОД АРГУМЕНТЫ… — программа (steerd, плагины). У zig есть изъян, который стоил каждой программе
# под mipsel 60–90 КБ: compiler_rt (деление 64-битных чисел, мягкая плавающая точка) — ОДИН объект, и вместе с
# __udivdi3 в программу попадают его слабые memcpy, sin, cos, log, fma… lld экспортирует из программы всякий
# символ, который определяет и подключённая .so (libc.so их определяет), а экспорт — корень для --gc-sections:
# ни одна из этих функций не выбрасывалась. Ключа --exclude-libs драйвер zig 0.13 не знает, поэтому программа
# компонуется дважды: `zig cc -v` печатает команду ld.lld, и она повторяется с --exclude-libs ALL — символы
# архивов (compiler_rt) локальны, лишнее уходит. Программам экспортировать нечего: .so-плагины steerd берут
# всё таблицей (steer-abi), net1 — только libc и библиотеки ядра. Не zig (стенды, gcc) — как прежде.
link_exe() {
    _xo="$1"; shift
    if [ -z "${ZIG:-}" ]; then
        # shellcheck disable=SC2086
        $CC -o "$_xo" "$@" $LDX $STRIPF $LIBS
        return
    fi
    # shellcheck disable=SC2086
    if ! $CC -o "$_xo" "$@" $LDX $STRIPF $LIBS -v >"$_xo.ldv" 2>&1; then
        cat "$_xo.ldv" >&2; rm -f "$_xo.ldv"; return 1
    fi
    _ll="$(grep '^ld.lld ' "$_xo.ldv" | grep -F -- " -o $_xo " | tail -1 || true)"
    rm -f "$_xo.ldv"
    if [ -z "$_ll" ]; then
        # Статическую программу (нет ни одной .so — obfs) zig компонует без внешнего ld.lld, и экспортов у неё нет:
        # оставляем как есть. С .so строки быть обязано — иначе громко, но сборку не роняем: программа рабочая.
        case " $* " in *.so*) echo "build-libs: нет строки ld.lld для $_xo в выводе zig cc -v — оставлена без --exclude-libs" >&2 ;; esac
        return 0
    fi
    # Слова строки — как есть: без eval, чтобы $ORIGIN в -rpath остался буквальным; без подстановки имён файлов.
    ( set -f; IFS=' '; set -- $_ll; zig "$@" --exclude-libs ALL )
}

# ---- steerd и модули ------------------------------------------------------------------------------
# steerd: оптимизация по файлу (optf) — резолвер (src/dnsd) -O2, компилятор спеки, сторож, менеджер плагинов -Os.
link_app() {  # ИМЯ КЛАСС-ФЛАГИ СПИСОК-ПРОФИЛЯ
    _n="$1"; _f="$2"; _p="$3"
    _od="$OBJ/$_n"
    mkdir -p "$_od"
    _files=""
    for f in $(profile_var "$_p"); do
        # modcmd.c общий: собирается один раз с флагами steerd и берётся всеми.
        [ "$f" = "$MODCMD" ] && continue
        _files="$_files $f"
    done
    # shellcheck disable=SC2086
    compile "$_f" "$_od" $_files
    _ldi=""
    [ -z "$INTERP" ] || _ldi="-Wl,--dynamic-linker=$INTERP"
    # shellcheck disable=SC2086
    link_exe "$OUT/$_n" "$_od"/*.o "$OBJ/modcmd.o" $MEMOPS "$SO" "$N1SO" $_ldi $RPL \
        -Wl,--gc-sections -Wl,--as-needed
}

# shellcheck disable=SC2086
MODCMD="$(profile_var MODCMD_SRC)"
$CC $(optf "$MODCMD") $APPF -c "$MODCMD" -o "$OBJ/modcmd.o"
# STEER_EXT_ONLY=1 (build/ext-build.sh) — только библиотеки и внешние модули: steerd и модули steer
# внешнему модулю не нужны, их пакеты собирает build.sh steer.
if [ -z "${STEER_EXT_ONLY:-}" ]; then
link_app steerd "$APPF" PROFILE_steerd
fi

# ---- net1 и плагины протоколов (раскладка 2.1) ----------------------------------------------------
if [ -z "${STEER_EXT_ONLY:-}" ]; then

    # plug ИМЯ — плагин протокола: код протокола и разбор спеки статически, стек — из net1.
    # RUNPATH $ORIGIN/../../net1/lib — его требует s2p (plugin-sdk, «libs»): тот же архив ставят и ядра 2.1–2.7,
    # у которых net1 — плагин. На ядре 2.8 этого каталога нет (migrate снимает прежнюю net1), и загрузчик
    # берёт libs2p-net.so.1 из /usr/lib.
    _ldi=""
    [ -z "$INTERP" ] || _ldi="-Wl,--dynamic-linker=$INTERP"
    # Вид: 1 — на net1; 0 — статически без TLS; tls — статически со своим TLS.
    plug() {
        _n="$1"; _net="$2"
        _od="$OBJ/plug-$_n"; _pd="$OUT/plugins/$_n/bin"
        mkdir -p "$_od" "$_pd"
        if [ "$_net" = 1 ]; then _pf="$APPF -DSTEER_NET1_PLUGIN_$_n"; else _pf="$APPF"; fi
        _ps=""
        for f in $(profile_var "PROFILE_plug_$_n"); do _ps="$_ps $f"; done
        # shellcheck disable=SC2086
        compile "$_pf" "$_od" $_ps
        if [ "$_net" = 1 ]; then
            # shellcheck disable=SC2086
            link_exe "$_pd/$_n" "$_od"/*.o $MEMOPS "$N1SO" '-Wl,-rpath,$ORIGIN/../../net1/lib' $_ldi $RPL \
                -Wl,--gc-sections -Wl,--as-needed
        else
            # shellcheck disable=SC2086
            link_exe "$_pd/$_n" "$_od"/*.o $MEMOPS $_ldi -Wl,--gc-sections
        fi
    }
    for _p in $(profile_var PLUGINS_NET1); do plug "$_p" 1; done
    for _p in $(profile_var PLUGINS_STATIC); do plug "$_p" 0; done
    for _p in $(profile_var PLUGINS_TLS); do plug "$_p" tls; done
fi

# Внешние модули (STEER_EXT_APPS="имя:каталог …"): бинарники из исходников ВНЕ этого дерева.
# Собираются теми же флагами и с той же libsteer, что модули steer, и берут у неё только то, что
# она экспортирует модулям дерева. Зовёт их сборка build/ext-build.sh.
_eldi=""
[ -z "$INTERP" ] || _eldi="-Wl,--dynamic-linker=$INTERP"
# STEER_EXT_STATIC=1 (ext-build.sh --static) — программа плагина без libsteer: свои исходники, EXT_TLS_SRC
# дерева steer статически (как PLUGINS_TLS), от системы — только libc. Так собирается плагин
# box-connector: связь с libsteer.so.<версия> привязала бы его к одной версии ядра.
if [ -n "${STEER_EXT_STATIC:-}" ] && [ -n "${STEER_EXT_APPS:-}" ]; then
    _xod="$OBJ/ext-tls"
    mkdir -p "$_xod"
    _xs=""
    for f in $(profile_var EXT_TLS_SRC); do _xs="$_xs $f"; done
    # shellcheck disable=SC2086
    compile "-O2 $APPF" "$_xod" $_xs
fi
for _ea in ${STEER_EXT_APPS:-}; do
    _en="${_ea%%:*}"; _ed="${_ea#*:}"
    _eod="$OBJ/ext-$_en"
    mkdir -p "$_eod"
    # shellcheck disable=SC2046,SC2086
    compile "-O2 $APPF -I$_ed" "$_eod" $(ls "$_ed"/*.c)
    if [ -n "${STEER_EXT_STATIC:-}" ]; then
        # shellcheck disable=SC2086
        $CC -o "$OUT/$_en" "$_eod"/*.o "$_xod"/*.o $_eldi -Wl,--gc-sections -s $LIBS
        continue
    fi
    # shellcheck disable=SC2086
    $CC -o "$OUT/$_en" "$_eod"/*.o "$OBJ/modcmd.o" "$SO" $_eldi $RPL \
        -Wl,--gc-sections -Wl,--as-needed -s $LIBS
done

# Клиент сокета `steer` — по-прежнему статический (build.sh собирает его сам).
echo "libs: готово в $OUT (раскладка 2.1: libsteer.so.$VERSION, steerd, net1, плагины $(profile_var PLUGINS_NET1) $(profile_var PLUGINS_STATIC) $(profile_var PLUGINS_TLS)${STEER_EXT_APPS:+, внешние: $STEER_EXT_APPS})"
