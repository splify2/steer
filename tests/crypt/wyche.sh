#!/bin/sh
# Прогнать векторы Wycheproof по своей криптографии: скачать закреплённый снимок, сверить суммы, развернуть, сверить.
# Мегабайты чужих JSON в репозитории не лежат — как и исходники wolfSSL стендов (build/wolfssl/fetch.sh).
#
#     sh tests/crypt/wyche.sh          WYCHE=/каталог — готовые файлы; без сети и без них — пропуск словами
set -u
cd "$(dirname "$0")/../.." || exit 2
COMMIT=cb2308fa39a7451e03405ef4796d62dc9924d82d
CC="${CC:-cc}"; B="${BUILD:-build}/wyche"; D="${WYCHE:-$B/json}"
mkdir -p "$B" "$D"
cat >"$B/sums" <<'EOF'
985e5ecc172e181eaf49e89508b9470dcf478002eb7e8559c707eb42dc97dfe7  aes_gcm.json
fe61d25f90e1bde4461d00eafe61049e5f29bd999f36b766df9cda90906ad53d  chacha20_poly1305.json
648f16d077caf2400d02331ca51f44744c72c799830c8d0595d0b18b6dd9f886  ecdh_secp256r1_ecpoint.json
ffa7835fe1de359dff762c8f1272b98acebd5578e2f855d969051ff956c6dca3  ecdh_secp384r1_ecpoint.json
182db4f3e230f6f9fa9f800d2a614dede30284b8e8438bbfe1171905402e9332  ecdsa_secp256r1_sha256.json
8e940baad7c6172c58c8f354b10366d307be43a3cb82a5880cb46686c3e8f858  ecdsa_secp256r1_sha512.json
8a5b3ae1760975143414811f13588c24d951d9d8c904195087ba327591dfe9cc  ecdsa_secp384r1_sha384.json
f44bae32e419fc75c5b5af751cff4e35145cfbcc24944e378d5f30889d310513  ecdsa_secp384r1_sha512.json
ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3  ed25519.json
bb2b462a38b251cb52a2aede706d6d4b62b26864f4e80c95497507ddb07c5f1e  hkdf_sha256.json
69ff6ea3657bb9c1b8cdffbbb4e7832353d08fd15c0d9997b03f7a6b180e3678  hkdf_sha384.json
b521c6180a862247986392d3cb49b511fc7fe790e75bee236f84e36ca290c7c0  hmac_sha1.json
2d201cfa61d1bf95e6f5d07d96634b4a348b31e8eaa277ad7c8d09677b7a743f  hmac_sha256.json
1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034  mldsa_65_verify.json
c59c067ae794c343df575dd90f6f7458f51881b11a22d6e9d8677c8d9ee21e90  mlkem_768.json
9d4381f94c40853bba430245b94968b7390d9175aacd9f1ae4e250a71c78b713  mlkem_768_encaps.json
fde5abe284396f4cb3c4610b90d680f0b57782e94c3365c97aee59e24881ebe4  mlkem_768_keygen_seed.json
e4438ab7d4dd7b6ace7165e45aeed4403082f981f86300c8369f69d3d071060a  mlkem_768_semi_expanded_decaps.json
b22a8d9a2e7e47f681d0ff1d1a55455daaf325d989c64ad005f848bd50b9b4c0  rsa_pss_2048_sha256_mgf1_0.json
7f6efafc160f4816b96cbf1c12188a31051d7e3f001e27505d9edb5f2a0e325c  rsa_pss_2048_sha256_mgf1_32.json
af1e1c1c593edf91be3e9880927231d57f9df082f2d8caec2a61d9874ade101f  rsa_pss_4096_sha512_mgf1_32.json
1fac515f67fea8ccbf44ea08fde2de00cd76169f774a54ce2994c9963c31e84f  rsa_pss_misc.json
94a917b01ff50fb874cfc05bf29b4af44868d944a6558201cf18380da93fb393  rsa_signature_2048_sha256.json
73499ee649d8fb703b3f0f455fa36f7682fde677c590a736958ebce05ab27dae  rsa_signature_3072_sha384.json
9d6e67b1eb0d7040db411835238efd20e9302399a258bdff82de3f38e0f2855a  rsa_signature_4096_sha512.json
35c3f5231cf25cc640b524d403461deee9e49441d5d915a3a25b2c8ff5adbe7d  x25519.json
a79de072571b90eb40c3a63ce0c7f75dcb4b62323c8870228e1f61dcc61d63a9  xchacha20_poly1305.json
EOF
if ! (cd "$D" && sha256sum -c --quiet) <"$B/sums" >/dev/null 2>&1; then
	while read -r _ f; do
		curl -fsSL --max-time 60 -o "$D/$f" "https://raw.githubusercontent.com/C2SP/wycheproof/$COMMIT/testvectors_v1/${f%.json}_test.json" 2>/dev/null || {
			echo "wyche: векторы не скачались ($f) — ПРОПУЩЕНО"; exit 0; }
	done <"$B/sums"
	(cd "$D" && sha256sum -c --quiet) <"$B/sums" || { echo "wyche: сумма не та — чужой файл"; exit 1; }
fi
python3 -I tests/crypt/wyche.py "$D" >"$B/vec.txt" || exit 1
$CC -O1 -g -fsanitize=address,undefined -Wall -Wextra -o "$B/crwyche" tests/crypt/crwyche.c src/crypt/*.c 2>/dev/null ||
	$CC -O2 -Wall -Wextra -o "$B/crwyche" tests/crypt/crwyche.c src/crypt/*.c || exit 1
"$B/crwyche" <"$B/vec.txt" && SC_BENCH_SOFT=1 "$B/crwyche" <"$B/vec.txt"
