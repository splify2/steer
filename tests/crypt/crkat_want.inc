/* Итоги crkat: `crkat print` на x86_64 после сверки crdiff. */
static const char *const crkat_want[] = {
    "3936ca67349e1115f538d255a3d0345a", /* hash */
    "d3c95626db78abd6013d41ef09259515", /* keccak */
    "a6ae3c92492ade37fb81d0bd576e1cb4", /* aes128gcm */
    "30ea9aef2635f93623806bf125d014c2", /* aes256gcm */
    "d55512a1aafefd511804f0718ca503fa", /* chapoly */
    "42434ae3673bfa86eceba4f92deaf856", /* stream */
    "f022b3441084806794f6696f7399e0d3", /* x25519 */
    "7e5906b7c0e1829e4d0c25851f3e2fbe", /* ed25519 */
    "679156fea1618286547e3dd7922b81d3", /* ec */
    "9279aba84b65c836059f143f595b35fa", /* sig */
    "a17f22c888c79f9a47b7121a24b3b295", /* mlkem */
    "8150a65e854b9bbbd52eefd048eb025c", /* mldsa */
};
