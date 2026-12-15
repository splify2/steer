/* Программа плагина warpbox (plugins/warpbox/plugin.json): вид warp — хук expand и помощник
 * развёрнутой группы, — и подкоманды `steer warp-reg`, `warp-scan`. С ядром — только через API
 * (src/plugkit). */
#include "plugkit.h"
#include "wbexpand.h"
#include "wbcontrol.h"

int cmd_warp(const struct pk_out *po);
int wb_diag_child(const struct pk_args *a);
int cmd_warp_reg(const char *path);
int cmd_warp_scan(const struct pk_out *po);

static int r_warp(const struct pk_args *a) { return cmd_warp(a->out); }
static int r_expand(const struct pk_args *a) { (void)a; return cmd_warp_expand(); }
static int r_reg(const struct pk_args *a) { return cmd_warp_reg(a->pos[0]); }
static int r_scan(const struct pk_args *a) {
    if (!a->out) pk_fail("warp-scan: нужен --conf — файл настройки выхода (команду зовёт ядро: steer warp-scan <выход>)");
    return cmd_warp_scan(a->out);
}

static const struct pk_cmd CMDS[] = {
    { "warp", "<выход>", 0, 1, "", "вести выход kind: warp: регистрация, подбор точек, замена", 1, r_warp },
    { "warp-diagnostic", "", 0, 0, "slot: scan-until: ignore-ports: match-country:", "внутренняя проба владельца", 1, wb_diag_child },
    { "warp-expand", "", 0, 0, "", "хук expand вида warp: вход — JSON выхода в stdin", 0, r_expand },
    { "warp-caps", "", 0, 0, "", "возможности WARP", 0, wb_control },
    { "warp-status", "<выход>", 1, 1, "", "состояние WARP", 0, wb_control },
    { "warp-action", "<выход> <тело>", 2, 2, "", "операция WARP", 0, wb_control },
    { "warp-job", "<выход> <id>", 2, 2, "", "квитанция WARP", 0, wb_control },
    { "warp-reg", "<файл>", 1, 1, "", "зарегистрировать устройство WARP", 0, r_reg },
    { "warp-scan", "<выход>", 1, 1, "", "подобрать точки входа WARP для выхода", 0, r_scan },
};

PK_PROGRAM("warpbox", CMDS);
