/* Версия net1 (plugins/net1/plugin.json; сверяет tests/buildmatch.sh) — отдельным заголовком без зависимостей:
 * её знает и менеджер плагинов ядра. С 2.8 net1 — библиотека пакета steer-core, и зависимость плагина
 * requires.plugins.net1 удовлетворяет ядро этой версией (src/pluginmgr/pminst.c, pm_core_lib_version). */
#ifndef STEER_S2PVER_H
#define STEER_S2PVER_H
#define S2P_NET_VERSION "1.19.0"
#endif
