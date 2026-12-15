#ifndef STEER_WBCLIENT_H
#define STEER_WBCLIENT_H
#include <stdio.h>
#include "plugkit.h"
void wb_print_json(FILE *f, const struct pkj *j);
int wb_cli_scan(const struct pk_out *po);
#endif
