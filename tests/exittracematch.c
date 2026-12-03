#include <assert.h>
#include <stdio.h>
#include "exittrace.h"
int main(void) {
    struct exit_sample s={0};
    assert(!exit_parse("ip=198.51.100.1\nloc=DE\n",&s) && !strcmp(s.ip,"198.51.100.1") && s.at>0);
    assert(!exit_parse("warp=on\r\nip=2001:db8::7\r\nloc=NL",&s) && !strcmp(s.cc,"NL"));
    const char *bad[]={"loc=DE", "ip=300.2.3.4\nloc=DE", "ip=1::2::3\nloc=DE", "ip=::1\nloc=D", "ip=::1\nloc=TOOLONG", "ip=203.0.113.1................................................\nloc=DE"};
    for (size_t i=0;i<sizeof bad/sizeof *bad;i++) assert(exit_parse(bad[i],&s) && !strcmp(s.ip,"2001:db8::7"));
    puts("exittracematch: OK");
}
