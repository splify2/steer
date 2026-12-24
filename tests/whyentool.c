/* Причины со stdin → why_en (src/proto/whyen.c), для tests/logtext.py. */
#include <stdio.h>
#include <string.h>
#include "whyen.h"
int main(void) {
    char b[2048];
    while (fgets(b, sizeof(b), stdin)) {
        b[strcspn(b, "\n")] = 0;
        puts(why_en(b));
    }
    return 0;
}
