#include <stdio.h>
#include <string.h>

void vulnerable(char *src) {
    char buf[16];
    // ruleid: secflow.c.cwe-120.copie-non-bornee
    strcpy(buf, src);
    // ruleid: secflow.c.cwe-120.copie-non-bornee
    strcat(buf, src);
    // ruleid: secflow.c.cwe-120.copie-non-bornee
    sprintf(buf, "%s", src);
    // ruleid: secflow.c.cwe-120.copie-non-bornee
    gets(buf);
}

void sur(char *src) {
    char buf[16];
    // ok: secflow.c.cwe-120.copie-non-bornee
    snprintf(buf, sizeof(buf), "%s", src);
    // ok: secflow.c.cwe-120.copie-non-bornee
    strncpy(buf, src, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';
    // ok: secflow.c.cwe-120.copie-non-bornee
    fgets(buf, sizeof(buf), stdin);
}
