#include <stdio.h>
#include <syslog.h>

void vulnerable(char *saisie) {
    // ruleid: secflow.c.cwe-134.format-non-controle
    printf(saisie);
    // ruleid: secflow.c.cwe-134.format-non-controle
    fprintf(stderr, saisie);
    // ruleid: secflow.c.cwe-134.format-non-controle
    syslog(LOG_INFO, saisie);
}

void sur(char *saisie) {
    // ok: secflow.c.cwe-134.format-non-controle
    printf("%s", saisie);
    // ok: secflow.c.cwe-134.format-non-controle
    fprintf(stderr, "erreur : %s\n", saisie);
    // ok: secflow.c.cwe-134.format-non-controle
    syslog(LOG_INFO, "connexion de %s", saisie);
}
