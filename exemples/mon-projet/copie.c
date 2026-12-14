/* Exemple C avec des failles VOLONTAIRES, pour essayer SecFlow. */
#include <stdio.h>
#include <string.h>

void accueil(char *nom) {
    char tampon[32];
    strcpy(tampon, nom);
    printf(tampon);
}
