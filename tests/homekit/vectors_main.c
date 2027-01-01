// SPDX-License-Identifier: MIT
#include <stdio.h>
#include "vectors.h"

int main(void) {
    for (int i = 0; vector_name(i); i++)
        printf("%s %d\n", vector_name(i), vector_good(i));
}
