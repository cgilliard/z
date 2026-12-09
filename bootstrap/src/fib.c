#include <stdio.h>

int main(void) {
    int n = 10;
    int a = 0, b = 1;

    for (int i = 0; i < n; i++) {
        printf("%llu%s", (unsigned long long)a, (i + 1 < n) ? " " : "\n");
        int next = a + b;
        a = b;
        b = next;
    }

    return 0;
}

