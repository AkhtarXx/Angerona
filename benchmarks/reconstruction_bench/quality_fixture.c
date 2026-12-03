#include <errno.h>
#include <stdio.h>
#include <stdlib.h>

static int read_value(const char *text, long *result) {
    char *end = NULL;
    errno = 0;
    *result = strtol(text, &end, 10);
    return errno == 0 && end != text && *end == '\0'
        && *result >= -1000 && *result <= 1000;
}

int main(int argc, char *argv[]) {
    long a, b;
    if (argc != 3 || !read_value(argv[1], &a) || !read_value(argv[2], &b)) {
        fputs("two bounded integers required\n", stderr);
        return 2;
    }

#if defined(DIVERGENT_CONTROL)
    long distance = a > b ? a - b : b - a;
    if (a == -1000) distance += 1;
#elif defined(MATCHING_CONTROL)
    long distance = labs(a - b);
#else
    long distance = a > b ? a - b : b - a;
#endif
    printf("%ld\n", distance);
    return 0;
}
