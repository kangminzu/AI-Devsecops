#include "shared.h"

#include <stdio.h>

int main(int argc, char *argv[]) {
    unsigned int value;
    char output[32];
    enum parse_result parsed;

    if (argc != 2) {
        fputs("usage: binary-demo INTEGER\n", stderr);
        return 64;
    }

    parsed = parse_number(argv[1], &value);
    if (parsed == PARSE_NOT_INTEGER) {
        fputs("error: input must be an integer\n", stderr);
        return 65;
    }
    if (parsed == PARSE_OUT_OF_RANGE) {
        fputs("error: input must be between 0 and 9999\n", stderr);
        return 65;
    }

    if (format_square(value, output, sizeof(output)) < 0) {
        fputs("error: output formatting failed\n", stderr);
        return 70;
    }
    fputs(output, stdout);
    return 0;
}
