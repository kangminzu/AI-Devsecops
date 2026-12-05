#include "shared.h"

#include <limits.h>

enum parse_result parse_number(const char *text, unsigned int *value) {
    unsigned int parsed = 0;

    if (text == NULL || *text == '\0') {
        return PARSE_NOT_INTEGER;
    }

    for (; *text != '\0'; ++text) {
        unsigned int digit;

        if (*text < '0' || *text > '9') {
            return PARSE_NOT_INTEGER;
        }
        digit = (unsigned int)(*text - '0');
        if (parsed > (UINT_MAX - digit) / 10U) {
            return PARSE_OUT_OF_RANGE;
        }
        parsed = parsed * 10U + digit;
    }

    if (parsed > 9999U) {
        return PARSE_OUT_OF_RANGE;
    }
    *value = parsed;
    return PARSE_OK;
}
