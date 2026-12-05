#ifndef BINARY_DEMO_SHARED_H
#define BINARY_DEMO_SHARED_H

#include <stddef.h>

enum parse_result {
    PARSE_OK = 0,
    PARSE_NOT_INTEGER,
    PARSE_OUT_OF_RANGE,
};

enum parse_result parse_number(const char *text, unsigned int *value);
int format_square(unsigned int value, char *buffer, size_t buffer_size);

#endif
