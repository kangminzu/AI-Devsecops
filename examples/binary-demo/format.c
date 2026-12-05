#include "shared.h"

#include <stdio.h>

int format_square(unsigned int value, char *buffer, size_t buffer_size) {
    return snprintf(buffer, buffer_size, "square=%u\n", value * value);
}
