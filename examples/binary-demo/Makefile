CC ?= cc
STRIP ?= strip
CFLAGS ?= -std=c17 -O2 -g -Wall -Wextra -Werror -pedantic

BUILD_DIR := build
SOURCES := main.c input.c format.c
SYMBOL_BINARY := $(BUILD_DIR)/binary-demo
STRIPPED_BINARY := $(BUILD_DIR)/binary-demo-stripped
UNAME_S := $(shell uname -s)

ifeq ($(UNAME_S),Linux)
STRIP_BINARY = $(STRIP) -s -o $@ $<
else
STRIP_BINARY = cp $< $@ && $(STRIP) -x $@
endif

.PHONY: all clean verify

all: $(SYMBOL_BINARY) $(STRIPPED_BINARY)

$(BUILD_DIR):
	mkdir -p $@

$(SYMBOL_BINARY): $(SOURCES) shared.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $@ $(SOURCES)

$(STRIPPED_BINARY): $(SYMBOL_BINARY)
	$(STRIP_BINARY)

verify: all
	python3 verify.py --contract contract.json

clean:
	rm -rf $(BUILD_DIR)
