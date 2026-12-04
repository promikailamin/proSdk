CC ?= gcc
ARM64_CC ?= aarch64-linux-gnu-gcc

SRCS = src/main.c src/lexer.c src/parser.c src/codegen.c
HDRS = src/javac.h
TARGET = javac

CFLAGS_SIZE = -std=c99 -O3 -flto -ffunction-sections -fdata-sections -Wall -Wextra -Wno-unused-parameter
LDFLAGS_SIZE = -flto -Wl,--gc-sections -s -lz

CFLAGS_FAST = -std=c99 -O3 -Wall -Wextra -Wno-unused-parameter
LDFLAGS_FAST = -s -lz

.PHONY: all fast arm64 clean test

all: $(TARGET)

$(TARGET): $(SRCS) $(HDRS)
	$(CC) $(CFLAGS_SIZE) $(SRCS) -o $(TARGET) $(LDFLAGS_SIZE)

fast: $(SRCS) $(HDRS)
	$(CC) $(CFLAGS_FAST) $(SRCS) -o $(TARGET) $(LDFLAGS_FAST)

arm64: $(SRCS) $(HDRS)
	@if [ "$$(uname -m)" = "aarch64" ] || [ "$$(uname -m)" = "arm64" ]; then \
		$(CC) $(CFLAGS_SIZE) $(SRCS) -o $(TARGET)-arm64 $(LDFLAGS_SIZE); \
	else \
		$(ARM64_CC) $(CFLAGS_SIZE) $(SRCS) -o $(TARGET)-arm64 $(LDFLAGS_SIZE); \
	fi

test: $(TARGET)
	env -u BASH_ENV /bin/bash ./tests/run_tests.sh ./$(TARGET)

clean:
	rm -f $(TARGET) $(TARGET)-arm64
	rm -rf tests/out
