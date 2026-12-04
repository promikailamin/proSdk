CC ?= gcc
ARM64_CC ?= aarch64-linux-gnu-gcc
TARGET = kotlinc

SRCS = src/kotlinc.c ../javac/src/lexer.c ../javac/src/parser.c ../javac/src/codegen.c
CFLAGS = -std=c99 -O3 -s -Wall -Wextra -Wno-unused-parameter

all: $(TARGET)

$(TARGET): $(SRCS)
	$(CC) $(CFLAGS) $(SRCS) -o $(TARGET) -lz

arm64: $(SRCS)
	@if [ "$$(uname -m)" = "aarch64" ] || [ "$$(uname -m)" = "arm64" ]; then \
		$(CC) $(CFLAGS) $(SRCS) -o $(TARGET)-arm64 -lz; \
	else \
		$(ARM64_CC) $(CFLAGS) $(SRCS) -o $(TARGET)-arm64 -lz; \
	fi

clean:
	rm -f $(TARGET) $(TARGET)-arm64
