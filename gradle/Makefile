CC ?= gcc
ARM64_CC ?= aarch64-linux-gnu-gcc
TARGET = gradle

all: $(TARGET)

$(TARGET): src/gradle.c src/deps.c
	$(CC) -std=c99 -D_POSIX_C_SOURCE=200809L -O2 -s -Wall -Wextra src/gradle.c -o $(TARGET) -lz

arm64: src/gradle.c src/deps.c
	@if [ "$$(uname -m)" = "aarch64" ] || [ "$$(uname -m)" = "arm64" ]; then \
		$(CC) -std=c99 -D_POSIX_C_SOURCE=200809L -O2 -s -Wall -Wextra src/gradle.c -o $(TARGET)-arm64 -lz; \
	else \
		$(ARM64_CC) -std=c99 -D_POSIX_C_SOURCE=200809L -O2 -s -Wall -Wextra src/gradle.c -o $(TARGET)-arm64 -lz; \
	fi

clean:
	rm -f $(TARGET) $(TARGET)-arm64
