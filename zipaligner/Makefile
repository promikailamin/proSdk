CC ?= gcc
ARM64_CC ?= aarch64-linux-gnu-gcc
TARGET = zipaligner

all: $(TARGET)

$(TARGET): src/zipalign.c
	$(CC) -std=c99 -O2 -s -Wall -Wextra src/zipalign.c -o $(TARGET)

arm64: src/zipalign.c
	@if [ "$$(uname -m)" = "aarch64" ] || [ "$$(uname -m)" = "arm64" ]; then \
		$(CC) -std=c99 -O2 -s -Wall -Wextra src/zipalign.c -o $(TARGET)-arm64; \
	else \
		$(ARM64_CC) -std=c99 -O2 -s -Wall -Wextra src/zipalign.c -o $(TARGET)-arm64; \
	fi

clean:
	rm -f $(TARGET) $(TARGET)-arm64
