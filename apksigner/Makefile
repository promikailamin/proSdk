CC ?= gcc
ARM64_CC ?= aarch64-linux-gnu-gcc
TARGET = apksigner

all: $(TARGET)

$(TARGET): src/apksigner.c
	$(CC) -std=c99 -O2 -s -Wall -Wextra -Wno-deprecated-declarations src/apksigner.c -o $(TARGET) -lcrypto -lz

arm64: src/apksigner.c
	@if [ "$$(uname -m)" = "aarch64" ] || [ "$$(uname -m)" = "arm64" ]; then \
		$(CC) -std=c99 -O2 -s -Wall -Wextra -Wno-deprecated-declarations src/apksigner.c -o $(TARGET)-arm64 -lcrypto -lz; \
	else \
		$(ARM64_CC) -std=c99 -O2 -s -Wall -Wextra -Wno-deprecated-declarations src/apksigner.c -o $(TARGET)-arm64 -lcrypto -lz; \
	fi

clean:
	rm -f $(TARGET) $(TARGET)-arm64
