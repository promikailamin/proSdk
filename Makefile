TOOLS = javac kotlinc d8 aapt2 zipaligner apksigner gradle

.PHONY: all build arm64 install test clean

all: build install

build:
	@for t in $(TOOLS); do \
		$(MAKE) -B -C $$t; \
	done

arm64:
	@for t in $(TOOLS); do \
		$(MAKE) -B -C $$t arm64; \
	done

install:
	sh ./install.sh

test:
	$(MAKE) -C javac test
	$(MAKE) -C d8 test
	$(MAKE) -C aapt2 test

clean:
	@for t in $(TOOLS); do \
		$(MAKE) -C $$t clean; \
	done
