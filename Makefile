# Secure OTA: host build and tests.
SHELL       := /bin/bash
.SHELLFLAGS := -eo pipefail -c

CC      ?= gcc
CFLAGS  ?= -std=c99 -Wall -Wextra -Werror
INC      = -Iinclude -Itests
SRC      = src/sha2.c src/ed25519.c src/ota.c
TEST_SRC = tests/test_main.c tests/sim_flash.c
ARM_CC   = python3 -m ziglang cc -target thumb-freestanding-eabi -mcpu=cortex_m3 \
           -Os -std=c99 -ffreestanding -Iport/freestanding -Iinclude

.PHONY: all test vectors e2e mqtt sanitize opt arm clean
all: test vectors e2e

build:
	mkdir -p build

test: | build
	$(CC) $(CFLAGS) $(INC) -O2 -o build/ota_tests $(TEST_SRC) $(SRC)
	./build/ota_tests

# Published SHA-2 and RFC 8032 vectors, plus 400 cases signed by Python.
vectors: | build
	$(CC) $(CFLAGS) $(INC) -O2 -o build/vectors tests/vectors_main.c src/sha2.c src/ed25519.c
	python3 tools/make_vectors.py > build/vectors.txt
	./build/vectors < build/vectors.txt

# Sign a throwaway image with the real tool and install it through the C core.
e2e: | build
	python3 tools/otatool.py keygen --out build/e2e/keys
	head -c 9000 /dev/urandom > build/e2e/app.bin
	python3 tools/otatool.py sign --key build/e2e/keys/ota_private.pem --version 5 \
		--in build/e2e/app.bin --out build/e2e/app.ota
	$(CC) $(CFLAGS) $(INC) -O2 -o build/ota_e2e tests/e2e_main.c tests/sim_flash.c $(SRC)
	./build/ota_e2e build/e2e/app.ota build/e2e/keys/ota_public.bin

# The same image, but sent through a local MQTT broker first.
mqtt: e2e
	python3 tests/mqtt_roundtrip.py build/e2e/app.ota build/e2e/received.ota
	./build/ota_e2e build/e2e/received.ota build/e2e/keys/ota_public.bin

sanitize: | build
	$(CC) $(CFLAGS) $(INC) -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all \
		-o build/ota_tests_asan $(TEST_SRC) $(SRC)
	./build/ota_tests_asan

opt: | build
	for o in -O0 -O1 -O2 -O3 -Os; do \
		echo "== $$o =="; \
		$(CC) $(CFLAGS) $(INC) $$o -o build/t $(TEST_SRC) $(SRC); \
		./build/t | tail -1; \
	done

# Code size for a Cortex-M3 (pip install ziglang).
arm: | build
	for f in sha2 ed25519 ota; do $(ARM_CC) -c src/$$f.c -o build/$$f.o; done
	size -t build/sha2.o build/ed25519.o build/ota.o

clean:
	rm -rf build
