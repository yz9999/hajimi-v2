# Hajimi Desktop build entry points (Windows / macOS / Linux)
# Pure-Rust stack: core/ (proxy engine), daemon/ (privileged TUN helper), native-gui/ (egui desktop)
BUILD_MODE ?= release
CARGO      ?= cargo
CC         ?= cc

ifeq ($(BUILD_MODE),release)
  CARGO_PROFILE := --release
  TARGET_SUBDIR := release
else
  CARGO_PROFILE :=
  TARGET_SUBDIR := debug
endif

.PHONY: all core daemon gui test test-c fmt fmt-check clippy audit package clean

all: core daemon gui

core:
	$(CARGO) build --manifest-path core/Cargo.toml --workspace $(CARGO_PROFILE)

daemon:
	$(CARGO) build --manifest-path daemon/Cargo.toml --workspace $(CARGO_PROFILE)

gui:
	$(CARGO) build --manifest-path native-gui/Cargo.toml $(CARGO_PROFILE)

test:
	$(CARGO) test --manifest-path core/Cargo.toml --workspace
	$(CARGO) test --manifest-path daemon/Cargo.toml --workspace
	$(CARGO) test --manifest-path native-gui/Cargo.toml

# C11 ABI, Linux IPC, and wire-vector regression tests (Linux / macOS)
test-c:
	$(CC) -std=c11 -O2 -Wall -Wextra -Werror -Icore/crates/hajimi-core-api/include \
	  tests/c_abi_and_algorithms_test.c -o ./hajimi_c_test
	./hajimi_c_test
	$(CC) -std=c11 -O2 -Wall -Wextra -Werror tests/wire_protocols_v090_test.c -lm -o ./wire_v090_test
	./wire_v090_test
	@if [ "$$(uname -s)" = "Linux" ]; then \
	  $(CC) -std=c11 -O2 -Wall -Wextra -Werror tests/unix_ipc_scm_rights_test.c -o ./unix_ipc_test && ./unix_ipc_test; \
	fi
	rm -f ./hajimi_c_test ./wire_v090_test ./unix_ipc_test

fmt:
	$(CARGO) fmt --manifest-path core/Cargo.toml --all
	$(CARGO) fmt --manifest-path daemon/Cargo.toml --all
	$(CARGO) fmt --manifest-path native-gui/Cargo.toml

fmt-check:
	$(CARGO) fmt --manifest-path core/Cargo.toml --all -- --check
	$(CARGO) fmt --manifest-path daemon/Cargo.toml --all -- --check
	$(CARGO) fmt --manifest-path native-gui/Cargo.toml -- --check

clippy:
	$(CARGO) clippy --manifest-path core/Cargo.toml --workspace --all-targets
	$(CARGO) clippy --manifest-path daemon/Cargo.toml --workspace --all-targets
	$(CARGO) clippy --manifest-path native-gui/Cargo.toml --all-targets

audit:
	cargo audit --file core/Cargo.lock
	cargo audit --file daemon/Cargo.lock
	cargo audit --file native-gui/Cargo.lock

# Builds + packages for the current host (macOS .dmg / Linux .deb + tar.gz)
package:
	bash scripts/build-all-platforms.sh

clean:
	$(CARGO) clean --manifest-path core/Cargo.toml
	$(CARGO) clean --manifest-path daemon/Cargo.toml
	$(CARGO) clean --manifest-path native-gui/Cargo.toml
	rm -rf release-installer release-bundle portable deb universal-bins dmg-*
