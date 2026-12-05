# Hajimi Cross-Platform Desktop Build System (Windows / macOS / Linux)
# Pure-Rust Async Networking Stack (Zero sing-box / mihomo dependency)
BUILD_MODE ?= release
PYTHON     ?= python3

.PHONY: all core daemon prepare-ui ui-macos ui-windows ui-linux test

all: core daemon

core:
	cd core && RUSTFLAGS="-D warnings" cargo build --$(BUILD_MODE) --workspace

daemon:
	cd daemon && RUSTFLAGS="-D warnings" cargo build --$(BUILD_MODE) --workspace

prepare-ui:
	$(PYTHON) scripts/prepare_flutter_desktop.py
	cd ui && flutter pub get

ui-macos: core daemon prepare-ui
	cd ui && flutter build macos --release

ui-windows: core daemon prepare-ui
	cd ui && flutter build windows --release

ui-linux: core daemon prepare-ui
	cd ui && flutter build linux --release

test: core
	cc -std=c11 -O2 -Wall -Wextra -Werror -Icore/crates/hajimi-core-api/include tests/c_abi_and_algorithms_test.c -Lcore/target/release -lhajimi_core -Wl,-rpath,core/target/release -o ./hajimi_c_test && ./hajimi_c_test
	@$(PYTHON) -c "import pathlib; pathlib.Path('hajimi_c_test').unlink(missing_ok=True)"
	cd core && RUSTFLAGS="-D warnings" cargo test --workspace
	cd daemon && RUSTFLAGS="-D warnings" cargo test --workspace
	cd ui && flutter analyze --no-fatal-infos lib test && flutter test
