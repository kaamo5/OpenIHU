IHU_SDK := ../..
APP     := hello-rust
SRCS    :=
TARGET  := thumbv7a-pc-windows-msvc
EXTRA_LIBS := target/$(TARGET)/release/hello_rust.lib
include $(IHU_SDK)/sdk.mk

# Rust has no ready-made core library for this target, so it is built from source: an unstable feature that
# RUSTC_BOOTSTRAP turns on in a stable compiler. The CPU settings match IHU_CFLAGS in sdk.mk.
export RUSTC_BOOTSTRAP := 1
export RUSTFLAGS := -C target-cpu=cortex-a15 -C target-feature=-neon,-d32,+vfp4d16sp,+strict-align,+no-movt

$(EXTRA_LIBS): Cargo.toml Makefile $(wildcard src/*.rs)
	cargo build --release -Zbuild-std=core,alloc --target $(TARGET)

clean: clean-rust
clean-rust:
	rm -rf target
.PHONY: clean-rust
