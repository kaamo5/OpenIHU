# hello-rust: a Rust program for Windows CE 7

> ⚠️ **Emulator only.** This has run on Windows Embedded Compact 7 in QEMU. It has never run in a car: don't put it in one.

A small test that Rust code works on this system: heap, collections, decimals, error handling and threads. It has no
window and prints its results as debug output. It has nothing to do with CarPlay.

## Build

You need the SDK's tools (clang, lld, llvm), Rust, and Rust's library source: `rustup component add rust-src`.

```
make -C ../.. libs
make
```

Rust from Homebrew has no `rustup`. Download `rust-src` for your exact Rust version from
`https://static.rust-lang.org/dist/` and set `__CARGO_TESTS_ONLY_SRC_ROOT` to its `library` folder.

## Good to know

- Rust doesn't support Windows CE, so only `core` and `alloc` are available. There is no `std`: no files, network or
  threads except through system calls, and most ready-made crates won't work.
- Call system functions through the SDK's `ihu_x_` names. `ihu-check` rejects the build if you don't.
- The build uses unstable Rust features. It was tested with Rust 1.100.1, and a later version may need changes. Rust
  already warns that some of the CPU settings will become errors.
