# Tests

## Without Volvo files

```
python3 -m unittest discover tests
```

Takes under a minute. GitHub runs this on every push. The tests make their own small, fake software parts, so they
show that the tools work, **not** that the result is safe to flash.

You need Python 3.8+, `liblz4`, `make`, `clang`, `lld` and `llvm`. Tests for missing tools are skipped.

- Ubuntu: `sudo apt install liblz4-1 make clang lld llvm`
- macOS: `brew install lz4 llvm lld`, then `export PATH="$(brew --prefix llvm)/bin:$PATH"`

| File | Checks |
|---|---|
| `test_containers.py` | VBF, LZSS, LZ4, FAT32 and CE ROM code, also with damaged data. The LZ4 output is read back with `liblz4` |
| `test_patches.py` | what each of the 69 edits and the experiments does, and the patch scripts and `vbf_tool.py` on fake parts |
| `test_sdk.py` | app packages, the autostart patch, `ihu-check`, and a full SDK build |

If you change an edit, change it in `EXPECTED` in `test_patches.py` too.

## With your own stock files

Put `EXE_32141790.vbf` and `EXE_32141792.vbf` in a folder **outside** this repository:

```
IHU_STOCK_DIR=~/volvo-stock python3 tests/test_stock.py -v
```

This patches both files in a temporary folder and checks that:

- they are the stock files the guide was written for
- each search pattern is found exactly once
- only the listed bytes changed
- `liblz4` can read every OS frame
- the patched files match the recorded hashes

Expect 10 to 20 minutes, about 5 GB of memory and 2 GB of disk space. These are estimates: nobody has run it on the
real files yet. Your files are only read, and the patched copies are deleted at the end. If the run
is killed or times out, delete the `openihu-test-*` folders in your temporary folder yourself.

No hashes of patched files are recorded yet, so that test is skipped and prints the hash. If everything else passes,
put the hash in `PATCHED` in `test_stock.py`.

**Never commit stock or patched files, or parts of them. Only hashes.** Don't connect a computer that has them to a
public repository as a GitHub Actions runner: a pull request could run code on it and copy them.
