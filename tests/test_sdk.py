"""The SDK: app packages, the autostart patch, ihu-check, and a full build."""
import contextlib, io, struct, warnings, zipfile
from helpers import *

TOOLS = os.path.join(SDK, 'tools')
AUTOSTART, CHECK = (os.path.join(TOOLS, n) for n in ('ihu-autostart-patch.py', 'ihu-check.py'))
ihu_vbf = load(os.path.join(TOOLS, 'ihu-vbf.py'))
LLVM = 'clang', 'clang++', 'lld-link', 'llvm-objcopy', 'llvm-nm', 'llvm-readobj'


class AppPackage(TestCase):
    def setUp(self):
        super().setUp(); self.t = self.tmp(); os.makedirs(self.p('pkg', 'qml'))
        conf = write(self.p('app.conf'), b'PackageID = 0x4F490001\nPartNumber = 49000001AA\n'
                                         b'ApplicationName = Test\nViewProcess = Test.exe\n')
        code, out = run(os.path.join(TOOLS, 'ihu-manifest.py'), conf, self.p('pkg', 'ManifestFile.ini'))
        self.assertEqual(code, 0, out)
        write(self.p('pkg', 'qml', 'main.qml'), b'Item {}' * 50)

    def p(self, *a): return os.path.join(self.t, *a)

    def call(self, f, *a):
        with contextlib.redirect_stdout(io.StringIO()), warnings.catch_warnings():
            warnings.simplefilter('ignore', ResourceWarning); return f(*a)

    def stops(self, f, *a):
        with self.assertRaises(SystemExit): self.call(f, *a)

    def package(self, name, files):
        """a package VBF with any zip name and any names inside the zip"""
        z = io.BytesIO()
        with zipfile.ZipFile(z, 'w') as f:
            for n, d in files.items(): f.writestr(n, d)
        body = b''.join(struct.pack('>II', a, len(d)) + d + struct.pack('>H', binascii.crc_hqx(d, 0xFFFF))
                        for a, d in ((0xFFFFFFFF, name), (0xFFFFFF02, z.getvalue())))
        return write(self.p('made.vbf'), b'header{ file_checksum = 0x%08X; }' % zlib.crc32(body) + body)

    def test_pack_and_unpack(self):
        self.call(ihu_vbf.pack, self.p('pkg'), self.p('a.vbf')); self.call(ihu_vbf.unpack, self.p('a.vbf'), self.p('o'))
        self.assertTrue(os.path.exists(self.p('o', '0x4F490001.zip')))
        for f in ('ManifestFile.ini', os.path.join('qml', 'main.qml')):
            self.assertEqual(read(self.p('o', 'pkg', f)), read(self.p('pkg', f)))

    def test_damaged_packages(self):
        self.call(ihu_vbf.pack, self.p('pkg'), self.p('a.vbf')); d = read(self.p('a.vbf'))
        flipped = bytearray(d); flipped[-30] ^= 1
        for bad in (bytes(flipped), d[:-40]):
            self.stops(ihu_vbf.info, write(self.p('bad.vbf'), bad)); self.stops(ihu_vbf.unpack, self.p('bad.vbf'), self.p('o'))
            self.assertFalse(os.path.exists(self.p('o')))

    def test_unsafe_zip_names(self):
        for name in ('../evil.zip', self.p('evil.zip'), '.zshrc', 'made.vbf', '0x4F490001.zip/../evil.zip'):
            f = self.package(name.encode(), {'a': b'x'}); before = sorted(os.listdir(self.t)), read(f)
            with self.subTest(name):
                self.stops(ihu_vbf.unpack, f, self.t)
                self.assertEqual((sorted(os.listdir(self.t)), read(f)), before)

    def test_unsafe_names_in_the_zip(self):
        for name in ('../../evil', '../pkg2/evil', self.p('evil')):
            with self.subTest(name):
                self.stops(ihu_vbf.unpack, self.package(b'0x4F490001.zip', {name: b'x'}), self.p('o'))
                self.assertFalse(any('evil' in f for _, _, fs in os.walk(self.t) for f in fs))

    def test_zip_bomb(self):
        f = self.package(b'0x4F490001.zip', {'big': bytes(5000)})
        limit = ihu_vbf.MAX_UNPACKED; ihu_vbf.MAX_UNPACKED = 4999
        self.addCleanup(setattr, ihu_vbf, 'MAX_UNPACKED', limit)
        self.stops(ihu_vbf.unpack, f, self.p('o')); self.assertFalse(os.path.exists(self.p('o', 'pkg', 'big')))

    def test_symlinks_are_not_packed(self):
        write(self.p('secret'), b'private')
        for target in (self.p('secret'), self.t):
            os.symlink(target, self.p('pkg', 'link'))
            self.stops(ihu_vbf.pack, self.p('pkg'), self.p('a.vbf')); self.assertFalse(os.path.exists(self.p('a.vbf')))
            os.remove(self.p('pkg', 'link'))


def fake_exe(imports=(b'Sleep',), end=True):
    """small CE program: .text, .data with the import table, a debug section and .reloc, then a signature"""
    d = bytearray(0x400); d[:2] = b'MZ'; struct.pack_into('<I', d, 0x3C, 0x80); d[0x80:0x84] = b'PE\0\0'
    struct.pack_into('<HHIIIHH', d, 0x84, 0x1C2, 4, 0, 0, 0, 224, 0x102); opt = 0x98
    struct.pack_into('<H', d, opt, 0x10B); struct.pack_into('<I', d, opt + 16, 0x1000)
    struct.pack_into('<III', d, opt + 28, 0x10000, 0x1000, 0x200); struct.pack_into('<II', d, opt + 56, 0x5000, 0x400)
    struct.pack_into('<H', d, opt + 68, 9); struct.pack_into('<I', d, opt + 92, 16)
    for i, rva, size in ((1, 0x2000, 40), (4, 0xC00, 16), (5, 0x4000, 12), (6, 0x3000, 28)):
        struct.pack_into('<II', d, opt + 96 + 8 * i, rva, size)
    for i, (n, rva, flags) in enumerate(((b'.text', 0x1000, 0x60000020), (b'.data', 0x2000, 0xC0000040),
                                         (b'.dbg', 0x3000, 0x42000040), (b'.reloc', 0x4000, 0x42000040))):
        struct.pack_into('<8sIIIIIIHHI', d, opt + 224 + 40 * i, n, 0x200, rva, 0x200, 0x400 + 0x200 * i, 0, 0, 0, 0, flags)
    x = bytearray(0x200); struct.pack_into('<5I', x, 0, 0x2080, 0, 0, 0x2060, 0x20C0); x[0x60:0x6C] = b'COREDLL.dll\0'; p = 0x100
    for j, s in enumerate(imports):
        for t in (0x80, 0xC0): struct.pack_into('<I', x, t + 4 * j, 0x2000 + p)
        x[p + 2:p + 2 + len(s)] = s; p += (len(s) + 4) & ~1
    if not end: return bytes(d) + bytes(0x200) + b'\1' * 0x610
    return (bytes(d) + bytes(0x200) + bytes(x) + b'DEBUGDIR'.ljust(0x200, b'\0')
            + struct.pack('<IIHH', 0x1000, 12, 0, 0).ljust(0x200, b'\0') + b'SIGNATURE'.ljust(16, b'\0'))


class Pe:
    def __init__(s, d):
        s.d = d; pe = struct.unpack_from('<I', d, 0x3C)[0]; s.opt = pe + 24
        s.machine, n = struct.unpack_from('<HH', d, pe + 4)
        s.entry = struct.unpack_from('<I', d, s.opt + 16)[0]
        s.version = struct.unpack_from('<HH', d, s.opt + 48); s.subsystem = struct.unpack_from('<H', d, s.opt + 68)[0]
        s.dirs = [struct.unpack_from('<II', d, s.opt + 96 + 8 * i) for i in range(16)]; s.sections = {}
        for i in range(n):
            nm, vs, va, rs, ro = struct.unpack_from('<8sIIII', d, s.opt + 224 + 40 * i)
            s.sections[nm.rstrip(b'\0').decode()] = va, d[ro:ro + rs]


class Autostart(TestCase):
    def setUp(self): super().setUp(); self.need(*LLVM); self.t = self.tmp()

    def p(self, n): return os.path.join(self.t, n)

    def test_patched_program(self):
        src = write(self.p('a.exe'), fake_exe()); code, out = run(AUTOSTART, src, self.p('b.exe'), '--launch', '\\A\\b.exe')
        self.assertEqual(code, 0, out); old, new = Pe(fake_exe()), Pe(read(self.p('b.exe')))
        va, stub = new.sections['.oihu']
        self.assertEqual(new.entry, va); self.assertIn('\\A\\b.exe\0'.encode('utf-16le'), stub)
        for name in old.sections: self.assertEqual(new.sections[name][1], old.sections[name][1], name)
        self.assertEqual(new.dirs[4], (0, 0), 'the signature is invalid after an edit')
        self.assertEqual(new.dirs[5][0], new.sections['.reloc'][0]); self.assertEqual(new.dirs[6][0], new.sections['.dbg'][0])
        code, out = run(CHECK, self.p('b.exe')); self.assertEqual(code, 0, out)
        for f in ('Sleep', 'CreateThread', 'CreateProcessW'): self.assertIn(f, out)
        self.assertNotEqual(run(AUTOSTART, self.p('b.exe'), self.p('c.exe'))[0], 0, 'patched twice')

    def test_output_over_the_input(self):
        src = write(self.p('a.exe'), fake_exe()); self.assertNotEqual(run(AUTOSTART, src, src)[0], 0)
        self.assertEqual(read(src), fake_exe())

    def test_import_table_without_an_end(self):
        self.assertNotEqual(run(AUTOSTART, write(self.p('a.exe'), fake_exe(end=False)), self.p('b.exe'))[0], 0)
        self.assertFalse(os.path.exists(self.p('b.exe')))

    def test_check_finds_runtime_helpers(self):
        code, out = run(CHECK, write(self.p('a.exe'), fake_exe((b'Sleep', b'__rt_sdiv'))))
        self.assertNotEqual(code, 0); self.assertIn('__rt_sdiv', out)


class Build(TestCase):
    TIMEOUT = 300

    def test_make(self):
        self.need('make', *LLVM); sdk = os.path.join(self.tmp(), 'sdk')
        shutil.copytree(SDK, sdk, ignore=shutil.ignore_patterns('*.o', '*.d', '*.exe', 'lib', 'imports_*.h'))
        p = subprocess.run(['make', '-C', sdk], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
        self.assertEqual(p.returncode, 0, p.stdout[-4000:])
        exes = {f: os.path.join(r, f) for r, _, fs in os.walk(sdk) for f in fs if f.endswith('.exe')}
        self.assertEqual(set(exes), {'ihuboot.exe', 'oihu-qmlhost.exe', 'hello-tile.exe', 'HelloTile.exe'})
        for name, path in exes.items():
            with self.subTest(name):
                e = Pe(read(path)); self.assertEqual((e.machine, e.version, e.subsystem), (0x1C2, (7, 0), 9))
                self.assertEqual(e.entry % 4, 0, 'CE starts the program in ARM state')
                self.assertEqual(e.dirs[1][0] % 4, 0); code, out = run(CHECK, path); self.assertEqual(code, 0, out)


if __name__ == '__main__': unittest.main()
