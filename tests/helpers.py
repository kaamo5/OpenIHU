"""Shared by all tests: made-up software parts (no Volvo data in here) and the checks for a patched part.

The builders and decoders below are written from the format notes in PATCHES.md and do not use ihulib, so a
mistake in ihulib can't hide itself."""
import atexit, binascii, ctypes, ctypes.util, faulthandler, importlib.util, os, random, re, shutil, struct, subprocess
import sys, tempfile, unittest, zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CARPLAY = os.path.join(ROOT, 'docs', 'carplay-fullscreen')
SDK = os.path.join(ROOT, 'sdk')
sys.path.insert(0, CARPLAY)
import ihulib as L, patch_app, patch_os

APP, OS = '32141790', '32141792'


def quiet(*a): pass


class TestCase(unittest.TestCase):
    TIMEOUT = 60

    def setUp(self):                        # a parser that loops forever must fail, not hang
        faulthandler.dump_traceback_later(self.TIMEOUT, exit=True)
        self.addCleanup(faulthandler.cancel_dump_traceback_later)

    def need(self, *tools):
        for t in tools:
            if not shutil.which(t): missing(t)

    def tmp(self): return tmpdir(self.addCleanup)


def missing(what):
    """Skip on a contributor's computer; fail in CI, where a silent skip would hide a broken setup."""
    if os.environ.get('CI'): raise AssertionError(f'{what} is not installed')
    raise unittest.SkipTest(f'{what} is not installed')


def tmpdir(cleanup):
    d = tempfile.mkdtemp(prefix='openihu-test-'); cleanup(shutil.rmtree, d, ignore_errors=True)
    atexit.register(shutil.rmtree, d, ignore_errors=True)       # unittest skips cleanups on Ctrl-C
    return d


def write(path, data):
    with open(path, 'wb') as f: f.write(data)
    return path


def read(path):
    with open(path, 'rb') as f: return f.read()


def run(script, *args):
    p = subprocess.run([sys.executable, script, *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       universal_newlines=True, env=dict(os.environ, PYTHONIOENCODING='utf-8'))
    return p.returncode, p.stdout


def load(path):
    """import a script whose file name has a dash in it"""
    spec = importlib.util.spec_from_file_location(os.path.basename(path).replace('-', '_')[:-3], path)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m


def noise(rnd, n): return bytes(rnd.getrandbits(8) for _ in range(n))


# ------------------------------------------------------------------------------------------------ LZ4 reference
_lz4 = None


def lz4_lib():
    global _lz4
    for name in (ctypes.util.find_library('lz4'), 'liblz4.so.1', '/opt/homebrew/lib/liblz4.dylib',
                 '/usr/local/lib/liblz4.dylib'):
        if _lz4 or not name: continue
        try: _lz4 = ctypes.CDLL(name)
        except OSError: pass
    return _lz4 or missing('liblz4')


def lz4_compress(d):
    d = bytes(d); lib = lz4_lib(); o = ctypes.create_string_buffer(lib.LZ4_compressBound(len(d)))
    n = lib.LZ4_compress_default(d, o, len(d), len(o)); return o.raw[:n]


def lz4_decompress(c, size):
    """-> the decoded bytes, or None when liblz4 rejects the data"""
    o = ctypes.create_string_buffer(size + 1); n = lz4_lib().LZ4_decompress_safe(bytes(c), o, len(c), size)
    return o.raw[:n] if n >= 0 else None


# ------------------------------------------------------------------------------------------------ builders
def lzss_encode(data):
    """Literals, plus copies of the previous byte for runs. Simple on purpose."""
    bits = []; i = 0; n = len(data)
    while i < n:
        run_ = 0
        if i and (i - 1) & 0x3FF != 0x3FF:                      # field 0 would mean end of stream
            while run_ < 17 and i + run_ < n and data[i + run_] == data[i - 1]: run_ += 1
        if run_ >= 2: bits.append('0' + format(((i - 1) & 0x3FF) + 1, '010b') + format(run_ - 2, '04b')); i += run_
        else: bits.append('1' + format(data[i], '08b')); i += 1
    s = ''.join(bits) + '0' * 11; s += '0' * (-len(s) % 8)
    return int(s, 2).to_bytes(len(s) // 8, 'big') if len(s) < 1 << 16 else \
        b''.join(int(s[k:k + 32768], 2).to_bytes(len(s[k:k + 32768]) // 8, 'big') for k in range(0, len(s), 32768))


def lzss_decode(comp):
    """The format notes word for word: a real 1024-byte ring, one bit field at a time."""
    s = ''.join(format(b, '08b') for b in comp); ring = bytearray(1024); out = bytearray(); i = 0

    def put(b): ring[len(out) & 1023] = b; out.append(b)
    while True:
        if s[i] == '1': put(int(s[i + 1:i + 9], 2)); i += 9; continue
        p = int(s[i + 1:i + 11], 2)
        if p == 0: return bytes(out)
        for k in range(int(s[i + 11:i + 15], 2) + 2): put(ring[(p - 1 + k) & 1023])
        i += 15


def vbf(part, blocks, fmt=b'0x10'):
    """blocks: decoded data of each block"""
    body = b''
    for i, d in enumerate(blocks):
        c = lzss_encode(d)
        body += struct.pack('>II', 0x1000 * i, len(c)) + c + struct.pack('>H', binascii.crc_hqx(d, 0xFFFF))
    return (b'vbf_version = 2.6;\r\nheader {\r\n sw_part_number = "%s";\r\n data_format_identifier = %s;\r\n'
            b' file_checksum = 0x%08X;\r\n}' % (part.encode(), fmt, zlib.crc32(body)) + body)


def file_with_patterns(patches, name, rnd):
    """a made-up file that holds each of its search patterns (and the stock bytes) once, between noise"""
    out = noise(rnd, 300)
    for pid, f, pat, at, old, new, why in patches:
        if f != name: continue
        p, o = bytes.fromhex(pat.replace('??', '5a')), bytes.fromhex(old)
        out += (o + noise(rnd, -at - len(o)) + p if at < 0 else p) + noise(rnd, 40)
    return out


def fat32(files, cs=512):
    """volume with every file under /APL, long names, and each file in every second cluster (fragmented)"""
    n = 500; fat = [0x0FFFFFF8, 0x0FFFFFFF] + [0] * (n - 2); data = bytearray(cs * (n - 2)); nxt = 40

    def store(clusters, d):
        for i, x in enumerate(clusters):
            fat[x] = clusters[i + 1] if i + 1 < len(clusters) else 0x0FFFFFFF
            piece = d[i * cs:(i + 1) * cs]; data[(x - 2) * cs:(x - 2) * cs + len(piece)] = piece

    def entry(name, attr, cl, size):
        u = (name + '\0').encode('utf-16le'); u += b'\xff' * (-len(u) % 26); m = len(u) // 26; e = b''
        for j in reversed(range(m)):
            q = u[j * 26:j * 26 + 26]
            e += bytes([j + 1 | (0x40 if j == m - 1 else 0)]) + q[:10] + b'\x0f\0\0' + q[10:22] + b'\0\0' + q[22:]
        return e + b'SHORT~1 XXX' + bytes([attr]) + bytes(8) + struct.pack('<HIHI', cl >> 16, 0, cl & 0xFFFF, size)
    d = b''.join(b'.'.ljust(k, b'.').ljust(11) + b'\x10' + bytes(20) for k in (1, 2))
    for name, content in files.items():
        cl = [nxt + 2 * i for i in range((len(content) + cs - 1) // cs)]; nxt = cl[-1] + 2
        store(cl, content); d += entry(name, 0x20, cl[0], len(content))
    store(range(3, 3 + len(d) // cs + 1), d)
    store([2], entry('APL', 0x10, 3, 0))
    fb = struct.pack(f'<{n}I', *fat); sectors = (len(fb) + 511) // 512
    boot = bytearray(512); struct.pack_into('<HBHB', boot, 11, 512, cs // 512, 1, 1)
    struct.pack_into('<I', boot, 36, sectors); struct.pack_into('<I', boot, 44, 2)
    return bytes(boot + fb.ljust(sectors * 512, b'\0') + data)


def ce_rom(files, rom_files, rnd):
    """Windows CE ROM image; names in rom_files are plain files, the others are modules with two sections that are not adjacent"""
    base = 0x8C000000; img = bytearray(0x1000); img[0x40:0x44] = b'ECEC'

    def put(b):
        img.extend(bytes(-len(img) % 4)); o = len(img); img.extend(b); return base + o
    mods = tab = b''; n = 0
    for name, d in files.items():
        nm = put(name.encode() + b'\0')
        if name in rom_files: tab += struct.pack('<7I', 0, 0, 0, len(d), len(d), nm, put(d)); continue
        e32 = put(struct.pack('<H', 2) + bytes(110)); o32 = b''; half = len(d) // 2
        for rva, part in ((0x1000, d[:half]), (0x9000, d[half:])):
            o32 += struct.pack('<6I', len(part), rva, len(part), put(part), 0, 0x60000020); put(noise(rnd, 50))
        o32 = put(o32)
        mods += struct.pack('<8I', 0, 0, 0, len(d), nm, e32, o32, 0); n += 1
    hdr = [0] * 21; hdr[2] = base; hdr[4] = n; hdr[12] = len(rom_files)
    struct.pack_into('<I', img, 0x44, put(struct.pack('<21I', *hdr) + mods + tab))
    return bytes(img) + noise(rnd, 500)


def os_slots(*images):
    """each image as one LZ4 frame; all slots but the last are filled up to 4 MiB"""
    out = b''
    for i, d in enumerate(images):
        c = lz4_compress(d); s = struct.pack('<II', len(d), 12 + len(c)) + c
        s = s.ljust(0x400000 - 4, b'\0') if i + 1 < len(images) else s + bytes(-len(s) % 4 + 64)
        out += struct.pack('<I', sum(struct.unpack(f'<{len(s) // 4}I', s)) & 0xFFFFFFFF) + s
    return out


APP_EDITS = patch_app.PATCHES + patch_app.EXPERIMENTS['refresh']


def fake_app(files=None):
    rnd = random.Random(1)
    files = files or {f: file_with_patterns(APP_EDITS, f, rnd) for f in ('DiPO.exe', 'DipoClient.dll')}
    return vbf(APP, [b'first block' * 9, fat32(dict(files, **{'Other.exe': noise(rnd, 900)}))])


def fake_os():
    rnd = random.Random(2)
    names = list(dict.fromkeys(p[1] for p in patch_os.PATCHES))
    img = ce_rom({f: file_with_patterns(patch_os.PATCHES, f, rnd) for f in names}, patch_os.FILES, rnd)
    third = len(img) // 3                                       # frame 3 holds only noise: it must stay as it is
    return vbf(OS, [b'first block' * 9, os_slots(img[:third], img[third:], noise(rnd, 400)), b'last block' * 9])


# ------------------------------------------------------------------------------------------------ patched parts
def patch_and_unpack(script, stock, tmp, experiments=()):
    """Patch stock with the real script, then unpack both files. All the slow work is in subprocesses."""
    out = os.path.join(tmp, 'patched.vbf')
    steps = [(script.__file__, stock, out, *experiments)]
    steps += [(os.path.join(CARPLAY, 'vbf_tool.py'), 'unpack', p, os.path.join(tmp, d))
              for p, d in ((stock, 'before'), (out, 'after'))]
    for s in steps:
        code, text = run(*s)
        if code: raise AssertionError(f'{os.path.basename(s[0])} failed ({code}):\n{text[-2000:]}')
    return stock, tmp


class PatchedPart:
    """Checks for a part patched by the real script. Used on the made-up parts and on the stock files."""
    script = None                           # patch_app or patch_os
    experiments = ()                        # names given to the script
    image = None                            # the unpacked file that holds the edited files

    @classmethod
    def prepare(cls): raise NotImplementedError

    @classmethod
    def setUpClass(cls):
        cls.stock, cls.dir = cls.prepare()
        cls.before, cls.after = (read(os.path.join(cls.dir, d, cls.image)) for d in ('before', 'after'))

    @classmethod
    def tearDownClass(cls): del cls.before, cls.after          # 400 MB each for the real app part

    def edits(self):
        """-> [(id, places the pattern was found, offset of the edit in its file, region, old, new)]"""
        regions = {}
        if self.script is patch_app: fs = L.Fat32(self.before)
        else: rom = L.CeRom(self.before)
        for pid, name, pat, at, old, new, why in L.with_experiments(self.script.PATCHES, self.script.EXPERIMENTS, self.experiments):
            if name not in regions:
                if self.script is patch_app: p, size, cl = fs.find(name); pieces = fs.extents(cl, size)
                else: pieces = rom.file(name) if name in patch_os.FILES else rom.module(name)
                regions[name] = L.Region(self.before, pieces, name)
            rx = b''.join(b'.' if t == '??' else re.escape(bytes.fromhex(t)) for t in re.findall('..', pat))
            hits = [m.start() for m in re.finditer(b'(?=' + rx + b')', regions[name].data, re.S)]
            yield pid, hits, regions[name], at, bytes.fromhex(old), bytes.fromhex(new)

    def test_every_pattern_is_found_once(self):
        for pid, hits, region, at, old, new in self.edits():
            with self.subTest(pid):
                self.assertEqual(len(hits), 1)
                self.assertEqual(region.data[hits[0] + at:hits[0] + at + len(old)], old)

    def test_only_the_listed_bytes_changed(self):
        want = bytearray(self.before)
        for pid, hits, region, at, old, new in self.edits():
            for k, b in enumerate(new): want[region.to_img(hits[0] + at + k)] = b
            got = L.Region(self.after, region.pieces, '').data       # read back without to_img, which wrote them
            self.assertEqual(got[hits[0] + at:hits[0] + at + len(new)], new, pid)
        self.assertTrue(want == self.after, f'other differences at {L.diff_ranges(want, self.after)[:20]}')

    def test_other_blocks_and_the_header_did_not_change(self):
        (h0, b0), (h1, b1) = (L.vbf_parse(read(p)) for p in (self.stock, os.path.join(self.dir, 'patched.vbf')))
        crc = re.compile(rb'file_checksum = 0x[0-9A-Fa-f]{8};')
        self.assertEqual(crc.sub(b'', h0), crc.sub(b'', h1))
        self.assertEqual(b0[1][0], b1[1][0]); del b0[1], b1[1]
        self.assertTrue(b0 == b1)

    def test_a_patched_part_is_not_patched_again(self):
        pid, name, pat, at, old, new, why = self.script.PATCHES[0]
        self.before, before = self.after, self.before          # look the file up in the patched image
        try: region = next(self.edits())[2]
        finally: self.before = before
        with self.assertRaises(SystemExit): L.apply(bytearray(), region, pid, pat, old, new, why, at, quiet)


class PatchedOs(PatchedPart):
    script, image = patch_os, 'nk.bin'

    def frames(self):
        for d in ('before', 'after'):
            blk = read(os.path.join(self.dir, d, 'block1.bin')); yield blk, L.frames_parse(blk)[0]

    def test_liblz4_reads_every_frame(self):
        blk, frames = list(self.frames())[1]
        for x in frames:
            with self.subTest(slot=hex(x['slot'])):
                self.assertTrue(lz4_decompress(blk[x['slot'] + 12:x['slot'] + x['fsize']], x['usize'])
                                == self.after[x['nk']:x['nk'] + x['usize']])

    def test_frames_without_edits_are_kept_bit_for_bit(self):
        (b0, f0), (b1, f1) = self.frames()
        self.assertEqual([(x['slot'], x['end'], x['usize']) for x in f0], [(x['slot'], x['end'], x['usize']) for x in f1])
        for x in f0:
            a, b = x['nk'], x['nk'] + x['usize']
            if self.before[a:b] == self.after[a:b]: self.assertTrue(b0[x['slot']:x['end']] == b1[x['slot']:x['end']])


class PatchedApp(PatchedPart):
    script, image = patch_app, 'block1.bin'
