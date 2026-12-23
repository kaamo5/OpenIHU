"""The 69 CarPlay edits, and patch_app.py, patch_os.py and vbf_tool.py on made-up parts."""
import random, re, struct
from helpers import *

ALL = patch_app.PATCHES + patch_os.PATCHES
CHOICES = [(s, n) for s in (patch_app, patch_os) for n in s.EXPERIMENTS]


def hw(*v): return struct.pack(f'<{len(v)}H', *v)               # (height, width) and (y, x) pairs
def dw(v): return struct.pack('<I', v)
def text(s): return s.encode('utf-16le')


VISIBLE = '''ldr r3, [pc, #{}]; ldr r0, [pc, #{}]; mov r1, r9; ldr r3, [r3]; blx r3
             ldr r3, [pc, #{}]; mov r1, #{}; ldr r3, [r3]; blx r3; mov r0, r0'''
# What each edit must do, written out a second time: ARM code as text, data as values.
# A changed edit in patch_app.py or patch_os.py has to be changed here too.
EXPECTED = {
    'DIPO-1': 'movw r3, #840; str r3, [sp]; movw r3, #748; movw r2, #72; movw r1, #10',
    'DIPO-2': 'movw r3, #748', 'DIPO-3': 'movw r3, #840', 'DIPO-4': 'mov r3, #30',
    'DIPO-5': 'movw r3, #134', 'DIPO-6': 'movw r3, #150',
    'DIPO-7': 'movw r3, #10', 'DIPO-8': 'movw r3, #72', 'DIPO-9': 'movw r3, #748', 'DIPO-10': 'movw r3, #840',
    'DIPO-11': '''ldr r2, [sp, #16]; sub r3, r2, #10; mov r2, #256; mul r3, r2, r3; lsr r3, r3, #8; str r3, [sp, #16]
                  ldr r2, [sp, #20]; sub r3, r2, #72; mov r2, #256; mul r3, r2, r3; lsr r3, r3, #8''',
    'DIPO-12': 'movw r3, #10', 'DIPO-13': 'movw r3, #72', 'DIPO-14': 'movw r3, #748', 'DIPO-15': 'movw r3, #840',
    'CLI-1': 'mov r3, #0x200000; cmp r6, #4; orr r8, r3, #0', 'CLI-2': 'mov r3, #0x200000; orr r6, r3, #0',
    'CLI-3': dw(0x200000 + 24),
    'DSF-1': f'mov r3, #0x1cc000; orr r4, r3, #{748 * 840 * 3 - 0x1cc000}', 'DSF-2': 'mov r10, #840',
    'DSF-3': f'mov r3, #0x1cc000; orr r3, r3, #{748 * 840 * 3 - 0x1cc000}',
    'DSF-4': 'mov r3, #0x200000; orr lr, r3, #0', 'DSF-5': dw(0x200000 + 24),
    'DEC-1': 'cmp r7, #748', 'DEC-2': 'moveq r7, #960', 'REN-1': 'mov r3, #0x300000; orr lr, r3, #0',
    'VPU-1': 'movw r1, #72; movw r3, #840', 'VPU-2': 'movw r3, #840; mov r2, #748; movw r1, #72',
    'HIDE-1': VISIBLE.format(908, 948, 940, 0), 'HIDE-2': 'mov r2, #2000', 'HIDE-3': 'ldr r0, [pc, #820]',
    'HIDE-4': 'ldr r3, [pc, #820]; mov r1, #0; ldr r3, [r3]; blx r3; mov r0, r0',
    'HIDE-5': VISIBLE.format(692, 724, 724, 1),
    **{f'TILE-{i}': 'mov r3, #576' for i in range(1, 5)}, **{f'TILE-{i}': 'mov r3, #832' for i in range(5, 8)},
    'TILE-8': 'mov r3, #760', **{f'TILE-{i}': 'movw r3, #900' for i in range(9, 12)},
    'STR-1': text('748x840'), 'STR-2': text('748x840'), 'STR-3': text('768x840'),
    'LAY-1': dw(0), 'LAY-2': dw(760), 'LAY-3': dw(760), 'LAY-10': dw(0),
    **{f'LAY-{i}': dw(1000) for i in (4, 5, 6, 7, 8, 9, 11, 12)},
    'LAY-13': hw(840, 768), 'LAY-14': hw(840, 768), 'LAY-15': hw(0, 10, 840, 748), 'LAY-16': hw(0, 762),
    **{f'LAY-{i}': hw(840, 748) for i in range(17, 23)},
}

# The same for the experiments. KEY-1: r3 = client object, [sp+20] = the error; the calls go to 0x3b848 and 0x4199c.
EXPERIMENTS = {
    'fps34': {'DIPO-4': 'mov r3, #34'}, 'fps45': {'DIPO-4': 'mov r3, #45'},
    'queue1m': {'CLI-1': 'mov r3, #0x100000; cmp r6, #4; orr r8, r3, #0', 'CLI-2': 'mov r3, #0x100000; orr r6, r3, #0',
                'CLI-3': dw(0x100000 + 24), 'DSF-4': 'mov r3, #0x100000; orr lr, r3, #0', 'DSF-5': dw(0x100000 + 24)},
    'refresh': {'KEY-1': f'mov r0, r3; bl . - {0x41950 - 0x3b848}; ldr r5, [sp, #20]; b . + {0x4199c - 0x41958}'},
}


class Tables(TestCase):
    def test_edits_are_well_formed(self):
        self.assertEqual(len({p[0] for p in ALL}), len(ALL), 'an id is used twice')
        for pid, name, pat, at, old, new, why in ALL + patch_app.EXPERIMENTS['refresh']:
            with self.subTest(pid):
                o = bytes.fromhex(old); self.assertEqual(len(o), len(bytes.fromhex(new))); self.assertNotEqual(old, new)
                toks = re.findall('..', pat); self.assertEqual(''.join(toks), pat)
                for k, b in enumerate(o):                       # pattern and stock bytes must agree where they meet
                    if 0 <= at + k < len(toks) and toks[at + k] != '??': self.assertEqual(int(toks[at + k], 16), b)

    def test_every_edit_is_in_the_guide(self):
        guide = read(os.path.join(CARPLAY, 'PATCHES.md')).decode(); ids = set()
        for a, b in re.findall(r'^\| ((?:[A-Z]+-\d+)(?:\.\.\d+|(?:, ?\d+)*)) \|()', guide, re.M):
            kind, nums = a.split('-')
            lo_hi = nums.split('..')
            ids |= {f'{kind}-{n}' for n in (range(int(lo_hi[0]), int(lo_hi[1]) + 1) if len(lo_hi) == 2
                                            else re.findall(r'\d+', nums))}
        self.assertEqual(ids, {p[0] for p in ALL} | {'KEY-1'})

    def test_new_bytes_do_what_the_guide_says(self):
        self.assertEqual(set(EXPECTED), {p[0] for p in ALL}); self.same_bytes(ALL, EXPECTED)

    def test_experiments_do_what_the_guide_says(self):
        self.assertEqual(set(EXPERIMENTS), {n for s, n in CHOICES})
        for name, want in EXPERIMENTS.items():
            got = [p for s, n in CHOICES if n == name for p in set(L.with_experiments(s.PATCHES, s.EXPERIMENTS, [n])) - set(s.PATCHES)]
            with self.subTest(name): self.assertEqual({p[0] for p in got}, set(want)); self.same_bytes(got, want)

    def test_1_mib_queue_holds_a_frame(self):                   # H.264: at most 3200 bits per 16x16 macroblock, plus headers
        size = struct.unpack('<I', bytes.fromhex(dict((e[0], e[1]) for e in patch_app.EXPERIMENTS['queue1m'])['CLI-3']))[0] - 24
        self.assertLess(-(-748 // 16) * -(-840 // 16) * 400 + 50_000, size - 16)

    def same_bytes(self, edits, expected):
        self.need('clang', 'llvm-objcopy')
        code = [p for p in edits if isinstance(expected[p[0]], str)]; t = self.tmp(); obj = os.path.join(t, 'a.o')
        src = write(os.path.join(t, 'a.s'), ('.syntax unified\n.arm\n' + '\n'.join(
            f'.section s{i},"ax"\n{expected[p[0]]}' for i, p in enumerate(code)) + '\n').replace(';', '\n').encode())
        subprocess.check_call(['clang', '--target=armv7a-none-eabi', '-c', src, '-o', obj])
        want = dict(expected)
        dump = [f'--dump-section=s{i}={os.path.join(t, str(i))}' for i in range(len(code))]
        subprocess.check_call(['llvm-objcopy', *dump, obj, os.path.join(t, 'b.o')])
        for i, p in enumerate(code): want[p[0]] = read(os.path.join(t, str(i)))
        for p in edits:
            with self.subTest(p[0]): self.assertEqual(p[5], want[p[0]].hex())


class FakeApp(PatchedApp, TestCase):
    @classmethod
    def prepare(cls):
        t = tmpdir(cls.addClassCleanup)
        return patch_and_unpack(patch_app, write(os.path.join(t, 'stock.vbf'), fake_app()), t)


class FakeOs(PatchedOs, TestCase):
    @classmethod
    def prepare(cls):
        t = tmpdir(cls.addClassCleanup)
        return patch_and_unpack(patch_os, write(os.path.join(t, 'stock.vbf'), fake_os()), t)


class FakeAppExperiments(PatchedApp, TestCase):
    experiments = ('fps34', 'queue1m', 'refresh')

    @classmethod
    def prepare(cls):
        t = tmpdir(cls.addClassCleanup)
        return patch_and_unpack(patch_app, write(os.path.join(t, 'stock.vbf'), fake_app()), t, cls.experiments)


class FakeOsExperiments(PatchedOs, TestCase):
    experiments = ('queue1m',)

    @classmethod
    def prepare(cls):
        t = tmpdir(cls.addClassCleanup)
        return patch_and_unpack(patch_os, write(os.path.join(t, 'stock.vbf'), fake_os()), t, cls.experiments)


class Refusals(TestCase):
    """The scripts must stop without writing anything."""
    @classmethod
    def setUpClass(cls):
        rnd = random.Random(1)
        cls.files = {f: file_with_patterns(APP_EDITS, f, rnd) for f in ('DiPO.exe', 'DipoClient.dll')}
        cls.app = fake_app(cls.files)

    def refused(self, data, script=patch_app, says='', names=()):
        t = self.tmp(); src = write(os.path.join(t, 'in.vbf'), data); dst = os.path.join(t, 'out.vbf')
        code, out = run(script.__file__, src, dst, *names)
        self.assertNotEqual(code, 0, out); self.assertIn(says, out)
        self.assertFalse(os.path.exists(dst)); self.assertEqual(read(src), data)

    def test_experiment_names(self):
        self.refused(self.app, names=['fps60'], says='unknown experiment')
        self.refused(self.app, names=['fps34', 'fps45'], says='choose one')
        self.refused(self.app, patch_os, names=['refresh'], says='unknown experiment')
        for script in (patch_app, patch_os):                    # output name forgotten
            code, out = run(script.__file__, 'stock.vbf', 'fps34'); self.assertNotEqual(code, 0); self.assertIn('must end in .vbf', out)

    def test_damaged_files(self):
        i = self.app.index(b'}') + 1000; flipped = bytearray(self.app); flipped[i] ^= 1
        self.refused(bytes(flipped)); self.refused(self.app[:i]); self.refused(b'')

    def test_wrong_block_checksum(self):
        hdr, blocks = L.vbf_parse(self.app); blocks[1][2] ^= 1
        self.refused(L.vbf_build(hdr, blocks), says='CRC16 mismatch')

    def test_the_other_part(self):
        self.refused(self.app, patch_os, 'not the OS part')
        self.refused(self.app.replace(APP.encode(), OS.encode()), patch_app, 'not the app part')

    def test_other_data_format(self): self.refused(self.app.replace(b'= 0x10', b'= 0x00'), says='data_format')

    def test_other_firmware(self):
        d = self.files['DiPO.exe']; pat = bytes.fromhex(patch_app.PATCHES[3][2])
        self.refused(fake_app(dict(self.files, **{'DiPO.exe': d.replace(pat, bytes(8))})), says='found 0 times')
        self.refused(fake_app(dict(self.files, **{'DiPO.exe': d + pat})), says='found 2 times')
        t5 = next(p for p in patch_os.PATCHES if p[3] < 0)      # pattern there, but the stock bytes before it differ
        with self.assertRaises(SystemExit) as e:
            L.apply(bytearray(500), L.Region(bytes(300) + bytes.fromhex(t5[2]), [(0, 500)], 'f'), t5[0], t5[2], *t5[4:], t5[3], quiet)
        self.assertIn('expected', str(e.exception))

    def test_refresh_checks_the_whole_pattern(self):            # not only its longest fixed run
        d = self.files['DipoClient.dll']; pre = bytes.fromhex(patch_app.EXPERIMENTS['refresh'][0][2].split('??')[0])
        bad = bytes([pre[0] ^ 1]) + pre[1:]                     # corrupt the KEY-1 prefix, 404 B before the edit
        self.refused(fake_app(dict(self.files, **{'DipoClient.dll': d.replace(pre, bad)})), names=['refresh'], says='found 0 times')

    def test_existing_output_is_kept(self):
        t = self.tmp(); src = write(os.path.join(t, 'in.vbf'), self.app)
        old = write(os.path.join(t, 'old.vbf'), b'keep me'); link = os.path.join(t, 'link.vbf'); os.link(src, link)
        for script in (patch_app, patch_os):
            for dst in (src, old, link):
                code, out = run(script.__file__, src, dst); self.assertNotEqual(code, 0); self.assertIn('already exists', out)
        self.assertEqual(read(src), self.app); self.assertEqual(read(old), b'keep me')


class VbfTool(TestCase):
    def setUp(self):
        super().setUp(); rnd = random.Random(3); self.t = self.tmp(); self.rom = noise(rnd, 3000)
        self.stock = write(self.p('os.vbf'), vbf(OS, [b'hello world' * 20, os_slots(self.rom)]))
        self.tool('unpack', self.stock, self.p('d'))

    def p(self, *a): return os.path.join(self.t, *a)

    def tool(self, *a, ok=True):
        code, out = run(os.path.join(CARPLAY, 'vbf_tool.py'), *a); self.assertEqual(code == 0, ok, out); return out

    def edit(self, name, i):
        b = bytearray(read(self.p('d', name))); b[i] ^= 0xFF; write(self.p('d', name), bytes(b)); return bytes(b)

    def refused(self, d='d'):
        self.tool('pack', self.stock, self.p(d), self.p('out.vbf'), ok=False)
        self.assertFalse(os.path.exists(self.p('out.vbf')))

    def test_info_and_unpack(self):
        self.assertIn(OS, self.tool('info', self.stock))
        self.assertEqual(read(self.p('d', 'nk.bin')), self.rom)
        self.assertEqual(read(self.p('d', 'block0.bin')), b'hello world' * 20)

    def test_edits_come_back(self):
        nk = self.edit('nk.bin', 100); b0 = self.edit('block0.bin', 5)
        self.tool('pack', self.stock, self.p('d'), self.p('out.vbf')); self.tool('unpack', self.p('out.vbf'), self.p('e'))
        self.assertEqual(read(self.p('e', 'nk.bin')), nk); self.assertEqual(read(self.p('e', 'block0.bin')), b0)

    def test_nothing_changed(self): self.refused()

    def test_mistyped_folder(self): self.refused('no-such-folder')

    def test_stale_slot_checksum(self): self.edit('block1.bin', 500); self.refused()

    def test_both_views_of_block_1_edited(self): self.edit('block1.bin', -1); self.edit('nk.bin', 100); self.refused()

    def test_changed_length(self): write(self.p('d', 'block0.bin'), b'short'); self.refused()

    def test_stock_file_as_output(self):
        self.edit('nk.bin', 5); before = read(self.stock)
        self.tool('pack', self.stock, self.p('d'), self.stock, ok=False); self.assertEqual(read(self.stock), before)


if __name__ == '__main__': unittest.main()
