"""ihulib: VBF, Volvo LZSS, LZ4, OS slots, CE ROM and FAT32, on made-up data."""
import random, struct
from helpers import *


def mixed(rnd, n):
    """data with noise, runs and repeats, so every kind of token shows up"""
    b = bytearray()
    while len(b) < n:
        k = rnd.random()
        if k < .4 or not b: b += noise(rnd, rnd.randrange(1, 30))
        elif k < .6: b += bytes([rnd.randrange(4)]) * rnd.randrange(1, 60)
        else:
            o = rnd.randrange(1, min(len(b), 3000) + 1)
            for _ in range(rnd.randrange(3, 80)): b.append(b[-o])
    return bytes(b[:n])


def edited(rnd, d):
    """a few short edits, often at the very start or end"""
    e = bytearray(d)
    for _ in range(rnd.randrange(1, 5)):
        p = rnd.choice([0, len(d) - 1, len(d) - rnd.randrange(1, min(40, len(d)) + 1), rnd.randrange(len(d))])
        for i in range(p, min(len(d), p + rnd.randrange(1, 20))): e[i] = rnd.getrandbits(8)
    return bytes(e)


class Vbf(TestCase):
    def setUp(self): super().setUp(); self.d = vbf(APP, [b'one', b'two two two'])

    def test_parse_and_build_give_the_same_file(self):
        hdr, blocks = L.vbf_parse(self.d)
        self.assertEqual([b[0] for b in blocks], [0, 0x1000])
        self.assertEqual([bytes(L.lzss_decode(b[1])[0]) for b in blocks], [b'one', b'two two two'])
        self.assertEqual([b[2] for b in blocks], [L.crc16(b'one'), L.crc16(b'two two two')])
        self.assertEqual(L.vbf_header_field(hdr, 'sw_part_number'), APP)
        self.assertEqual(L.vbf_build(hdr, blocks), self.d)

    def test_crc16(self): self.assertEqual(L.crc16(b'123456789'), 0x29B1)      # CRC-16/CCITT-FALSE check value

    def test_every_flipped_bit_in_the_body_is_noticed(self):
        for i in range(self.d.index(b'}') + 1, len(self.d)):
            b = bytearray(self.d); b[i] ^= 1
            with self.subTest(i), self.assertRaises((ValueError, struct.error)): L.vbf_parse(bytes(b))

    def test_every_cut_is_noticed(self):
        for n in range(len(self.d)):
            with self.subTest(n), self.assertRaises((ValueError, struct.error)): L.vbf_parse(self.d[:n])


class Lzss(TestCase):
    SIZES = (1, 2, 3, 20, 1023, 1024, 1025, 2500, 6000)

    def test_decode(self):
        rnd = random.Random(1)
        for n in self.SIZES * 4:
            d = mixed(rnd, n); self.assertEqual(bytes(L.lzss_decode(lzss_encode(d))[0]), d)

    def test_encode_is_read_by_the_plain_decoder(self):
        rnd = random.Random(2)
        for n in self.SIZES * 4:
            d = mixed(rnd, n); v, k = L.lzss_encode_span(d, 0, n); v <<= 11; k += 11; p = -k % 8
            self.assertEqual(lzss_decode((v << p).to_bytes((k + p) // 8, 'big')), d)

    def test_copies_from_the_unwritten_ring_are_zeros(self):
        bits = '0' + format(101, '010b') + '0011' + '0' * 11 + '0' * 6           # 5 bytes from ring position 100
        c = int(bits, 2).to_bytes(4, 'big')
        self.assertEqual(bytes(L.lzss_decode(c)[0]), bytes(5)); self.assertEqual(lzss_decode(c), bytes(5))

    def test_splice(self):
        rnd = random.Random(3)
        for t in range(300):
            d = mixed(rnd, rnd.choice(self.SIZES)); e = edited(rnd, d)
            with self.subTest(t): self.assertEqual(lzss_decode(L.lzss_splice(lzss_encode(d), d, e, log=quiet)), e)

    def test_splice_refuses_the_wrong_stock_data(self):
        with self.assertRaises(ValueError): L.lzss_splice(lzss_encode(b'a' * 50), b'b' * 50, b'c' * 50, log=quiet)

    def test_garbage_ends(self):
        rnd = random.Random(4)
        for _ in range(300):
            try: L.lzss_decode(noise(rnd, rnd.randrange(200)))
            except ValueError: pass


class Lz4(TestCase):
    def check(self, d, e, room=None):
        c = lz4_compress(d); r = L.lz4_splice(c, d, e, L.diff_ranges(d, e), room, quiet)
        self.assertEqual(lz4_decompress(r, len(e)), e, 'liblz4 rejects the result'); return c, r

    def test_decode(self):
        rnd = random.Random(1)
        for n in (1, 30, 64, 300, 3000, 70000):
            d = mixed(rnd, n); c = lz4_compress(d); self.assertEqual(bytes(L.lz4_decode(c, 0, len(c))), d)

    def test_edit_just_before_the_end(self):       # the last match may not start in the last 12 bytes
        d = bytes(range(64)) + bytes(range(40)) + b'\xf0\xf1\xf2\xf3\xf4'; e = bytearray(d); e[64 + 35] = 0xEE
        self.check(d, bytes(e))

    def test_random_edits(self):
        rnd = random.Random(5)
        for t in range(1000):
            d = mixed(rnd, rnd.choice((30, 64, 300, 1500))); e = edited(rnd, d)
            with self.subTest(t): self.check(d, e)

    def test_full_slot_wins_the_bytes_back(self):
        rnd = random.Random(6); words = [noise(rnd, rnd.randrange(4, 12)) for _ in range(300)]; logs = []
        for t in range(6):
            d = b''.join(rnd.choice(words) + (noise(rnd, 2) if rnd.random() < .3 else b'') for _ in range(2500))
            c = lz4_compress(d); e = bytearray(d)
            for _ in range(3): i = rnd.randrange(len(d) - 40); e[i:i + 8] = noise(rnd, 8)
            r = L.lz4_splice(c, d, bytes(e), L.diff_ranges(d, e), 0, logs.append)
            with self.subTest(t):
                self.assertLessEqual(len(r), len(c)); self.assertEqual(lz4_decompress(r, len(e)), bytes(e))
        self.assertTrue(logs, 'no case needed the space: the test data is too easy')

    def test_garbage_ends_and_agrees_with_liblz4(self):
        rnd = random.Random(7)
        for t in range(2000):
            c = bytearray(lz4_compress(mixed(rnd, 80))); c[rnd.randrange(len(c))] = rnd.getrandbits(8)
            try: got = bytes(L.lz4_decode(bytes(c), 0, len(c), limit=5000))
            except (ValueError, IndexError): got = None
            want = lz4_decompress(c, 5000)
            if want is not None: self.assertEqual(got, want)


class Slots(TestCase):
    def test_edits_in_two_slots(self):
        rnd = random.Random(1); a, b = mixed(rnd, 4000), mixed(rnd, 3000); blk = os_slots(a, b)
        frames, img = L.frames_parse(blk); self.assertEqual(bytes(img), a + b)
        new = bytearray(img); new[50:60] = noise(rnd, 10); new[-20:-10] = noise(rnd, 10)
        out = L.frames_splice(blk, frames, bytes(img), bytes(new), quiet)
        self.assertEqual(len(out), len(blk)); self.assertEqual(L.frames_parse(out)[1], new)

    def test_no_room(self):
        d = bytes(3000); blk = os_slots(d); frames, img = L.frames_parse(blk)
        with self.assertRaises(ValueError):
            L.frames_splice(blk, frames, d, noise(random.Random(1), 3000), quiet)

    def test_bad_checksum(self):
        blk = bytearray(os_slots(b'abc' * 100)); blk[20] ^= 1
        with self.assertRaises(ValueError): L.frames_parse(bytes(blk))

    def test_sizes_that_lie(self):
        pay = b'\x1fA\x01\x00' + b'\xff' * 100000 + b'\0' + b'\x50AAAAA'         # 25 MB from 100 KB
        for size in (16, 0xFFFFFFF0):
            s = struct.pack('<II', size, 12 + len(pay)) + pay; s += bytes(-len(s) % 4)
            with self.subTest(size), self.assertRaises(ValueError): L.frames_parse(struct.pack('<I', L.sum32(s)) + s)


class Fat(TestCase):
    END = 0x0FFFFFFF

    def volume(self, fat, *clusters):
        """fat: entries from cluster 2 on"""
        f = [0x0FFFFFF8, self.END] + fat; f += [0] * (128 - len(f)); b = bytearray(512)
        struct.pack_into('<HBHB', b, 11, 512, 1, 1, 1); struct.pack_into('<I', b, 36, 1); struct.pack_into('<I', b, 44, 2)
        return L.Fat32(bytes(b) + struct.pack('<128I', *f) + b''.join(c.ljust(512, b'\0') for c in clusters))

    def test_files_are_read_back(self):
        files = {'DiPO.exe': noise(random.Random(1), 2000), 'A rather long file name.dll': b'x' * 512}
        v = fat32(files); fs = L.Fat32(v)
        self.assertEqual(sorted(p for p, *_ in fs.walk()), sorted('/APL/' + n for n in files))
        for name, d in files.items():
            path, size, cl = fs.find(name.upper())
            self.assertEqual(b''.join(v[o:o + n] for o, n in fs.extents(cl, size)), d)
        with self.assertRaises(KeyError): fs.find('Missing.exe')

    def test_chain_loop(self):
        with self.assertRaises(ValueError): self.volume([self.END, 3]).extents(3, 1 << 40)

    def test_chain_shorter_than_the_file(self):
        with self.assertRaises(ValueError): self.volume([self.END, self.END]).extents(3, 1500)

    def test_directory_loop(self):
        sub = b'SUB        \x10' + bytes(14) + struct.pack('<HI', 2, 0)
        with self.assertRaises(ValueError): list(self.volume([self.END], sub).walk())


class Rom(TestCase):
    def test_modules_and_files(self):
        img = ce_rom({'a.dll': b'module a', 'b.exe': b'module b', 'c.dat': b'file c'}, {'c.dat'}, random.Random(1))
        rom = L.CeRom(img)
        for pieces, want in ((rom.module('A.DLL'), b'module a'), (rom.module('b.exe'), b'module b'),
                             (rom.file('c.dat'), b'file c')):
            self.assertEqual(L.Region(img, pieces, '').data, want)
        with self.assertRaises(KeyError): rom.module('c.dat')
        with self.assertRaises(ValueError): L.CeRom(bytes(4096))


if __name__ == '__main__': unittest.main()
