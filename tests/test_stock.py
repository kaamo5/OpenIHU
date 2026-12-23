"""The patch scripts on real stock files. Skipped unless IHU_STOCK_DIR is set (see README.md).

Never add stock or patched files, or parts of them, to the repository: only hashes."""
import concurrent.futures, hashlib
from helpers import *

STOCK_DIR = os.environ.get('IHU_STOCK_DIR')
STOCK = {APP: ('1B03C75E', '779F0518'), OS: ('473D03B8', '7301ACE6')}      # start and end of the SHA-256, from PATCHES.md
# SHA-256 of the patched parts. None = nobody has recorded it yet: the test then prints the hash to put here.
# A changed edit or encoder changes it; record a new one only after all other tests in this file pass.
PATCHED = {APP: '9EB5EE825698C76E5FCC9B12FAF5AB5DB00E5CC929C2E17069C0A1CFD9A9AB6D',
           OS: '48EF8BDC376F8AA89C4E6BBCBB2F7302DDBC5E7C20F69A8A590BBDA9D3B9037D'}
jobs = {}


def sha256(path): return hashlib.sha256(read(path)).hexdigest().upper()


def setUpModule():
    if not STOCK_DIR: raise unittest.SkipTest('IHU_STOCK_DIR is not set')
    stock = {p: os.path.join(os.path.expanduser(STOCK_DIR), f'EXE_{p}.vbf') for p in (APP, OS)}
    for p in stock.values():
        if not os.path.exists(p): raise AssertionError(f'{p} not found')
    pool = concurrent.futures.ThreadPoolExecutor(2)             # app and OS at the same time
    unittest.addModuleCleanup(pool.shutdown)
    for part, script in ((APP, patch_app), (OS, patch_os)):
        jobs[part] = pool.submit(patch_and_unpack, script, stock[part], tmpdir(unittest.addModuleCleanup))


class StockPart:
    TIMEOUT = 1800

    @classmethod
    def prepare(cls): return jobs[cls.part].result()

    def test_stock_hash(self):
        h = sha256(self.stock); self.assertEqual((h[:8], h[-8:]), STOCK[self.part], 'not the supported stock file')

    def test_patched_hash(self):
        h = sha256(os.path.join(self.dir, 'patched.vbf'))
        if PATCHED[self.part] is None: self.skipTest(f'no hash recorded for {self.part}, got {h}')
        self.assertEqual(h, PATCHED[self.part])


class StockApp(StockPart, PatchedApp, TestCase):
    part = APP

    def test_refresh_experiment_lands_where_it_was_worked_out(self):     # its call is relative to this address
        pid, name, pat, at, old, new, why = patch_app.EXPERIMENTS['refresh'][0]; places = []
        fs = L.Fat32(self.before); p, size, cl = fs.find(name)
        L.apply(bytearray(self.before), L.Region(self.before, fs.extents(cl, size), name), pid, pat, old, new, why, at, places.append)
        self.assertIn('+0x40d4c:', places[0])


class StockOs(StockPart, PatchedOs, TestCase): part = OS


if __name__ == '__main__': unittest.main()
