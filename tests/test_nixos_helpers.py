"""The NixOS module's build helpers: payload check and in-place driver patch (no Nix, GPU or driver source needed)."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
HELPERS = ROOT / 'packaging/nixos'
SOURCE = ROOT / 'src'
PRO_6000 = 0x2BB4
RTX_2000_ADA = 0x28B0


def legacy_image(device, *, blocks=4, code_type=0):
    image = bytearray(blocks * 512)
    image[0:2] = b'\x55\xaa'
    image[0x18:0x1A] = (0x40).to_bytes(2, 'little')
    image[0x40:0x44] = b'PCIR'
    image[0x44:0x48] = (0x10DE | device << 16).to_bytes(4, 'little')
    image[0x50:0x52] = blocks.to_bytes(2, 'little')
    image[0x54] = code_type
    image[0x55] = 0x80
    image[-1] = -sum(image) & 0xFF
    return bytes(image)


def run(script, *arguments):
    return subprocess.run([sys.executable, '-I', '-B', str(HELPERS / script), *map(str, arguments)],
                          capture_output=True, text=True, timeout=60)


class CheckPayloadTests(unittest.TestCase):
    def check(self, data, size=None):
        with tempfile.TemporaryDirectory() as scratch:
            payload = Path(scratch) / 'gpu0.bin'
            payload.write_bytes(data)
            return run('check-payload.py', SOURCE, payload, len(data) if size is None else size, '0000:01:00.0')

    def test_payload_model_is_read_from_its_legacy_image(self):
        data = legacy_image(PRO_6000) + legacy_image(PRO_6000, code_type=3)
        result = self.check(data)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('10de:2bb4 (blackwell-gb20x)', result.stdout)

    def test_size_mismatch_names_the_right_size(self):
        data = legacy_image(PRO_6000)
        result = self.check(data, len(data) + 1)
        self.assertEqual(result.returncode, 1)
        self.assertIn(f'set size = {len(data)}', result.stderr)

    def test_loader_refusals_fail_the_build(self):
        for name, data, message in (
                ('two banks', legacy_image(PRO_6000) * 2, 'exactly one'),
                ('no legacy image', legacy_image(PRO_6000, code_type=3), 'no legacy PCI image'),
                ('Ada over 512 KiB', legacy_image(RTX_2000_ADA, blocks=1025), 'at most 512 KiB')):
            with self.subTest(name):
                result = self.check(data)
                self.assertEqual(result.returncode, 1)
                self.assertIn(message, result.stderr)


class PatchDriverTests(unittest.TestCase):
    """The patcher itself is covered by the driver tests; this checks the copy back into the Nix build tree."""

    def stub(self, root, body):
        package = root / 'loader/nvidia_vbios/driver'
        package.mkdir(parents=True)
        (package.parent / '__init__.py').write_text('')
        (package / '__init__.py').write_text(
            'from pathlib import Path\nclass DriverPatchError(RuntimeError):\n    pass\n'
            'def prepare_source(source, destination):\n' + body)
        tree = root / 'source'
        (tree / 'kernel-open').mkdir(parents=True)
        (tree / 'kernel-open/nv.c').write_text('stock\n')
        (tree / 'untouched.c').write_text('stock\n')
        return root / 'loader', tree

    def test_changed_and_new_files_are_copied_back(self):
        with tempfile.TemporaryDirectory() as scratch:
            loader, tree = self.stub(Path(scratch), (
                '    destination = Path(destination)\n'
                '    (destination / "kernel-open").mkdir(parents=True)\n'
                '    (destination / "kernel-open/nv.c").write_text("patched\\n")\n'
                '    (destination / "kernel-open/new.h").write_text("new\\n")\n'
                '    (destination / "untouched.c").write_text("not listed\\n")\n'
                '    return {"version": "620.73.04", "changed_files": ["kernel-open/nv.c", "kernel-open/new.h"]}\n'))
            result = run('patch-driver.py', loader, tree)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('patched NVIDIA 620.73.04 (2 files)', result.stdout)
            self.assertEqual((tree / 'kernel-open/nv.c').read_text(), 'patched\n')
            self.assertEqual((tree / 'kernel-open/new.h').read_text(), 'new\n')
            self.assertEqual((tree / 'untouched.c').read_text(), 'stock\n')

    def test_a_refused_source_fails_the_build_unchanged(self):
        with tempfile.TemporaryDirectory() as scratch:
            loader, tree = self.stub(Path(scratch), '    raise DriverPatchError("GSP VBIOS override ABI absent")\n')
            result = run('patch-driver.py', loader, tree)
            self.assertEqual(result.returncode, 1)
            self.assertIn('cannot patch this driver source: GSP VBIOS override ABI absent', result.stderr)
            self.assertEqual((tree / 'kernel-open/nv.c').read_text(), 'stock\n')

    def test_an_incomplete_source_is_refused_by_the_real_patcher(self):
        # A tree the patcher does not recognise (here, almost empty) is refused before anything is copied.
        with tempfile.TemporaryDirectory() as scratch:
            tree = Path(scratch) / 'source'
            (tree / 'kernel-open').mkdir(parents=True)
            (tree / 'version.mk').write_text('NVIDIA_VERSION = 595.112.07\n')
            result = run('patch-driver.py', SOURCE, tree)
            self.assertEqual(result.returncode, 1)
            self.assertIn('cannot patch this driver source', result.stderr)


if __name__ == '__main__':
    unittest.main()
