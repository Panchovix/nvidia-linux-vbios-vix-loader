"""Apply the loader's VBIOS override patch inside the Nix build of NVIDIA's open kernel modules.

Usage: patch-driver.py LOADER_SOURCE TREE

The NixOS module runs this in postPatch. It uses the same patcher as `nvbios system`, which refuses a
driver whose source it does not recognise, so an unsupported driver fails the build instead of booting
without the override.
"""
import shutil
import sys
import tempfile
from pathlib import Path


def main(argv):
    if len(argv) != 3:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    sys.path.insert(0, argv[1])
    from nvidia_vbios.driver import DriverPatchError, prepare_source
    tree = Path(argv[2]).resolve()
    with tempfile.TemporaryDirectory() as scratch:
        copy = Path(scratch) / 'patched'
        try:
            report = prepare_source(tree, copy)
        except DriverPatchError as exc:
            print(f'nvidia-vbios-override: the loader cannot patch this driver source: {exc}', file=sys.stderr)
            return 1
        for name in report['changed_files']:
            shutil.copyfile(copy / name, tree / name)
    print(f"nvidia-vbios-override: patched NVIDIA {report['version']} ({len(report['changed_files'])} files)")
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
