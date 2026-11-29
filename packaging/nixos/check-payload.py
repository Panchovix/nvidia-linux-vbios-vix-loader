"""Check a VBIOS override payload in the Nix build, with the loader's own enrollment checks.

Usage: check-payload.py LOADER_SOURCE PAYLOAD SIZE PCI

The size must match because the driver reads it from a module option. The GPU model is taken from the
payload: the driver compares it with the card at PCI when it loads, and runs the stock VBIOS on a mismatch.
"""
import struct
import sys
from pathlib import Path


def legacy_identity(data):
    """PCI vendor and device of the first legacy image, or None (find_legacy then checks it is the only one)."""
    size = len(data)
    for offset in range(0, size - 0x200 + 1, 0x200):
        if data[offset:offset + 2] != b'\x55\xaa':
            continue
        relative = struct.unpack_from('<H', data, offset + 0x18)[0]
        if relative > size - offset - 0x18:
            continue
        pcir = offset + relative
        if data[pcir:pcir + 4] != b'PCIR' or data[pcir + 0x14] != 0:
            continue
        identity = struct.unpack_from('<I', data, pcir + 4)[0]
        return identity & 0xFFFF, identity >> 16
    return None


def main(argv):
    if len(argv) != 5:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    sys.path.insert(0, argv[1])
    from nvidia_vbios.payload import PayloadError, check_loadable_payload, gsp_bytes
    payload, size, pci = Path(argv[2]), int(argv[3]), argv[4]
    data = payload.read_bytes()
    prefix = f'nvidia-vbios-override: GPU {pci}:'
    if len(data) != size:
        print(f'{prefix} the payload is {len(data)} bytes, not {size}; set size = {len(data)}', file=sys.stderr)
        return 1
    identity = legacy_identity(data)
    if identity is None:
        print(f'{prefix} the payload has no legacy PCI image; save it with Vix Editor as <name>-loader.bin '
              'or export it with `nvbios normalize`', file=sys.stderr)
        return 1
    vendor, device = identity
    try:
        family = check_loadable_payload(data, vendor, device)
    except PayloadError as exc:
        print(f'{prefix} {exc}', file=sys.stderr)
        return 1
    print(f'{prefix} payload for {vendor:04x}:{device:04x} ({family}), '
          f'{gsp_bytes(data, vendor, device)} bytes sent to GSP')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
