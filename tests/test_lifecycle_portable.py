"""Synthetic portable reconciliation: no host commands, loaders or GPU writes."""
from __future__ import annotations

import base64
from contextlib import contextmanager
import copy
import json
from pathlib import Path
import re
import shutil
import struct
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / 'src'))
sys.path.insert(0, str(REPO / 'tests'))
from test_lifecycle import FakeOperations, VERSION
from nvidia_vbios.lifecycle.boot import BootAdapter
from nvidia_vbios.lifecycle.engine import MODULES, STATE, modprobe_configuration
from nvidia_vbios.lifecycle import initramfs
from nvidia_vbios.lifecycle.platform import DEBIAN_PLATFORM, ARCH_PLATFORM, package_transaction_lock
from nvidia_vbios.lifecycle.portable import PortableReconciler
from nvidia_vbios.lifecycle.security import LifecycleError, atomic_write, digest, json_write, source_tree_hash


OPTIONS = 'root=UUID=reviewed rw quiet splash pcie_aspm=off nvidia_drm.modeset=1'
MICROCODE = b'REVIEWED MICROCODE ARCHIVE'


def pe_image(sections):
    """Minimal structurally valid EFI PE image for offline section readers."""
    optional_size = 0x70
    table = 0x98 + optional_size
    position = table + len(sections) * 40
    data = bytearray(position)
    data[:2] = b'MZ'
    struct.pack_into('<I', data, 0x3c, 0x80)
    data[0x80:0x84] = b'PE\0\0'
    struct.pack_into('<H', data, 0x84, 0x8664)
    struct.pack_into('<H', data, 0x86, len(sections))
    struct.pack_into('<H', data, 0x94, optional_size)
    struct.pack_into('<H', data, 0x98, 0x20b)
    struct.pack_into('<H', data, 0x98 + 68, 10)
    for index, (name, payload) in enumerate(sections.items()):
        start = table + index * 40
        data[start:start + 8] = name.encode().ljust(8, b'\0')
        struct.pack_into('<IIII', data, start + 8, len(payload), 0, len(payload), position)
        data.extend(payload)
        position += len(payload)
    return bytes(data)


class PortableFakeOperations(FakeOperations):
    """Reuse module/source mocks; portable image APIs operate inside root only."""
    def __init__(self, root, config, platform):
        super().__init__(root, config)
        self.platform = platform
        self.filesystem_root = root
        self.environment = {'saved_entry': config['fallback_entry']}
        self.corrupt_member = None
        self.uki_inputs = []
        self.early_evidence = {}
        self.fail_uki = False

    def assert_transaction_idle(self, root):
        self.events.append('probe:' + self.platform.package_provider)
        with package_transaction_lock(self.platform, root):
            pass

    def coordinate_stock_build(self, kernel, config):
        self.events.append('stock:' + kernel)

    @contextmanager
    def publication_locks(self, root):
        self.events.append('lock:' + self.platform.package_provider)
        with package_transaction_lock(self.platform, root):
            yield

    def portable_initramfs(self, kernel, destination, targets, *, activation_config, force_config, config):
        self.events.append('portable-image:' + config['boot']['initramfs'])
        evidence = {initramfs.ACTIVATION_PATH: activation_config.read_bytes(),
                    initramfs.FORCE_PATH: force_config.read_bytes(),
                    initramfs.LOAD_PATH: initramfs.LOAD_BYTES}
        if config['boot']['initramfs'] == 'initramfs-tools':
            evidence[initramfs.DEBIAN_LOAD_PATH] = initramfs.DEBIAN_LOAD_BYTES
        else:
            evidence[initramfs.ARCH_LOAD_PATH] = initramfs.ARCH_LOAD_BYTES
            evidence['config'] = b'MODULES="nvidia nvidia_modeset nvidia_drm nvidia_uvm"\nEARLYHOOKS="vbios_override"\n'
        self.early_evidence = dict(evidence)
        members = {str(path.relative_to(self.root)): path.read_bytes() for path in targets}
        members.update(evidence)
        atomic_write(destination, json.dumps({key: base64.b64encode(value).decode() for key, value in members.items()}, sort_keys=True).encode())
        if self.after_initramfs:
            self.after_initramfs()
        return evidence

    def portable_members(self, image):
        try:
            return list(json.loads(image.read_bytes()))
        except ValueError:
            return []  # a normal image written by the fixture

    def portable_extract(self, image, members):
        try:
            archive = json.loads(image.read_bytes())
        except ValueError:
            archive = {}  # a normal image written by the fixture
        result = {member: base64.b64decode(archive[member]) if member in archive else None for member in members}
        if self.corrupt_member:
            member = next((name for name in members if self.corrupt_member in name), None)
            if member is None:
                raise AssertionError('corruption target was not verified: ' + self.corrupt_member)
            result[member] = b'WRONG IMAGE BYTES'
        return result

    def portable_build_uki(self, kernel_image, image, destination, *, cmdline, config):
        self.events.append('portable-uki')
        if self.fail_uki:
            raise LifecycleError('mock UKI build failed')
        inputs = {'.linux': kernel_image.read_bytes(), '.initrd': image.read_bytes(), '.cmdline': cmdline.encode()}
        self.uki_inputs.append(inputs)
        atomic_write(destination, pe_image(inputs))
        return {'sha256': digest(destination.read_bytes())}


class PortableLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='portable-lifecycle-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.payload = b'REVIEWED ROM portable board payload'
        source = self.root / 'var/lib/nvidia-vbios/sources/p2p'
        atomic_write(source / 'version.mk', VERSION.encode())
        atomic_write(source / 'Makefile', b'REVIEWED portable source build script\n')
        atomic_write(self.root / 'var/lib/nvidia-vbios/roms/gpu0.bin', self.payload)
        self.config = {'schema_version': 1, 'enabled': True, 'jobs': 2,
            'devices': [{'bdf': '0000:03:00.0', 'uuid': 'GPU-00000000-0000-0000-0000-000000000001',
                         'vendor': 0x10de, 'device': 0x2bb4, 'architecture': 'blackwell-gb20x',
                         'structurally_validated': True, 'runtime_tested': True,
                         'payload_path': '/var/lib/nvidia-vbios/roms/gpu0.bin', 'size': len(self.payload),
                         'sha256': digest(self.payload), 'source_sha256': digest(self.payload)}],
            'sources': [{'version': VERSION, 'path': '/var/lib/nvidia-vbios/sources/p2p',
                         'source_hashes': {'version.mk': digest(VERSION.encode())},
                         'tree_sha256': source_tree_hash(source, self.root), 'p2p_preferred': True}]}
        self.normal_entries = {}

    def test_activation_generation_invalidates_portable_prepared_deployment(self):
        from unittest.mock import patch
        from nvidia_vbios.lifecycle import portable
        self.setup_profile('grub')
        with patch.object(portable, 'ACTIVATION_GENERATION', 3):
            old = self.worker.reconcile(self.new)
        with self.assertRaisesRegex(LifecycleError, 'current profile'):
            self.worker.ready_status(self.new)
        new = self.worker.reconcile(self.new)
        self.assertNotEqual(old['generation_sha256'], new['generation_sha256'])
        self.assertEqual(old['activation_config_sha256'], new['activation_config_sha256'])
        self.assertEqual(self.ops.builds, 2)

    def test_32_selected_gpus_use_complete_activation_in_portable_image(self):
        from nvidia_vbios.lifecycle.engine import firmware_filename
        self.setup_profile('grub')
        sample = self.config['devices'][0]
        devices = []
        for index in range(32):
            payload = self.payload + str(index).encode()
            path = f'/var/lib/nvidia-vbios/roms/board-{index}.bin'
            self.write(path, payload)
            devices.append(dict(sample, bdf=f'0000:{index+3:02x}:00.0',
                uuid=f'GPU-00000000-0000-0000-0000-{index+1:012x}',
                payload_path=path, sha256=digest(payload), source_sha256=digest(payload), size=len(payload)))
        self.config['devices'] = devices
        self.write_config()
        ready = self.worker.reconcile(self.new)
        expected = modprobe_configuration(devices, VERSION)
        self.assertGreater(len(ready['module_parameters']['NVreg_RegistryBinaryFilePerDevice']), 1024)
        roles = self.fleet()['boot_generations'][ready['entry']]['roles']
        image = self.root / next(name for name, role in roles.items() if role == 'initramfs').lstrip('/')
        self.assertEqual(self.ops.portable_extract(image, [initramfs.ACTIVATION_PATH])[initramfs.ACTIVATION_PATH], expected)
        for device in devices:
            member = f'usr/lib/firmware/nvidia/{VERSION}/vbios-override/{firmware_filename(device)}'
            self.assertEqual(digest(self.ops.portable_extract(image, [member])[member]), device['sha256'])

    def write(self, name, data):
        path = self.root / name.lstrip('/')
        atomic_write(path, data)
        return path

    def setup_profile(self, backend='grub', *, nested=False, rolling=False, true_uki=False):
        self.backend, self.nested, self.rolling, self.true_uki = backend, nested, rolling, true_uki
        platform = DEBIAN_PLATFORM if backend == 'grub' else ARCH_PLATFORM
        self.old = '6.12.9-amd64' if backend == 'grub' else '6.12.9-1-cachyos'
        self.new = '6.12.10-amd64' if backend == 'grub' else '6.12.10-1-cachyos'
        self.config['userspace'] = {'provider': platform.package_provider}
        self.config['boot'] = {'backend': backend, 'initramfs': 'initramfs-tools' if backend == 'grub' else 'mkinitcpio'}
        if backend != 'grub':
            self.config['boot'].update(boot_root='/efi', esp='/efi')
        (self.root / ('var/lib/dpkg' if backend == 'grub' else 'var/lib/pacman')).mkdir(parents=True)
        self.add_kernel(self.old)
        if not rolling:
            self.add_kernel(self.new)
        adapter = BootAdapter(self.root, self.config)
        entry = adapter.discover(self.old, self.normal_entries[self.old])
        normal = adapter.fallback_record(entry)
        self.config.update(normal_boot=normal, fallback_entry=normal['entry'], fallback_sha256=normal['sha256'], fallback_files=normal['boot_files'])
        self.write_config()
        self.ops = PortableFakeOperations(self.root, self.config, platform)
        self.worker = PortableReconciler(self.root, self.ops)
        return entry

    def add_kernel(self, kernel):
        kernel_data = ('REVIEWED KERNEL ' + kernel).encode()
        (self.root / f'usr/lib/modules/{kernel}').mkdir(parents=True, exist_ok=True)
        if self.backend == 'grub':
            self.write('/boot/vmlinuz-' + kernel, kernel_data)
            self.write('/boot/initrd.img-' + kernel, ('NORMAL INITRD ' + kernel).encode())
            self.write('/boot/intel-ucode.img', MICROCODE)
            identity = 'debian-' + kernel
            stanza = f"""menuentry 'Debian {kernel}' --class debian --class gnu-linux --id '{identity}' {{
    insmod part_gpt
    insmod ext2
    search --no-floppy --fs-uuid --set=root reviewed
    linux /vmlinuz-{kernel} {OPTIONS}
    initrd /intel-ucode.img /initrd.img-{kernel}
}}
"""
            config_path = self.root / 'boot/grub/grub.cfg'
            before = config_path.read_bytes() if config_path.exists() else b'source $prefix/nvidia-vbios.cfg\n'
            if self.nested:
                # One Advanced submenu holds every kernel, as grub-mkconfig writes it: GRUB resolves a selector
                # through the first submenu with that ID, so a repeated submenu ID would be ambiguous.
                self.nested_stanzas = [*getattr(self, 'nested_stanzas', []), stanza]
                identity = 'advanced>' + identity
                self.write('/boot/grub/grub.cfg', ("source $prefix/nvidia-vbios.cfg\nsubmenu 'Advanced options for "
                                                   "Debian' --id 'advanced' {\n" + ''.join(self.nested_stanzas) + '}\n').encode())
            else:
                self.write('/boot/grub/grub.cfg', before + stanza.encode())
        elif self.true_uki:
            identity = 'normal-' + kernel + '.efi'
            self.write('/efi/EFI/Linux/' + identity, pe_image({'.linux': kernel_data, '.initrd': ('NORMAL INITRD ' + kernel).encode(),
                        '.uname': kernel.encode(), '.cmdline': OPTIONS.encode(), '.ucode': MICROCODE}))
        else:
            identity = 'cachyos.conf' if self.rolling else 'normal-' + kernel + '.conf'
            loader_kernel = '/vmlinuz-linux-cachyos' if self.rolling else '/vmlinuz-' + kernel
            loader_initrd = '/initramfs-linux-cachyos.img' if self.rolling else '/initramfs-' + kernel + '.img'
            self.write('/efi' + loader_kernel, kernel_data)
            self.write('/efi' + loader_initrd, ('NORMAL INITRD ' + kernel).encode())
            self.write('/efi/intel-ucode.img', MICROCODE)
            if self.rolling:
                self.write(f'/usr/lib/modules/{kernel}/pkgbase', b'linux-cachyos\n')
                self.write(f'/usr/lib/modules/{kernel}/vmlinuz', kernel_data)
            self.write('/efi/loader/entries/' + identity,
                f'title CachyOS {kernel}\nversion {kernel}\nmachine-id reviewed\nsort-key cachyos\narchitecture x64\nlinux {loader_kernel}\ninitrd /intel-ucode.img\ninitrd {loader_initrd}\noptions {OPTIONS}\n'.encode())
        self.normal_entries[kernel] = identity

    def write_config(self):
        json_write(self.root / 'etc/nvidia-vbios/lifecycle.json', self.config)

    def fleet(self):
        return json.loads((self.root / STATE.lstrip('/') / 'fleet.json').read_bytes())

    def archive(self, path):
        return {name: base64.b64decode(value) for name, value in json.loads(path.read_bytes()).items()}

    def assert_success(self, kernel, *, preserved=None):
        source = self.worker.boot.discover(kernel)
        result = self.worker.reconcile(kernel)
        self.assertEqual(result['state'], 'ready')
        self.assertEqual(result['marker'], 'VBIOS_READY')
        self.assertEqual(self.ops.environment['saved_entry'], result['entry'])
        self.assertFalse(result['runtime_tested'])
        self.assertEqual(result['boot_verification'], 'unverified')
        generation = self.fleet()['boot_generations'][result['entry']]
        roles = generation['roles']
        paths = {role: self.root / name.lstrip('/') for name, role in roles.items() if role != 'supplemental-initrd'}
        self.assertEqual(paths['kernel'].read_bytes(), source.metadata.get('uki_sections', {}).get('.linux', self.root.joinpath(source.kernel_path.lstrip('/')).read_bytes()))
        archive = self.archive(paths['initramfs'])
        activation = modprobe_configuration(self.config['devices'], VERSION, self.config.get('parameters'))
        self.assertEqual(archive[initramfs.ACTIVATION_PATH], activation)
        self.assertEqual(result['activation_config_sha256'], digest(activation))
        for name, expected in self.ops.early_evidence.items():
            self.assertEqual(archive[name], expected)
        for name in MODULES:
            module = self.root / f'usr/lib/modules/{kernel}/updates/vbios-override/{name}'
            self.assertEqual(archive[str(module.relative_to(self.root))], module.read_bytes())
        firmware = [value for name, value in archive.items() if name.startswith('usr/lib/firmware/nvidia/')]
        self.assertEqual(firmware, [self.payload])
        supplements = [self.root / name.lstrip('/') for name, role in roles.items() if role == 'supplemental-initrd']
        self.assertEqual([path.read_bytes() for path in supplements], [MICROCODE])
        if self.backend == 'uki':
            sections = initramfs.extract_uki_sections(paths['uki'])
            self.assertEqual(sections['.linux'], paths['kernel'].read_bytes())
            self.assertEqual(sections['.initrd'], MICROCODE + paths['initramfs'].read_bytes())
            self.assertEqual(sections['.cmdline'], OPTIONS.encode())
            self.assertLess(self.ops.events.index('portable-uki'), self.ops.events.index('default:' + result['entry']))
        else:
            descriptor = paths['entry'].read_text()
            self.assertIn(OPTIONS, descriptor)
            self.assertNotIn('NVreg_Registry', descriptor)
            if self.backend == 'grub':
                self.assertIn('--class debian --class gnu-linux', descriptor)
                self.assertIn('search --no-floppy --fs-uuid --set=root reviewed', descriptor)
                self.assertIn('source $prefix/nvidia-vbios.cfg', (self.root / 'boot/grub/grub.cfg').read_text())
            else:
                for line in ('machine-id reviewed', 'sort-key cachyos', 'architecture x64'):
                    self.assertIn(line, descriptor)
        image_event = 'portable-image:' + self.config['boot']['initramfs']
        self.assertLess(self.ops.events.index(image_event), self.ops.events.index('default:' + result['entry']))
        self.assertEqual(self.worker.ready_status(kernel)['entry'], result['entry'])
        if preserved:
            self.assertEqual({path: path.read_bytes() for path in preserved}, preserved)
        return result, generation

    def normal_snapshot(self):
        normal = self.config['normal_boot']
        names = {normal['descriptor_path'], *normal['boot_files']}
        return {self.root / name.lstrip('/'): (self.root / name.lstrip('/')).read_bytes() for name in names}

    def test_debian_grub_full_publish_retains_flags_and_normal_boot(self):
        self.setup_profile()
        normal = self.normal_snapshot()
        self.assert_success(self.new, preserved=normal)
        self.assertEqual(self.ops.events[:3], ['probe:deb', 'stock:' + self.new, 'lock:deb'])
        self.assertFalse((self.root / 'run/akmods').exists())
        self.assertFalse((self.root / 'usr/lib/sysimage/rpm').exists())

    def test_arch_systemd_boot_full_publish_preserves_normal_and_early_loading(self):
        self.setup_profile('systemd-boot')
        self.assert_success(self.new, preserved=self.normal_snapshot())
        self.assertEqual(self.ops.events[:3], ['probe:pacman', 'stock:' + self.new, 'lock:pacman'])
        self.assertFalse((self.root / 'var/lib/pacman/db.lck').exists())

    def test_uki_build_from_type1_recipe_copies_exact_kernel_microcode_and_cmdline(self):
        self.setup_profile('uki')
        self.assert_success(self.new, preserved=self.normal_snapshot())

    def test_uki_build_from_normal_pe_sections_publishes_independent_efi_image(self):
        self.setup_profile('uki', true_uki=True)
        self.assert_success(self.new, preserved=self.normal_snapshot())

    def test_nested_grub_fallback_identity_succeeds_and_rollback_restores_it(self):
        self.setup_profile(nested=True)
        normal = self.config['fallback_entry']
        self.assertTrue(normal.startswith('advanced>'))
        self.ops.fault = 'default'
        with self.assertRaisesRegex(LifecycleError, 'grub wrote then failed'):
            self.worker.reconcile(self.new)
        self.assertEqual(self.ops.environment['saved_entry'], normal)
        journal = json.loads((self.root / STATE.lstrip('/') / 'transaction.json').read_bytes())
        self.assertEqual(journal['phase'], 'rolled-back')
        self.assert_success(self.new)

    def test_nested_grub_depmod_failure_rolls_back_before_image_publication(self):
        self.setup_profile(nested=True)
        normal = self.config['fallback_entry']
        self.ops.fault = 'depmod'
        with self.assertRaisesRegex(LifecycleError, 'depmod failure') as raised:
            self.worker.reconcile(self.new)
        self.assertNotIn('rollback requires review', str(raised.exception))
        self.assertEqual(self.ops.environment['saved_entry'], normal)
        self.assertFalse((self.root / f'usr/lib/modules/{self.new}/updates/vbios-override').exists())
        journal = json.loads((self.root / STATE.lstrip('/') / 'transaction.json').read_bytes())
        self.assertEqual(journal['phase'], 'rolled-back')
        self.assertEqual(journal['boot']['backend'], 'grub')
        status = json.loads((self.root / STATE.lstrip('/') / f'status-{self.new}.json').read_bytes())
        self.assertIsNone(status['rollback_error'])

    def test_image_activation_mismatch_rolls_back_modules_firmware_and_kernel_copy(self):
        self.setup_profile()
        before = self.normal_snapshot()
        self.ops.corrupt_member = initramfs.ACTIVATION_PATH
        with self.assertRaisesRegex(LifecycleError, 'exact activation/module/firmware/early-load'):
            self.worker.reconcile(self.new)
        self.assertEqual(self.ops.environment['saved_entry'], self.config['fallback_entry'])
        self.assertEqual(before, self.normal_snapshot())
        self.assertFalse((self.root / f'usr/lib/modules/{self.new}/updates/vbios-override').exists())
        self.assertFalse(list((self.root / 'boot/nvidia-vbios').rglob('vmlinuz')))
        self.assertFalse(list((self.root / 'usr/lib/firmware').rglob('*.bin')))
        journal = json.loads((self.root / STATE.lstrip('/') / 'transaction.json').read_bytes())
        self.assertEqual(journal['phase'], 'rolled-back')

    def test_arch_image_must_contain_exact_runtime_early_hook_registration(self):
        self.setup_profile('systemd-boot')
        self.ops.corrupt_member = 'config'
        with self.assertRaisesRegex(LifecycleError, 'exact activation/module/firmware/early-load'):
            self.worker.reconcile(self.new)
        self.assertEqual(self.ops.environment['saved_entry'], self.config['fallback_entry'])
        self.assertFalse((self.root / 'var/lib/pacman/db.lck').exists())

    def test_source_mutation_during_module_build_blocks_before_publication(self):
        self.setup_profile()
        self.ops.after_build = lambda: atomic_write(self.root / 'var/lib/nvidia-vbios/sources/p2p/Makefile', b'UNREVIEWED MUTATION')
        with self.assertRaisesRegex(LifecycleError, 'source/build-script tree changed'):
            self.worker.reconcile(self.new)
        self.assertEqual(self.ops.environment['saved_entry'], self.config['fallback_entry'])
        self.assertFalse((self.root / f'usr/lib/modules/{self.new}/updates/vbios-override').exists())

    def test_source_mutation_during_image_build_rolls_back_before_selection(self):
        self.setup_profile('systemd-boot')
        self.ops.after_initramfs = lambda: atomic_write(self.root / 'var/lib/nvidia-vbios/sources/p2p/Makefile', b'UNREVIEWED IMAGE-BUILD MUTATION')
        with self.assertRaisesRegex(LifecycleError, 'source/build-script tree changed'):
            self.worker.reconcile(self.new)
        self.assertEqual(self.ops.environment['saved_entry'], self.config['fallback_entry'])
        self.assertFalse((self.root / f'usr/lib/modules/{self.new}/updates/vbios-override').exists())

    def rolling_replacement(self, *, remove_old=True):
        self.setup_profile('systemd-boot', rolling=True)
        self.os_module_inventory(self.old)
        ready = self.worker.reconcile(self.old)
        self.add_kernel(self.new)
        self.os_module_inventory(self.new)
        stock = self.root / f'usr/lib/modules/{self.new}/extra/nvidia.ko'
        atomic_write(stock, json.dumps({'version': VERSION, 'vermagic': self.new + ' SMP'}).encode())
        if remove_old:
            shutil.rmtree(self.root / f'usr/lib/modules/{self.old}')
        return ready

    def os_module_inventory(self, kernel):
        self.write(f'/usr/lib/modules/{kernel}/kernel/drivers/synthetic.ko', b'OS MODULE')
        self.write(f'/usr/lib/modules/{kernel}/modules.dep', b'kernel/drivers/synthetic.ko:\n')

    def test_arch_removed_kernel_build_failure_selects_valid_normal_and_retry_commits(self):
        ready = self.rolling_replacement()
        boot_files = {item['path']: self.root.joinpath(item['path'].lstrip('/')).read_bytes()
                      for item in self.fleet()['last_ready']['boot_files']}
        self.ops.fault = 'build'
        result = self.worker.reconcile(self.new)
        self.assertEqual((result['state'], result['entry'], result['next_boot_override']),
                         ('fallback', 'cachyos.conf', False))
        self.assertFalse(result['previous_ready_complete'])
        self.assertEqual(self.fleet()['last_ready']['entry'], ready['entry'])
        self.assertEqual(self.fleet()['boot_recovery']['phase'], 'selected')
        self.assertEqual({name: self.root.joinpath(name.lstrip('/')).read_bytes() for name in boot_files}, boot_files)
        # A timer retry keeps normal K2 and never reselects the incomplete K1.
        self.ops.events.clear()
        self.assertEqual(self.worker.reconcile(self.new)['state'], 'fallback')
        self.assertNotIn('default:' + ready['entry'], self.ops.events)
        self.ops.fault = None
        result = self.worker.reconcile(self.new)
        self.assertEqual(result['state'], 'ready')
        self.assertNotIn('boot_recovery', self.fleet())
        self.assertEqual(self.ops.environment['saved_entry'], result['entry'])

    def test_arch_recovery_selection_intent_survives_interruption(self):
        from unittest.mock import patch
        self.rolling_replacement()
        self.ops.fault = 'build'
        original = self.ops.set_default
        def interrupt(entry):
            original(entry)
            raise LifecycleError('synthetic interruption after selecting normal')
        with patch.object(self.ops, 'set_default', side_effect=interrupt):
            with self.assertRaisesRegex(LifecycleError, 'synthetic interruption'):
                self.worker.reconcile(self.new)
        self.assertEqual(self.ops.environment['saved_entry'], 'cachyos.conf')
        self.assertEqual(self.fleet()['boot_recovery']['phase'], 'selecting')
        self.ops.fault = None
        self.assertEqual(self.worker.reconcile(self.new)['state'], 'ready')
        self.assertNotIn('boot_recovery', self.fleet())

    def test_arch_recovery_guard_rejects_changed_normal_and_foreign_or_pending_default(self):
        for fault in ('normal-changed', 'foreign', 'pending'):
            with self.subTest(fault=fault):
                self.setUp()
                self.rolling_replacement()
                self.ops.fault = 'build'
                self.worker.reconcile(self.new)
                if fault == 'normal-changed':
                    self.write('/efi/initramfs-linux-cachyos.img', b'UNREVIEWED CHANGE')
                elif fault == 'foreign':
                    self.ops.environment['saved_entry'] = 'foreign.conf'
                else:
                    self.ops.environment['next_entry'] = 'foreign.conf'
                environment = dict(self.ops.environment)
                self.ops.events.clear()
                self.ops.fault = None
                with self.assertRaises(LifecycleError):
                    self.worker.reconcile(self.new)
                self.assertEqual(self.ops.environment, environment)
                self.assertFalse(any(event.startswith('default:') for event in self.ops.events))

    def test_arch_complete_ready_kernel_remains_default_after_build_failure(self):
        ready = self.rolling_replacement(remove_old=False)
        self.ops.fault = 'build'
        with self.assertRaisesRegex(LifecycleError, 'make failed'):
            self.worker.reconcile(self.new)
        self.assertEqual(self.ops.environment['saved_entry'], ready['entry'])
        self.assertNotIn('boot_recovery', self.fleet())

    def test_arch_empty_or_updates_only_old_tree_is_not_a_complete_fallback(self):
        for inventory in (b'', b'updates/vbios-override/nvidia.ko:\n'):
            with self.subTest(inventory=inventory):
                self.setUp()
                self.rolling_replacement()
                self.write(f'/usr/lib/modules/{self.old}/modules.dep', inventory)
                self.ops.fault = 'build'
                self.assertEqual(self.worker.reconcile(self.new)['state'], 'fallback')

    def test_arch_recovery_rejects_incompatible_or_unknown_normal(self):
        from unittest.mock import patch
        for fault in ('version', 'vermagic', 'mismatched', 'unknown', 'contains-override', 'os-module', 'normal-missing'):
            with self.subTest(fault=fault):
                self.setUp()
                ready = self.rolling_replacement()
                self.ops.fault = 'build'
                stock = self.root / f'usr/lib/modules/{self.new}/extra/nvidia.ko'
                if fault in ('version', 'vermagic'):
                    metadata = self.ops.modinfo(stock)
                    metadata[fault] = 'wrong'
                    atomic_write(stock, json.dumps(metadata).encode())
                if fault == 'normal-missing':
                    (self.root / 'efi/loader/entries/cachyos.conf').unlink()
                if fault == 'os-module':
                    (self.root / f'usr/lib/modules/{self.new}/kernel/drivers/synthetic.ko').unlink()
                image_state = fault if fault in ('mismatched', 'unknown', 'contains-override') else 'clean'
                with patch.object(self.worker, '_normal_image_state', return_value=image_state):
                    with self.assertRaisesRegex(LifecycleError, 'fail-safe:'):
                        self.worker.reconcile(self.new)
                self.assertEqual(self.ops.environment['saved_entry'], ready['entry'])
                self.assertNotIn('boot_recovery', self.fleet())

    def test_arch_recovery_preserves_foreign_default_and_pending_transition(self):
        for environment in ({'saved_entry': 'foreign.conf'}, {'next_entry': 'foreign.conf'},
                            {'prev_saved_entry': 'foreign.conf'}):
            with self.subTest(environment=environment):
                self.setUp()
                ready = self.rolling_replacement()
                def fail_build(*args, **kwargs):
                    self.ops.environment.update(environment)
                    raise LifecycleError('synthetic build failure')
                self.ops.build = fail_build
                with self.assertRaisesRegex(LifecycleError, 'synthetic build failure'):
                    self.worker.reconcile(self.new)
                self.assertEqual(self.ops.environment, dict({'saved_entry': ready['entry']}, **environment))
                self.assertNotIn('boot_recovery', self.fleet())

    def test_arch_selection_flag_rejects_a_rolling_normal_of_another_kernel(self):
        self.rolling_replacement()
        self.add_kernel('6.12.11-1-cachyos')
        self.ops.environment = {'saved_entry': 'cachyos.conf'}
        self.ops.events.clear()
        for select in (False, True):
            with self.subTest(select_default=select), self.assertRaises(LifecycleError):
                self.worker.reconcile(self.new, select_default=select)
            self.assertEqual(self.ops.environment, {'saved_entry': 'cachyos.conf'})
            self.assertNotIn('boot_recovery', self.fleet())
        self.assertFalse(any(event.startswith('default:') for event in self.ops.events))

    def test_arch_rejected_default_guard_never_triggers_fallback_selection(self):
        from unittest.mock import patch
        ready = self.rolling_replacement()
        self.ops.events.clear()
        # Simulate a refusal after package locks were acquired (or after an
        # interrupted journal was rolled back), including --select-default.
        with patch.object(self.worker, '_guard_default', side_effect=[ready['entry'],
                          LifecycleError('select-default rejected; boot default preserved')]):
            with self.assertRaisesRegex(LifecycleError, 'select-default rejected'):
                self.worker.reconcile(self.new, select_default=True)
        self.assertEqual(self.ops.environment['saved_entry'], ready['entry'])
        self.assertNotIn('boot_recovery', self.fleet())
        self.assertFalse(any(event.startswith('default:') for event in self.ops.events))

    def test_arch_recovery_never_runs_after_failed_rollback(self):
        from unittest.mock import patch
        ready = self.rolling_replacement()
        def fail_image():
            raise LifecycleError('synthetic image failure')
        self.ops.after_initramfs = fail_image
        with patch.object(self.worker, '_rollback', side_effect=LifecycleError('synthetic rollback failure')):
            with self.assertRaisesRegex(LifecycleError, 'rollback requires review'):
                self.worker.reconcile(self.new)
        self.assertEqual(self.ops.environment['saved_entry'], ready['entry'])
        self.assertNotIn('boot_recovery', self.fleet())

    def test_arch_rolling_stock_kernel_overwrite_preserves_old_managed_kernel_and_image(self):
        self.setup_profile('systemd-boot', rolling=True)
        first, generation = self.assert_success(self.old)
        previous = {self.root / item['path'].lstrip('/'): (self.root / item['path'].lstrip('/')).read_bytes() for item in generation['files']}
        self.add_kernel(self.new)
        second, _ = self.assert_success(self.new)
        self.assertNotEqual(first['entry'], second['entry'])
        self.assertEqual({path: path.read_bytes() for path in previous}, previous)
        self.assertIn(first['entry'], self.fleet()['boot_generations'])

    def test_uki_generation_copies_stay_off_the_esp_and_only_the_efi_lands_there(self):
        from nvidia_vbios.lifecycle.boot import UKI_GENERATIONS
        self.setup_profile('uki', true_uki=True)
        result, generation = self.assert_success(self.new)
        roles = {role: name for name, role in generation['roles'].items()}
        self.assertTrue(roles['uki'].startswith('/efi/EFI/Linux/vbios-'))
        for role in ('kernel', 'initramfs'):
            self.assertTrue(roles[role].startswith(UKI_GENERATIONS + '/'), roles[role])
        self.assertFalse((self.root / 'efi/nvidia-vbios').exists())
        self.assertFalse(list((self.root / 'efi').rglob('.vbios-*')))

    def test_free_space_preflight_refuses_before_any_build_or_state_change(self):
        from unittest.mock import patch
        from nvidia_vbios.lifecycle import engine
        self.setup_profile('uki', true_uki=True)
        before = self.fleet() if (self.root / STATE.lstrip('/') / 'fleet.json').exists() else None
        needs = {}
        real = engine._filesystem
        def tight(path):
            device, mount, available = real(path)
            if str(path).startswith(str(self.root / 'efi')):
                return 'esp', Path('/efi'), 20 << 20  # under the 32 MiB margin alone
            return device, mount, available
        original = self.worker._space_needs
        def record(plan):
            needs.update(original(plan))
            return needs
        with patch.object(engine, '_filesystem', tight), patch.object(self.worker, '_space_needs', record):
            with self.assertRaisesRegex(LifecycleError, r'not enough free space on /efi: .* needs about 193 MiB there, 20 MiB available'):
                self.worker.reconcile(self.new)
        self.assertEqual(self.ops.builds, 0)
        self.assertEqual(self.ops.environment['saved_entry'], self.config['fallback_entry'])
        self.assertFalse(list((self.root / 'efi/EFI/Linux').glob('vbios-*.efi')))
        self.assertFalse((self.root / f'usr/lib/modules/{self.new}/updates/vbios-override').exists())
        self.assertEqual(self.fleet() if before is not None else None, before)
        efi = [name for name in needs if str(name).startswith(str(self.root / 'efi'))]
        self.assertEqual(len(efi), 1)  # only the .efi goes to the ESP; its estimate covers kernel, microcode and image
        normal = len(('NORMAL INITRD ' + self.new).encode())
        self.assertEqual(needs[efi[0]], len(('REVIEWED KERNEL ' + self.new).encode()) + len(MICROCODE) + normal + (160 << 20))

    def test_uki_failure_rolls_back_before_default_selection(self):
        self.setup_profile('uki')
        self.ops.fail_uki = True
        with self.assertRaisesRegex(LifecycleError, 'mock UKI build failed'):
            self.worker.reconcile(self.new)
        self.assertEqual(self.ops.environment['saved_entry'], self.config['fallback_entry'])
        self.assertFalse(list((self.root / 'efi/EFI/Linux').glob('vbios-*.efi')))
        self.assertFalse((self.root / f'usr/lib/modules/{self.new}/updates/vbios-override').exists())

    def test_foreign_or_oneshot_boot_selection_blocks_without_a_build(self):
        self.setup_profile('systemd-boot')
        for environment in ({'saved_entry': 'foreign.conf'}, {'saved_entry': self.config['fallback_entry'], 'next_entry': 'other.conf'}):
            self.ops.environment = dict(environment)
            with self.subTest(environment=environment), self.assertRaises(LifecycleError):
                self.worker.reconcile(self.new)
            self.assertEqual(self.ops.environment, environment)
        self.assertEqual(self.ops.builds, 0)

    def test_explicit_selection_takes_only_the_recorded_normal_entry_of_its_kernel(self):
        self.setup_profile(nested=True)
        ready = self.worker.reconcile(self.new, select_default=True)  # a first build: the flag changes nothing
        self.assertEqual(self.ops.environment['saved_entry'], ready['entry'])
        normal = 'advanced>debian-' + self.new  # a submenu selector, recorded by the build of the new kernel
        self.assertEqual(self.worker.restore_normal_default(), {'state': 'normal', 'entry': normal})  # as disable does
        self.config['jobs'] = 3  # another profile: the next reconcile builds again
        self.write_config()
        for kernel, select, message in ((self.new, False, 'normal boot default preserved'),
                                        (self.old, True, f'starts {self.new}, not {self.old}: use --kernel {self.new}')):
            with self.subTest(kernel=kernel), self.assertRaisesRegex(LifecycleError, message):
                self.worker.reconcile(kernel, select_default=select)
        self.assertEqual((self.ops.environment, self.ops.builds), ({'saved_entry': normal}, 1))
        self.ops.fault = 'default'
        with self.assertRaisesRegex(LifecycleError, 'grub wrote then failed'):
            self.worker.reconcile(self.new, select_default=True)
        self.assertEqual(self.ops.environment['saved_entry'], normal)
        rebuilt = self.worker.reconcile(self.new, select_default=True)
        self.assertEqual((rebuilt['state'], self.ops.environment['saved_entry']), ('ready', rebuilt['entry']))
        journal = json.loads((self.root / STATE.lstrip('/') / 'transaction.json').read_bytes())
        self.assertEqual(journal['previous_default'], normal)

    def disabled_nested(self):
        """Nested Debian GRUB after disable: the build of the new kernel recorded advanced>debian-NEW, which disable
        restored; then the menu also lists the new kernel at the top level, with the same recipe."""
        self.setup_profile(nested=True)
        self.worker.reconcile(self.new)
        normal = 'advanced>debian-' + self.new
        self.assertEqual(self.worker.restore_normal_default(), {'state': 'normal', 'entry': normal})
        grub = self.root / 'boot/grub/grub.cfg'
        atomic_write(grub, grub.read_bytes() + (f"menuentry 'Debian {self.new}' --class debian --id 'debian-{self.new}' {{\n"
                                                f"    linux /vmlinuz-{self.new} {OPTIONS}\n"
                                                f"    initrd /intel-ucode.img /initrd.img-{self.new}\n}}\n").encode())
        self.assertEqual(self.worker.boot.discover(self.new).entry_id, 'debian-' + self.new)
        self.config['jobs'] = 3
        self.write_config()
        return normal

    def test_explicit_selection_needs_the_recorded_entry_as_the_default(self):
        # The conventional normal entry of the kernel, but not the one recorded and restored by disable.
        normal = self.disabled_nested()
        self.ops.environment = {'saved_entry': 'debian-' + self.new}
        with self.assertRaisesRegex(LifecycleError, 'foreign or unrelated boot default preserved; --select-default '
                                                    'replaces only ' + re.escape(normal)):
            self.worker.reconcile(self.new, select_default=True)
        self.assertEqual((self.ops.environment, self.ops.builds), ({'saved_entry': 'debian-' + self.new}, 1))

    def test_explicit_selection_needs_the_recorded_entry_to_stay_the_conventional_one(self):
        # The recorded entry is still the default, but the kernel's conventional normal entry is now another one.
        normal = self.disabled_nested()
        with self.assertRaisesRegex(LifecycleError, re.escape(f'{normal}, the normal entry disable restored, is not the '
                                                              f'normal entry of {self.new} (debian-{self.new} is)')):
            self.worker.reconcile(self.new, select_default=True)
        self.assertEqual((self.ops.environment, self.ops.builds), ({'saved_entry': normal}, 1))

    def test_explicit_selection_refuses_a_submenu_id_that_grub_finds_twice(self):
        self.setup_profile(nested=True)
        self.worker.reconcile(self.new)
        normal = self.worker.restore_normal_default()['entry']
        self.config['jobs'] = 3
        self.write_config()
        grub = self.root / 'boot/grub/grub.cfg'
        include, rest = grub.read_bytes().split(b'\n', 1)
        # GRUB would enter this first submenu named advanced and then boot its first entry.
        atomic_write(grub, include + b"\nsubmenu 'Other systems' --id 'advanced' {\n    menuentry 'Windows' --id 'windows' {\n"
                     b"        chainloader /EFI/Microsoft/Boot/bootmgfw.efi\n    }\n}\n" + rest)
        with self.assertRaisesRegex(LifecycleError, f'ambiguous GRUB default {re.escape(normal)}: 2 menu entries or '
                                                    'submenus have the ID or title advanced'):
            self.worker.reconcile(self.new, select_default=True)
        self.assertEqual((self.ops.environment, self.ops.builds), ({'saved_entry': normal}, 1))

    def test_driver_drift_ignores_the_selection_flag(self):
        self.setup_profile('grub')
        self.worker.reconcile(self.new)
        managed = self.root / f'usr/lib/modules/{self.new}/updates/vbios-override'
        dkms = self.write(f'/usr/lib/modules/{self.new}/updates/dkms/nvidia.ko', json.dumps({'version': '615.78.08'}).encode())
        self.ops.selected_module = lambda kernel, name: str(managed / (name + '.ko') if managed.exists() else dkms)
        self.ops.version = '615.78.08'
        self.assertEqual(self.worker.reconcile(self.new)['state'], 'driver-drift')
        # A newer kernel's normal entry is a safe default under drift; --select-default alone would refuse it.
        newer = '6.12.11-amd64'
        self.add_kernel(newer)
        self.ops.environment = {'saved_entry': 'debian-' + newer}
        results = [self.worker.reconcile(self.new, select_default=select) for select in (False, True)]
        for result in results:
            result.pop('finished')
        self.assertEqual(results[1], results[0])
        self.assertEqual((results[1]['state'], self.ops.environment), ('driver-drift', {'saved_entry': 'debian-' + newer}))

    def _assert_unmanaged_artifact_is_preserved(self, backend, artifact):
        self.setup_profile(backend)
        plan = self.worker.plan(self.new)
        target = self.root / getattr(plan['boot_plan'], artifact).lstrip('/')
        atomic_write(target, b'UNMANAGED BOOT ARTIFACT')
        previous = self.ops.environment.copy()
        with self.assertRaisesRegex(LifecycleError, 'unmanaged'):
            self.worker.reconcile(self.new)
        self.assertEqual(target.read_bytes(), b'UNMANAGED BOOT ARTIFACT')
        self.assertEqual(self.ops.environment, previous)

    def test_unmanaged_initramfs_is_not_overwritten(self):
        self._assert_unmanaged_artifact_is_preserved('grub', 'initrd_path')

    def test_unmanaged_grub_entry_is_not_overwritten(self):
        self._assert_unmanaged_artifact_is_preserved('grub', 'entry_path')

    def test_unmanaged_uki_is_not_overwritten(self):
        self._assert_unmanaged_artifact_is_preserved('uki', 'entry_path')

    def test_driver_drift_parks_modules_so_dkms_stock_module_is_selected(self):
        self.setup_profile('grub')
        ready = self.worker.reconcile(self.new)
        managed = self.root / f'usr/lib/modules/{self.new}/updates/vbios-override'
        dkms = self.write(f'/usr/lib/modules/{self.new}/updates/dkms/nvidia.ko', json.dumps({'version': '615.78.08'}).encode())
        # Both live under updates/; depmod's choice between them is not ours to rely on.
        self.ops.selected_module = lambda kernel, name: str(managed / (name + '.ko') if managed.exists() else dkms)
        self.ops.version = '615.78.08'
        result = self.worker.reconcile(self.new)
        self.assertEqual(result['state'], 'driver-drift')
        self.assertFalse(managed.exists())
        self.assertTrue((self.root / result['parked'][0].lstrip('/')).is_dir())
        self.assertEqual(result['stock_module'], str(dkms))
        normal = self.worker.boot.discover(self.new).entry_id
        self.assertEqual(self.ops.environment['saved_entry'], normal)
        self.assertEqual(result['entry'], normal)
        self.assertEqual(result['normal_image'], 'clean')
        for item in self.fleet()['boot_generations'][ready['entry']]['files']:
            self.assertTrue((self.root / item['path'].lstrip('/')).exists())
        self.assertEqual(self.fleet()['drift']['entry'], normal)
        self.assertEqual(self.worker.guard_default(), normal)

    def test_driver_drift_refuses_a_normal_image_with_the_old_nvidia_build(self):
        self.setup_profile('grub')
        ready = self.worker.reconcile(self.new)
        self.write(f'/usr/lib/modules/{self.new}/updates/dkms/nvidia.ko', json.dumps({'version': '615.78.08'}).encode())
        managed = self.root / f'usr/lib/modules/{self.new}/updates/vbios-override'
        dkms = self.root / f'usr/lib/modules/{self.new}/updates/dkms/nvidia.ko'
        self.ops.selected_module = lambda kernel, name: str(managed / (name + '.ko') if managed.exists() else dkms)
        image = self.root / self.worker.boot.discover(self.new).initrd_path.lstrip('/')
        stale = f'usr/lib/modules/{self.new}/updates/dkms/nvidia.ko.zst'
        def normal_image(version):
            atomic_write(image, json.dumps({stale: base64.b64encode(json.dumps({'version': version}).encode()).decode()}).encode())
        normal_image(VERSION)
        self.ops.version = '615.78.08'
        result = self.worker.reconcile(self.new)
        self.assertEqual((result['state'], result['normal_image'], result['boots_normal_driver']), ('driver-drift', 'mismatched', False))
        self.assertEqual(self.ops.environment['saved_entry'], ready['entry'])
        normal_image('615.78.08')
        result = self.worker.reconcile(self.new)
        normal = self.worker.boot.discover(self.new).entry_id
        self.assertEqual((result['normal_image'], result['boots_normal_driver'], self.ops.environment['saved_entry']),
                         ('matching', True, normal))

    def test_dry_run_does_not_create_state_or_boot_publication(self):
        self.setup_profile('systemd-boot')
        before = sorted(str(path.relative_to(self.root)) for path in self.root.rglob('*'))
        plan = self.worker.reconcile(self.new, dry_run=True)
        self.assertEqual(plan['version'], VERSION)
        self.assertEqual(before, sorted(str(path.relative_to(self.root)) for path in self.root.rglob('*')))
        self.assertEqual(self.ops.builds, 0)

    def test_grub_btrfs_subvolume_rolling_lifecycle_disable_select_and_retention(self):
        from nvidia_vbios.lifecycle import portable_retention
        self.backend, self.nested, self.rolling, self.true_uki = 'grub', False, True, False
        self.old, self.new = '6.12.9-1-cachyos', '6.12.10-1-cachyos'
        self.config['userspace'] = {'provider': ARCH_PLATFORM.package_provider}
        self.config['boot'] = {'backend': 'grub', 'initramfs': 'mkinitcpio', 'kernel_package': 'linux-cachyos'}
        self.config['retain_boot_generations'] = 2
        (self.root / 'var/lib/pacman').mkdir(parents=True)

        def write_rolling(kernel):
            kernel_data = ('REVIEWED KERNEL ' + kernel).encode()
            (self.root / f'usr/lib/modules/{kernel}').mkdir(parents=True, exist_ok=True)
            self.write('/boot/vmlinuz-linux-cachyos', kernel_data)
            self.write('/boot/initramfs-linux-cachyos.img', ('NORMAL INITRD ' + kernel).encode())
            self.write('/boot/intel-ucode.img', MICROCODE)
            self.write(f'/usr/lib/modules/{kernel}/pkgbase', b'linux-cachyos\n')
            self.write(f'/usr/lib/modules/{kernel}/vmlinuz', kernel_data)

        write_rolling(self.old)
        stanza = f"""source $prefix/nvidia-vbios.cfg
menuentry 'CachyOS Linux' --class cachyos --id 'cachyos-grub' {{
    insmod btrfs
    search --no-floppy --fs-uuid --set=root reviewed
    linux /@/boot/vmlinuz-linux-cachyos {OPTIONS}
    initrd /@/boot/intel-ucode.img /@/boot/initramfs-linux-cachyos.img
}}
"""
        self.write('/boot/grub/grub.cfg', stanza.encode())
        adapter = BootAdapter(self.root, self.config)
        normal_entry = adapter.discover(self.old, 'cachyos-grub')
        self.assertEqual(normal_entry.kernel_path, '/boot/vmlinuz-linux-cachyos')
        self.assertEqual(normal_entry.metadata['grub_boot_prefix'], '/@/boot')
        normal = adapter.fallback_record(normal_entry)
        self.config.update(normal_boot=normal, fallback_entry=normal['entry'],
                           fallback_sha256=normal['sha256'], fallback_files=normal['boot_files'])
        self.write_config()
        self.ops = PortableFakeOperations(self.root, self.config, ARCH_PLATFORM)
        self.worker = PortableReconciler(self.root, self.ops)

        first = self.worker.reconcile(self.old)
        self.assertEqual((first['state'], self.ops.environment['saved_entry']), ('ready', first['entry']))
        first_id = self.fleet()['boot_generations'][first['entry']]['managed_id']
        first_cfg = (self.root / f'boot/grub/nvidia-vbios-entries/{first_id}.cfg').read_text()
        self.assertIn(f'linux /@/boot/nvidia-vbios/{first_id}/vmlinuz {OPTIONS}', first_cfg)
        self.assertIn(f'initrd /@/boot/nvidia-vbios/{first_id}/microcode-0-intel-ucode.img '
                      f'/@/boot/nvidia-vbios/{first_id}/initramfs.img', first_cfg)

        self.assertEqual(self.worker.restore_normal_default(), {'state': 'normal', 'entry': 'cachyos-grub'})
        self.assertEqual(self.ops.environment['saved_entry'], 'cachyos-grub')

        write_rolling(self.new)
        second = self.worker.reconcile(self.new, select_default=True)
        self.assertEqual((second['state'], self.ops.environment['saved_entry']), ('ready', second['entry']))
        second_id = self.fleet()['boot_generations'][second['entry']]['managed_id']
        second_cfg = (self.root / f'boot/grub/nvidia-vbios-entries/{second_id}.cfg').read_text()
        self.assertIn(f'linux /@/boot/nvidia-vbios/{second_id}/vmlinuz {OPTIONS}', second_cfg)
        self.assertIn(f'initrd /@/boot/nvidia-vbios/{second_id}/microcode-0-intel-ucode.img '
                      f'/@/boot/nvidia-vbios/{second_id}/initramfs.img', second_cfg)

        # Reconcile a third rolling kernel with matching running state and verify portable retention keeps 2 and prunes the oldest.
        third_kernel = '6.12.11-1-cachyos'
        write_rolling(third_kernel)
        third = self.worker.reconcile(third_kernel)
        self.assertEqual((third['state'], self.ops.environment['saved_entry']), ('ready', third['entry']))
        self.write('/proc/sys/kernel/osrelease', third_kernel.encode())
        self.write('/sys/module/nvidia/version', VERSION.encode())
        self.write('/sys/module/nvidia/srcversion', third['module_metadata']['nvidia.ko']['srcversion'].encode())
        for name, value in third['module_parameters'].items():
            self.write('/sys/module/nvidia/parameters/' + name, value.encode())
        first_files = self.fleet()['boot_generations'][first['entry']]['files']
        retention = portable_retention.prune(self.worker, third, 2)
        self.assertEqual((retention['state'], retention['removed'], retention['retained']),
                         ('complete', [first['entry']], 2))
        for item in first_files:
            self.assertFalse((self.root / item['path'].lstrip('/')).exists())
        self.assertFalse((self.root / f'boot/grub/nvidia-vbios-entries/{first_id}.cfg').exists())
        self.assertTrue((self.root / f'boot/nvidia-vbios/{second_id}/vmlinuz').is_file())
        self.assertTrue((self.root / 'boot/vmlinuz-linux-cachyos').is_file())
        self.assertTrue((self.root / 'boot/initramfs-linux-cachyos.img').is_file())
        include = (self.root / 'boot/grub/nvidia-vbios.cfg').read_text()
        self.assertNotIn(first_id, include)
        self.assertIn(second_id, include)
        self.assertIn(self.fleet()['boot_generations'][third['entry']]['managed_id'], include)

    def test_resigned_pe_kernel_passes_verify_and_retention(self):
        from test_boot_portable import authenticode_sign, pe32plus_kernel
        self.setup_profile('systemd-boot', rolling=True)
        for kernel in (self.old, self.new):
            unsigned = pe32plus_kernel(('REVIEWED PE KERNEL ' + kernel).encode() + b'xyz')
            self.write(f'/usr/lib/modules/{kernel}/pkgbase', b'linux-cachyos\n')
            self.write(f'/usr/lib/modules/{kernel}/vmlinuz', unsigned)
            if kernel == self.old:
                self.write('/efi/vmlinuz-linux-cachyos', authenticode_sign(unsigned))
        # Real rolling systemd-boot entries omit `version`, relying on pkgbase + vmlinuz matching.
        self.write('/efi/loader/entries/cachyos.conf',
                   f'title CachyOS\nlinux /vmlinuz-linux-cachyos\ninitrd /intel-ucode.img\ninitrd /initramfs-linux-cachyos.img\noptions {OPTIONS}\n'.encode())
        adapter = BootAdapter(self.root, self.config)
        normal = adapter.fallback_record(adapter.discover(self.old, self.config['fallback_entry']))
        self.config.update(normal_boot=normal, fallback_entry=normal['entry'],
                           fallback_sha256=normal['sha256'], fallback_files=normal['boot_files'])
        self.write_config()
        self.ops = PortableFakeOperations(self.root, self.config, ARCH_PLATFORM)
        self.worker = PortableReconciler(self.root, self.ops)

        first = self.worker.reconcile(self.old)
        self.assertEqual(first['state'], 'ready')
        self.assertNotIn('cleanup_warnings', first)
        boot_files = self.fleet()['last_ready']['boot_files']
        vmlinuz_rec = next(item for item in boot_files if item['path'].endswith('/vmlinuz'))
        self.assertIn('pe_sha256', vmlinuz_rec)
        for item in boot_files:
            if not item['path'].endswith('/vmlinuz'):
                self.assertNotIn('pe_sha256', item)

        # Re-sign the published vmlinuz in place with a different signature blob.
        vmlinuz_path = self.root / vmlinuz_rec['path'].lstrip('/')
        original_unsigned = (self.root / f'usr/lib/modules/{self.old}/vmlinuz').read_bytes()
        resigned = authenticode_sign(original_unsigned, cert=b'\x30\x82\x00\x18' + b'\xCD' * 24)
        self.assertNotEqual(digest(resigned), vmlinuz_rec['sha256'])
        atomic_write(vmlinuz_path, resigned)

        # Reconciling the same kernel reuses the ready deployment without rebuilding.
        builds_before = self.ops.builds
        reused = self.worker.reconcile(self.old)
        self.assertEqual((reused['state'], self.ops.builds), ('ready', builds_before))

        # Verify succeeds and subsequent reconcile on a newly signed rolling kernel succeeds too.
        new_unsigned = (self.root / f'usr/lib/modules/{self.new}/vmlinuz').read_bytes()
        self.write('/efi/vmlinuz-linux-cachyos', authenticode_sign(new_unsigned))
        second = self.worker.reconcile(self.new)
        self.assertEqual(second['state'], 'ready')
        self.assertNotIn('cleanup_warnings', second)

        # Tampering with the latest published vmlinuz body still fails closed.
        second_vmlinuz = next(item for item in self.fleet()['last_ready']['boot_files'] if item['path'].endswith('/vmlinuz'))
        target = self.root / second_vmlinuz['path'].lstrip('/')
        tampered = bytearray(target.read_bytes())
        tampered[len(new_unsigned) - 4] ^= 0xFF
        atomic_write(target, bytes(tampered))
        with self.assertRaisesRegex(LifecycleError, 'last ready boot artifact changed'):
            self.worker.reconcile(self.new)

    def test_legacy_ready_record_accepts_copy_signed_after_publication(self):
        from test_boot_portable import authenticode_sign, pe32plus_kernel
        self.setup_profile('systemd-boot', rolling=True)
        images = {}
        for kernel in (self.old, self.new):
            images[kernel] = pe32plus_kernel(('REVIEWED PE KERNEL ' + kernel).encode() + b'xyz')
            self.write(f'/usr/lib/modules/{kernel}/pkgbase', b'linux-cachyos\n')
            self.write(f'/usr/lib/modules/{kernel}/vmlinuz', images[kernel])
        # 0.1.9 published copies of an unsigned rolling image.
        self.write('/efi/vmlinuz-linux-cachyos', images[self.old])
        self.write('/efi/loader/entries/cachyos.conf',
                   f'title CachyOS\nlinux /vmlinuz-linux-cachyos\ninitrd /intel-ucode.img\ninitrd /initramfs-linux-cachyos.img\noptions {OPTIONS}\n'.encode())
        adapter = BootAdapter(self.root, self.config)
        normal = adapter.fallback_record(adapter.discover(self.old, self.config['fallback_entry']))
        self.config.update(normal_boot=normal, fallback_entry=normal['entry'],
                           fallback_sha256=normal['sha256'], fallback_files=normal['boot_files'])
        self.write_config()
        self.ops = PortableFakeOperations(self.root, self.config, ARCH_PLATFORM)
        self.worker = PortableReconciler(self.root, self.ops)
        self.assertEqual(self.worker.reconcile(self.old)['state'], 'ready')

        # Keep only raw hashes, as 0.1.9 recorded them, then let a hook sign the published copy in place.
        fleet = self.fleet()
        for item in (*fleet['last_ready']['boot_files'],
                     *(item for record in fleet['boot_generations'].values() for item in record['files'])):
            item.pop('pe_sha256', None)
        json_write(self.root / STATE.lstrip('/') / 'fleet.json', fleet)
        copy_path = next(item['path'] for item in fleet['last_ready']['boot_files'] if item['path'].endswith('/vmlinuz'))
        target = self.root / copy_path.lstrip('/')
        atomic_write(target, authenticode_sign(target.read_bytes()))

        # The next kernel arrives signed; the old READY copy is still accepted as fallback.
        self.write('/efi/vmlinuz-linux-cachyos', authenticode_sign(images[self.new]))
        second = self.worker.reconcile(self.new)
        self.assertEqual(second['state'], 'ready')
        self.assertNotIn('cleanup_warnings', second)
        newest = next(item for item in self.fleet()['last_ready']['boot_files'] if item['path'].endswith('/vmlinuz'))
        self.assertIn('pe_sha256', newest)


if __name__ == '__main__':
    unittest.main()
