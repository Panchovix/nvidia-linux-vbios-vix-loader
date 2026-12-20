"""Manual userspace and update-ordering regressions use synthetic ELF/library files."""
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import MagicMock, patch

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))
sys.path.insert(0, str(REPO / "tests"))
import test_lifecycle as fixtures
from nvidia_vbios.lifecycle import LifecycleError
from nvidia_vbios.lifecycle.security import atomic_write, locked
from nvidia_vbios.lifecycle.system import SystemOperations


class ManualProviderTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.LifecycleTests(methodName="runTest")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root = self.fixture.root
        self.operations = SystemOperations.__new__(SystemOperations)
        self.operations.filesystem_root = self.root
        self.operations.log = None
        self.version = "615.78.08"
        self.packages = ""
        self.owned = set()
        self.repo_files = ["/var/nvidia-driver-local-repo-fedora41-570.158.01",
                           "/var/nvidia-driver-local-repo-fedora41-570.158.01/nvidia-driver-570.158.01.rpm",
                           "/etc/yum.repos.d/nvidia-driver-local-fedora41-570.158.01.repo"]
        self.provider = {"provider": "manual", "nvidia_smi": "/usr/bin/nvidia-smi",
                         "libraries": ["/usr/lib64/libnvidia-ml.so.1", "/usr/lib64/libcuda.so.1"]}
        self.config = {"userspace": self.provider}
        self.write_smi(self.version)
        self.library("libnvidia-ml", self.version)
        self.library("libcuda", self.version)
        self.operations._run = MagicMock(side_effect=self.command)

    def write_smi(self, *versions):
        # Releases embed one NUL-terminated release string next to unrelated short versions.
        body = b"\x7fELFtrusted-smi\x001.2.13\x002.9.2\x00" + b"".join(v.encode() + b"\x00" for v in versions)
        atomic_write(self.root / "usr/bin/nvidia-smi", body, 0o755)

    def library(self, stem, version):
        directory = self.root / "usr/lib64"
        target = directory / f"{stem}.so.{version}"
        atomic_write(target, b"\x7fELFtrusted-library", 0o644)
        alias = directory / (stem + ".so.1")
        alias.unlink(missing_ok=True)
        alias.symlink_to(target.name)
        return target, alias

    def command(self, command, **kwargs):
        if command[0] == "rpm" and "-qa" in command:
            return subprocess.CompletedProcess(command, 0, stdout=self.packages.encode(), stderr=b"")
        if command[0] == "rpm" and "-ql" in command:
            return subprocess.CompletedProcess(command, 0, stdout=("\n".join(self.repo_files) + "\n").encode(), stderr=b"")
        if command[0] == "rpm" and "-qf" in command:
            owned = str(command[-1]) in self.owned
            return subprocess.CompletedProcess(command, 0 if owned else 1,
                stdout=(self.version + "\n").encode() if owned else b"not owned", stderr=b"")
        raise AssertionError(f"unexpected production operation: {command}")

    def test_manual_installed_version_ignores_still_loaded_old_kmd(self):
        self.assertEqual(self.operations.installed_version(self.config), "615.78.08")

    def test_manual_version_is_read_from_the_binary_without_running_it(self):
        self.assertEqual(self.operations.installed_version(self.config), "615.78.08")
        self.assertFalse([call for call in self.operations._run.call_args_list
                          if str(call.args[0][0]).endswith("nvidia-smi")])

    def test_embedded_release_string_must_be_one_full_match(self):
        for versions in (("615.71.09",), ("615.78",), (), ("615.78.08", "615.71.09")):
            self.write_smi(*versions)
            with self.subTest(versions=versions), self.assertRaisesRegex(LifecycleError, "full matching version"):
                self.operations.installed_version(self.config)
        atomic_write(self.root / "usr/bin/nvidia-smi", b"\x7fELFtrusted-smi v615.78.08\x00", 0o755)
        with self.assertRaisesRegex(LifecycleError, "full matching version"):
            self.operations.installed_version(self.config)

    def test_local_repository_metadata_is_not_installed_driver_userspace(self):
        self.packages = "nvidia-driver-local-repo-fedora41-570.158.01 1.0\n"
        self.assertEqual(self.operations.installed_version(self.config), self.version)
        self.repo_files.append("/usr/lib64/libnvidia-ml.so.570.158.01")
        with self.assertRaisesRegex(LifecycleError, "mixed RPM/manual"):
            self.operations.installed_version(self.config)

    def test_metadata_queries_do_not_load_keyring_while_publication_lock_is_held(self):
        self.operations.installed_version(self.config)
        queries = [call.args[0] for call in self.operations._run.call_args_list if call.args[0][0] == "rpm"]
        self.assertTrue(queries)
        self.assertTrue(all("--nosignature" in command for command in queries))

    def test_packaged_templates_match_reviewed_files_and_host_only_errors_are_visible(self):
        import json
        from nvidia_vbios.lifecycle import hook_templates
        from importlib.resources import files
        resource = json.loads(files("nvidia_vbios.lifecycle").joinpath("hook_templates.json").read_text())
        templates = hook_templates()
        self.assertEqual(len(templates), 6)
        for entry in resource["templates"]:
            self.assertEqual(templates[entry["destination"]]["data"], (REPO / "packaging" / entry["source"]).read_bytes())
        action = templates["/etc/dnf/libdnf5-plugins/actions.d/nvidia-vbios.actions"]["data"].decode()
        fields = next(line for line in action.splitlines() if not line.startswith("#")).split(":", 4)
        self.assertEqual(fields[3].split(), ["enabled=host-only", "raise_error=1"])
        self.assertEqual(fields[4], "/usr/libexec/nvidia-vbios lifecycle post-transaction --defer")
        dnf4_action = templates["/etc/dnf/plugins/post-transaction-actions.d/nvidia-vbios.action"]["data"].decode()
        dnf4_line = next(line for line in dnf4_action.splitlines() if not line.startswith("#"))
        self.assertEqual(dnf4_line, "*:any:/usr/libexec/nvidia-vbios lifecycle post-transaction --defer")

    def test_path_watches_only_queue_and_profile_not_its_own_rpm_activity(self):
        from nvidia_vbios.lifecycle import hook_templates
        target = "/usr/lib/systemd/system/nvidia-vbios-reconcile.path"
        text = hook_templates()[target]["data"].decode()
        watched = [line.split("=", 1)[1] for line in text.splitlines() if line.startswith("PathChanged=")]
        self.assertEqual(watched, ["/var/lib/nvidia-vbios/lifecycle/pending", "/etc/nvidia-vbios/lifecycle.json"])
        self.assertNotIn("/usr/lib/sysimage/rpm", text)
        self.assertNotIn("RPM", next(line for line in text.splitlines() if line.startswith("Description=")))
        self.assertEqual(text.encode(), (REPO / "packaging/systemd/nvidia-vbios-reconcile.path").read_bytes())

    def test_reconcile_service_can_update_the_enrollment_in_every_unit_copy(self):
        from nvidia_vbios.lifecycle import hook_templates
        from nvidia_vbios.lifecycle.platform import ARCH_PLATFORM, DEBIAN_PLATFORM, FEDORA_PLATFORM
        from nvidia_vbios.lifecycle.portable_hooks import SERVICE_TARGET, hook_templates_for
        copies = [(REPO / "packaging/systemd/nvidia-vbios-reconcile.service").read_text(),
                  hook_templates()["/usr/lib/systemd/system/nvidia-vbios-reconcile.service"]["data"].decode()]
        copies += [hook_templates_for(platform, {"backend": "grub"})[SERVICE_TARGET]["data"].decode()
                   for platform in (FEDORA_PLATFORM, DEBIAN_PLATFORM, ARCH_PLATFORM)]
        for text in copies:
            paths = next(line for line in text.splitlines() if line.startswith("ReadWritePaths=")).split("=", 1)[1].split()
            self.assertIn("/etc/nvidia-vbios", paths)
            self.assertIn("ProtectSystem=strict", text)

    def test_templates_load_from_a_zip_package_outside_the_checkout(self):
        import json
        import zipfile
        archive = self.root / "package.zip"
        with zipfile.ZipFile(archive, "w") as zipped:
            for path in (REPO / "src/nvidia_vbios").rglob("*"):
                if path.is_file() and "__pycache__" not in path.parts:
                    zipped.write(path, path.relative_to(REPO / "src"))
        code = ("import sys,json; sys.path.insert(0,sys.argv[1]); "
                "from nvidia_vbios.lifecycle import hook_templates; "
                "print(json.dumps({name:record['data'].decode() for name,record in hook_templates().items()}))")
        result = subprocess.run([sys.executable, "-I", "-c", code, str(archive)], cwd=self.root,
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20, check=True)
        data = json.loads(result.stdout)
        self.assertEqual(len(data), 6)
        self.assertIn("enabled=host-only raise_error=1", data["/etc/dnf/libdnf5-plugins/actions.d/nvidia-vbios.actions"])

    def test_candidate_template_bytes_can_be_used_without_executing_candidate_code(self):
        from nvidia_vbios.lifecycle import hook_templates
        candidate = (REPO / "src/nvidia_vbios/lifecycle/hook_templates.json").read_bytes()
        with patch("nvidia_vbios.lifecycle.templates.files", side_effect=AssertionError("candidate bytes are already snapshotted")):
            templates = hook_templates(resource_bytes=candidate)
        self.assertEqual(len(templates), 6)

    def test_fedora_shared_akmods_directory_is_exception_only_for_fixed_lock(self):
        import types
        from nvidia_vbios.lifecycle.security import checked_path
        directory = self.root / "run/akmods"
        directory.mkdir(parents=True, exist_ok=True)
        directory.chmod(0o770)
        lock = directory / "akmods.lock"
        atomic_write(lock, b"", 0o644)
        group = types.SimpleNamespace(gr_gid=directory.stat().st_gid, gr_mem=[])
        with patch("nvidia_vbios.lifecycle.security.grp.getgrnam", return_value=group):
            with locked(lock, self.root, akmods=True):
                self.assertEqual(lock.stat().st_mode & 0o777, 0o644)
            with self.assertRaisesRegex(LifecycleError, "untrusted"):
                checked_path(directory, self.root)
            with self.assertRaisesRegex(LifecycleError, "fixed lock path"):
                with locked(directory / "source.c", self.root, akmods=True):
                    pass
        self.assertEqual(directory.stat().st_mode & 0o777, 0o770)

    def test_akmods_exception_rejects_untrusted_group_world_write_and_symlink_leaf(self):
        import types
        directory = self.root / "run/akmods"
        directory.mkdir(parents=True, exist_ok=True)
        directory.chmod(0o770)
        lock = directory / "akmods.lock"
        atomic_write(lock, b"", 0o644)
        group = types.SimpleNamespace(gr_gid=directory.stat().st_gid, gr_mem=["unrelated-user"])
        with patch("nvidia_vbios.lifecycle.security.grp.getgrnam", return_value=group):
            with self.assertRaisesRegex(LifecycleError, "untrusted shared group"):
                with locked(lock, self.root, akmods=True):
                    pass
        group.gr_mem = []
        with patch("nvidia_vbios.lifecycle.security.grp.getgrnam", return_value=group):
            directory.chmod(0o777)
            with self.assertRaisesRegex(LifecycleError, "untrusted akmods coordination"):
                with locked(lock, self.root, akmods=True):
                    pass
            directory.chmod(0o770)
            lock.unlink()
            lock.symlink_to(self.root / "usr/bin/nvidia-smi")
            with self.assertRaisesRegex(LifecycleError, "untrusted akmods lock"):
                with locked(lock, self.root, akmods=True):
                    pass

    def test_opened_lock_inode_is_checked_and_never_replaced_by_us(self):
        import os
        directory = self.root / "run/akmods"
        directory.mkdir(parents=True, exist_ok=True)
        lock = directory / "akmods.lock"
        atomic_write(lock, b"original", 0o644)
        original_open = os.open
        def raced(path, flags, mode=0o777, **kwargs):
            fd = original_open(path, flags, mode, **kwargs)
            if Path(path) == lock:
                lock.rename(directory / "external-old-inode")
                atomic_write(lock, b"external replacement", 0o644)
            return fd
        with patch("nvidia_vbios.lifecycle.security.os.open", side_effect=raced):
            with self.assertRaisesRegex(LifecycleError, "inode was replaced"):
                with locked(lock, self.root, akmods=True):
                    pass
        self.assertEqual(lock.read_bytes(), b"external replacement")
        self.assertEqual((directory / "external-old-inode").read_bytes(), b"original")

    def test_library_chain_and_smi_full_versions_must_agree(self):
        self.library("libcuda", "615.71.09")
        with self.assertRaisesRegex(LifecycleError, "mixed full versions"):
            self.operations.installed_version(self.config)
        self.library("libcuda", self.version)
        self.write_smi("615.71.09")
        with self.assertRaisesRegex(LifecycleError, "full matching version"):
            self.operations.installed_version(self.config)

    def test_partial_library_or_smi_version_is_not_inferred_from_kmd(self):
        self.library("libnvidia-ml", "615.78")
        with self.assertRaisesRegex(LifecycleError, "full versioned ELF"):
            self.operations.installed_version(self.config)
        self.library("libnvidia-ml", self.version)
        self.write_smi("615.78")
        with self.assertRaisesRegex(LifecycleError, "full matching version"):
            self.operations.installed_version(self.config)

    def test_mixed_rpm_manual_installation_is_not_reinterpreted_even_same_version(self):
        self.owned.add(str(self.root / "usr/bin/nvidia-smi"))
        with self.assertRaisesRegex(LifecycleError, "mixed RPM/manual"):
            self.operations.installed_version(self.config)
        self.owned.clear()
        self.packages = "nvidia-driver-libs 615.78.08\n"
        with self.assertRaisesRegex(LifecycleError, "mixed RPM/manual"):
            self.operations.installed_version(self.config)
        self.packages = ""
        self.owned.add(str(self.root / "usr/lib64/libnvidia-ml.so.1"))
        with self.assertRaisesRegex(LifecycleError, "RPM-owned"):
            self.operations.installed_version(self.config)

    def test_writable_library_parent_and_alias_escape_are_refused(self):
        directory = self.root / "usr/lib64"
        directory.chmod(0o777)
        with self.assertRaisesRegex(LifecycleError, "untrusted"):
            self.operations.installed_version(self.config)
        directory.chmod(0o755)
        alias = directory / "libcuda.so.1"
        alias.unlink()
        alias.symlink_to("../../../../../../outside.so.615.78.08")
        with self.assertRaisesRegex(LifecycleError, "escapes"):
            self.operations.installed_version(self.config)

    def test_non_elf_executable_and_library_are_refused(self):
        target, _ = self.library("libcuda", self.version)
        atomic_write(target, b"untrusted text pretending to be a library")
        with self.assertRaisesRegex(LifecycleError, "ELF"):
            self.operations.installed_version(self.config)
        self.library("libcuda", self.version)
        atomic_write(self.root / "usr/bin/nvidia-smi", b"#!/bin/sh\necho fake-version", 0o755)
        with self.assertRaisesRegex(LifecycleError, "executable ELF"):
            self.operations.installed_version(self.config)

    def test_explicit_rpm_provider_does_not_fall_back_to_manual(self):
        with self.assertRaisesRegex(LifecycleError, "explicit trusted manual provider"):
            self.operations.installed_version({"userspace": {"provider": "rpm"}})
        self.owned.add(str(self.root / "usr/bin/nvidia-smi"))
        self.packages = "nvidia-driver-libs 615.71.09\n"
        with self.assertRaisesRegex(LifecycleError, "mixed NVIDIA userspace RPM"):
            self.operations.installed_version({"userspace": {"provider": "rpm"}})

    def test_dracut_receives_temporary_config_include_and_force_driver(self):
        from nvidia_vbios.lifecycle.engine import ACTIVATION_PATH, FORCE_PATH
        self.operations._run = MagicMock()
        config, force = self.root / "activation.conf", self.root / "force.conf"
        image = self.root / "image.img"
        self.operations.initramfs(fixtures.NEW, image, [], activation_config=config, force_config=force)
        command = self.operations._run.call_args.args[0]
        self.assertEqual(command[command.index("--force-drivers") + 1], "nvidia")
        includes = [(str(command[index + 1]), command[index + 2])
                    for index, word in enumerate(command) if word == "--include"]
        self.assertEqual(includes, [(str(config), "/" + ACTIVATION_PATH), (str(force), "/" + FORCE_PATH)])
        self.assertFalse(any("NVreg_" in str(word) for word in command))

    def test_per_kernel_akmods_completes_outside_our_locks(self):
        worker = self.fixture.worker
        operations = self.fixture.ops
        original = operations.coordinate_akmods
        def coordinate(kernel, config):
            with locked(self.root / "run/akmods/akmods.lock", self.root):
                with locked(self.root / "usr/lib/sysimage/rpm/.rpm.lock", self.root, rpm=True):
                    original(kernel, config)
        operations.coordinate_akmods = coordinate
        self.assertEqual(worker.reconcile(fixtures.NEW)["state"], "ready")
        self.assertLess(operations.events.index("akmods:" + fixtures.NEW), operations.events.index("build"))

    def test_posttransaction_parent_lock_busy_does_not_start_or_wait_for_child_service(self):
        (self.root / "run/systemd/system").mkdir(parents=True)
        def busy(*args, **kwargs):
            raise LifecycleError("parent RPM transaction lock busy; retry later")
        with patch("nvidia_vbios.lifecycle.system.Path", side_effect=lambda value: self.root / str(value).lstrip("/")), \
             patch("nvidia_vbios.lifecycle.system.locked", side_effect=busy):
            with self.assertRaisesRegex(LifecycleError, "parent RPM"):
                self.operations.start_reconcile()
        self.operations._run.assert_not_called()

    def test_synchronous_start_accepts_driver_drift_and_prints_resume_command(self):
        import contextlib
        import io
        from nvidia_vbios.lifecycle.security import json_write
        (self.root / "run/systemd/system").mkdir(parents=True)
        status = {"state": "driver-drift", "marker": "VBIOS_DRIFT", "installed_driver": "615.78.08",
                  "built_driver": "615.71.09", "resume": "nvbios system post-install --source PATH"}
        json_write(self.root / f"var/lib/nvidia-vbios/lifecycle/status-{fixtures.NEW}.json", status)
        self.operations._run = MagicMock(return_value=subprocess.CompletedProcess([], 0, b"", b""))
        stderr = io.StringIO()
        with patch("nvidia_vbios.lifecycle.system.Path", side_effect=lambda value: self.root / str(value).lstrip("/")), \
             patch("nvidia_vbios.lifecycle.system.checked_path"), \
             patch("nvidia_vbios.lifecycle.__main__.installed_kernels", return_value=[fixtures.OLD, fixtures.NEW]), \
             contextlib.redirect_stderr(stderr):
            self.assertEqual(self.operations.start_reconcile(), status)
        self.assertIn("VBIOS_DRIFT: installed NVIDIA 615.78.08", stderr.getvalue())
        self.assertIn("nvbios system post-install --source PATH", stderr.getvalue())
        self.assertNotIn("boots the distribution driver", stderr.getvalue())
        self.assertIn("has no NVIDIA 615.78.08 kernel module", stderr.getvalue())
        self.operations._run.assert_called_once_with(["systemctl", "start", "nvidia-vbios-reconcile.service"], timeout=7200)
        json_write(self.root / f"var/lib/nvidia-vbios/lifecycle/status-{fixtures.NEW}.json", dict(status, boots_normal_driver=True))
        stderr = io.StringIO()
        with patch("nvidia_vbios.lifecycle.system.Path", side_effect=lambda value: self.root / str(value).lstrip("/")), \
             patch("nvidia_vbios.lifecycle.system.checked_path"), \
             patch("nvidia_vbios.lifecycle.__main__.installed_kernels", return_value=[fixtures.OLD, fixtures.NEW]), \
             contextlib.redirect_stderr(stderr):
            self.operations.start_reconcile()
        self.assertIn("the normal entry boots the distribution driver without the override", stderr.getvalue())

    def test_actual_akmods_unit_is_restarted_synchronously(self):
        (self.root / "run/systemd/system").mkdir(parents=True)
        (self.root / "usr/lib/systemd/system").mkdir(parents=True)
        (self.root / "usr/lib/systemd/system/akmods@.service").write_text("[Unit]\n")
        self.operations._run = MagicMock()
        with patch("nvidia_vbios.lifecycle.system.Path", side_effect=lambda value: self.root / str(value).lstrip("/")):
            self.operations.coordinate_akmods(fixtures.NEW, {})
        self.operations._run.assert_called_once_with(["systemctl", "restart", f"akmods@{fixtures.NEW}.service"], timeout=3600)



class ModuleSignatureEnforcementTests(unittest.TestCase):
    """Secure Boot with firmware-db keys only (sbctl, no shim/MOK): a MOK is needed only when the kernel enforces."""
    KERNEL = "7.2.14-arch1-1"

    def setUp(self):
        import tempfile
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.root.chmod(0o700)
        self.config_file = self.root / f"usr/lib/modules/{self.KERNEL}/build/.config"
        atomic_write(self.config_file, b"CONFIG_MODULE_SIG=y\n# CONFIG_MODULE_SIG_FORCE is not set\nCONFIG_SECURITY_LOCKDOWN_LSM=y\n")
        atomic_write(self.root / "sys/module/module/parameters/sig_enforce", b"N\n")
        atomic_write(self.root / "sys/kernel/security/lockdown", b"[none] integrity confidentiality\n")
        self.operations = SystemOperations.__new__(SystemOperations)
        self.operations.filesystem_root = self.root
        self.operations.log = None
        self.commands = []
        self.test_key = 0
        self.test_key_stdout = b"module.der is not enrolled\n"
        self.test_key_stderr = b""
        self.operations._run = MagicMock(side_effect=self.command)
        self.operations._text = lambda command: "SecureBoot enabled\n"

    def command(self, command, **kwargs):
        self.commands.append([str(value) for value in command])
        if command[:2] == ["mokutil", "--test-key"]:
            return subprocess.CompletedProcess(command, self.test_key, stdout=self.test_key_stdout, stderr=self.test_key_stderr)
        return subprocess.CompletedProcess(command, 0, stdout=b"", stderr=b"")

    def enforcement(self, options=""):
        from nvidia_vbios.lifecycle.system import module_signature_enforcement
        return module_signature_enforcement(self.KERNEL, options, self.root)

    def test_arch_defaults_do_not_enforce(self):
        self.assertIsNone(self.enforcement("root=UUID=reviewed rw module.sig_enforce=0 lockdown=none"))
        (self.root / "sys/module/module/parameters/sig_enforce").unlink()
        (self.root / "sys/kernel/security/lockdown").unlink()
        self.assertIsNone(self.enforcement())

    def test_config_options_or_running_kernel_enforce(self):
        original = self.config_file.read_bytes()
        for name in ("CONFIG_MODULE_SIG_FORCE", "CONFIG_LOCK_DOWN_IN_EFI_SECURE_BOOT",
                     "CONFIG_LOCK_DOWN_KERNEL_FORCE_INTEGRITY", "CONFIG_LOCK_DOWN_KERNEL_FORCE_CONFIDENTIALITY",
                     "CONFIG_EFI_SECURE_BOOT_LOCK_DOWN", "CONFIG_EFI_SECURE_BOOT_SIG_ENFORCE", "CONFIG_IMA_ARCH_POLICY"):
            with self.subTest(config=name):
                atomic_write(self.config_file, original + f"{name}=y\n".encode())
                self.assertIn(name, self.enforcement())
        atomic_write(self.config_file, original)
        for options in ("quiet module.sig_enforce=1", "module.sig_enforce=Y", "module.sig_enforce", "lockdown=integrity",
                        "lockdown=confidentiality"):
            with self.subTest(options=options):
                self.assertIn("boot options", self.enforcement(options))
        atomic_write(self.root / "sys/module/module/parameters/sig_enforce", b"Y\n")
        self.assertIn("running kernel enforces", self.enforcement())
        atomic_write(self.root / "sys/module/module/parameters/sig_enforce", b"N\n")
        atomic_write(self.root / "sys/kernel/security/lockdown", b"none [integrity] confidentiality\n")
        self.assertIn("locked down", self.enforcement())

    def test_missing_unreadable_or_unparseable_inputs_fail_closed(self):
        atomic_write(self.root / "sys/kernel/security/lockdown", b"garbage\n")
        self.assertIn("locked down", self.enforcement())
        atomic_write(self.root / "sys/kernel/security/lockdown", b"[none] integrity\n")
        atomic_write(self.config_file, b"# nothing here\n")
        self.assertIn("cannot parse", self.enforcement())
        self.config_file.unlink()
        self.assertIn("cannot read", self.enforcement())
        atomic_write(self.config_file, b"CONFIG_MODULE_SIG=y\n")
        self.config_file.chmod(0o666)  # untrusted
        self.assertIn("cannot read", self.enforcement())

    def test_without_a_key_modules_stay_unsigned_only_when_not_enforced(self):
        modules = [self.root / "nvidia.ko"]
        self.assertFalse(self.operations.sign(modules, self.KERNEL, {}))
        self.assertIsNone(self.operations._signing_paths(self.KERNEL, {}))
        self.assertEqual(self.commands, [])
        config = {"normal_boot": {"options": "root=UUID=reviewed rw module.sig_enforce=1"}}
        with self.assertRaisesRegex(LifecycleError, "Secure Boot enabled but enrolled signing key/certificate not configured "
                                                    r"\(the boot options contain module.sig_enforce=1"):
            self.operations.sign(modules, self.KERNEL, config)

    def test_a_configured_key_signs_and_needs_a_mok_only_when_enforced(self):
        from nvidia_vbios.lifecycle import system
        signing = {"signing": {"key": str(self.root / "keys/module.key"), "certificate": str(self.root / "keys/module.der")}}
        atomic_write(self.root / "keys/module.key", b"KEY", 0o600)
        atomic_write(self.root / "keys/module.der", b"CERT", 0o644)
        modules = [self.root / "nvidia.ko"]
        with patch.object(system, "checked_path", lambda path, *args, **kwargs: Path(path)):
            self.assertTrue(self.operations.sign(modules, self.KERNEL, signing))
            self.assertEqual([command[1] for command in self.commands], ["sha256"])  # sign-file, no mokutil --test-key
            self.commands.clear()
            atomic_write(self.config_file, b"CONFIG_MODULE_SIG=y\nCONFIG_LOCK_DOWN_IN_EFI_SECURE_BOOT=y\n")
            with self.assertRaisesRegex(LifecycleError, "not enrolled .*CONFIG_LOCK_DOWN_IN_EFI_SECURE_BOOT"):
                self.operations.sign(modules, self.KERNEL, signing)
            self.assertEqual(self.commands[0][:2], ["mokutil", "--test-key"])
            cert = str(self.root / "keys/module.der")
            keyring_warn = b"Failed to access kernel trusted keyring: Required key not available\n"
            # Ambiguous, error, fatal stderr (alone or mixed with keyring warning), multi-line, or unexpected exit codes must fail closed.
            for code, out, err, expected_detail in (
                (1, b"Failed to read MokListRT\n", b"", "Failed to read MokListRT"),
                (1, f"{cert} is not enrolled\n".encode(), b"", "is not enrolled"),
                (0, f"{cert} is not enrolled\n".encode(), b"", "is not enrolled"),
                (0, f"{cert} is not enrolled\n".encode(), keyring_warn, "is not enrolled"),
                (1, f"{cert} is not enrolled\n".encode(), keyring_warn, "is not enrolled"),
                (2, f"{cert} is already enrolled\n".encode(), b"", "is already enrolled"),
                (0, f"{cert} is already enrolled\n".encode(), b"EFI warning\n", "EFI warning"),
                (1, f"{cert} is already enrolled\n".encode(), keyring_warn + b"Failed to read MokListRT\n", "Failed to read MokListRT"),
                (1, f"{cert} is already enrolled\nextra line\n".encode(), b"", "is already enrolled"),
                (1, b"other.der is already enrolled\n", b"", "other.der"),
            ):
                with self.subTest(code=code, out=out, err=err):
                    self.test_key = code
                    self.test_key_stdout = out
                    self.test_key_stderr = err
                    self.commands.clear()
                    with self.assertRaisesRegex(LifecycleError, f"not enrolled .*CONFIG_LOCK_DOWN_IN_EFI_SECURE_BOOT.*{expected_detail}"):
                        self.operations.sign(modules, self.KERNEL, signing)
            # A misleading certificate path containing "is already enrolled" must still fail when not enrolled,
            # even when mokutil emits the non-fatal kernel keyring warning on stderr.
            tricky_cert = self.root / "keys/is already enrolled.der"
            atomic_write(tricky_cert, b"CERT", 0o644)
            tricky_signing = {"signing": {"key": str(self.root / "keys/module.key"), "certificate": str(tricky_cert)}}
            for err in (b"", keyring_warn):
                with self.subTest(tricky_err=err):
                    self.test_key = 0
                    self.test_key_stdout = f"{tricky_cert} is not enrolled\n".encode()
                    self.test_key_stderr = err
                    with self.assertRaisesRegex(LifecycleError, "not enrolled .*CONFIG_LOCK_DOWN_IN_EFI_SECURE_BOOT"):
                        self.operations.sign(modules, self.KERNEL, tricky_signing)
            # Both mokutil <= 0.7.2 (exit 1) and mokutil >= 0.7.3 (exit 0) succeed with exact "<cert> is already enrolled",
            # both with empty stderr and with the verified non-fatal kernel trusted keyring warning.
            for code in (1, 0):
                for err in (b"", keyring_warn):
                    with self.subTest(enrolled_code=code, err=err):
                        self.test_key = code
                        self.test_key_stdout = f"{cert} is already enrolled\n".encode()
                        self.test_key_stderr = err
                        self.commands.clear()
                        self.assertTrue(self.operations.sign(modules, self.KERNEL, signing))
                        self.assertEqual([command[1] for command in self.commands], ["--test-key", "sha256"])

    def test_depmod_uses_world_readable_umask(self):
        self.operations.depmod(self.KERNEL)
        self.operations._run.assert_called_once_with(["depmod", "-a", self.KERNEL], umask=0o022)

    def test_run_forwards_umask_to_popen_without_weakening_parent(self):
        import os
        from nvidia_vbios.lifecycle import system
        ops = SystemOperations.__new__(SystemOperations)
        ops.filesystem_root = self.root
        ops.log = None
        ops.command_path = lambda name: name
        probe = self.root / "depmod-index"
        previous = os.umask(0o077)
        try:
            with patch.object(system, "checked_path", lambda path, *args, **kwargs: Path(path)):
                ops._run([sys.executable, "-c", f"open({str(probe)!r}, 'wb').write(b'ok')"], umask=0o022)
            self.assertEqual(probe.stat().st_mode & 0o777, 0o644)
            sibling = self.root / "private-state"
            sibling.write_bytes(b"secret")
            self.assertEqual(sibling.stat().st_mode & 0o777, 0o600)
        finally:
            os.umask(previous)

    def test_reuse_regenerates_private_indexes_once_and_preserves_the_admin_directory(self):
        case = fixtures.LifecycleTests(methodName="runTest")
        case.setUp()
        self.addCleanup(case.doCleanups)
        directory = case.root / f"usr/lib/modules/{fixtures.NEW}"
        updates = directory / 'updates'
        updates.mkdir(mode=0o700)
        updates.chmod(0o700)
        result = case.worker.reconcile(fixtures.NEW)
        self.assertIn("not traversable", result["module_access_warnings"][0])
        indexes = [directory / name for name in ('modules.dep', 'modules.dep.bin', 'modules.alias.bin')]
        for path in indexes:
            atomic_write(path, b'old', 0o600)
        unrelated = directory / 'modules.order'
        atomic_write(unrelated, b'package', 0o600)

        def regenerate(kernel):
            self.assertEqual(kernel, fixtures.NEW)
            for path in indexes:
                atomic_write(path, b'new', 0o644)

        with patch.object(case.ops, 'depmod', side_effect=regenerate) as depmod:
            case.worker.reconcile(fixtures.NEW, dry_run=True)
            depmod.assert_not_called()
            reused = case.worker.reconcile(fixtures.NEW)
            self.assertEqual(reused['entry'], result['entry'])
            self.assertEqual(case.ops.builds, 1)
            self.assertTrue(all(path.stat().st_mode & 0o777 == 0o644 for path in indexes))
            self.assertEqual(unrelated.stat().st_mode & 0o777, 0o600)
            self.assertEqual(updates.stat().st_mode & 0o777, 0o700)
            self.assertIn("not traversable", case.status()['module_access_warnings'][0])
            updates.chmod(0o755)
            self.assertNotIn('module_access_warnings', case.worker.reconcile(fixtures.NEW))
            depmod.assert_called_once_with(fixtures.NEW)

    def test_reuse_rejects_untrusted_index_before_depmod(self):
        case = fixtures.LifecycleTests(methodName="runTest")
        case.setUp()
        self.addCleanup(case.doCleanups)
        ready = case.worker.reconcile(fixtures.NEW)
        path = case.root / f"usr/lib/modules/{fixtures.NEW}/modules.dep.bin"
        path.symlink_to(case.root / "etc/nvidia-vbios/lifecycle.json")
        with patch.object(case.ops, 'depmod') as depmod:
            with self.assertRaisesRegex(LifecycleError, 'untrusted'):
                case.worker.reconcile(fixtures.NEW)
            depmod.assert_not_called()
        self.assertEqual(case.ops.environment['saved_entry'], ready['entry'])

    def test_install_modules_sets_updates_parent_0755_under_umask_0077(self):
        import os
        import test_lifecycle as fixtures
        previous = os.umask(0o077)
        try:
            case = fixtures.LifecycleTests(methodName="runTest")
            case.setUp()
            self.addCleanup(case.doCleanups)
            updates_dir = case.root / f"usr/lib/modules/{fixtures.NEW}/updates"
            self.assertFalse(updates_dir.exists())
            case.worker.reconcile(fixtures.NEW)
            self.assertEqual(updates_dir.stat().st_mode & 0o777, 0o755)
            subdirs = [p for p in updates_dir.iterdir() if p.is_dir()]
            self.assertEqual(len(subdirs), 1)
            target_dir = subdirs[0]
            self.assertEqual(target_dir.stat().st_mode & 0o777, 0o755)
            for mod in target_dir.iterdir():
                self.assertEqual(mod.stat().st_mode & 0o777, 0o644)
            # Pre-existing updates/ directory permissions are preserved when mkdir hits FileExistsError.
            case2 = fixtures.LifecycleTests(methodName="runTest")
            case2.setUp()
            self.addCleanup(case2.doCleanups)
            existing_updates = case2.root / f"usr/lib/modules/{fixtures.NEW}/updates"
            existing_updates.mkdir(parents=True)
            existing_updates.chmod(0o750)
            case2.worker.reconcile(fixtures.NEW)
            self.assertEqual(existing_updates.stat().st_mode & 0o777, 0o750)
        finally:
            os.umask(previous)


class KernelToolchainAndPrerequisitesTests(unittest.TestCase):
    KERNEL = "6.14.4-2-cachyos"

    def setUp(self):
        import tempfile
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.root.chmod(0o700)
        self.build_dir = self.root / f"usr/lib/modules/{self.KERNEL}/build"
        self.build_dir.mkdir(parents=True)
        atomic_write(self.build_dir / "Makefile", b"all:\n", 0o644)
        self.source = self.root / "src/nvidia"
        self.source.mkdir(parents=True)
        self.log = self.root / "build.log"
        self.operations = SystemOperations.__new__(SystemOperations)
        self.operations.filesystem_root = self.root
        self.operations.log = None
        self.operations._run = MagicMock()

    def write_tools(self):
        atomic_write(self.root / "usr/bin/clang", b"\x7fELFclang", 0o755)
        atomic_write(self.root / "usr/bin/ld.lld", b"\x7fELFlld", 0o755)

    def test_build_without_config_or_with_gcc_config_runs_plain_make(self):
        self.operations.build(self.source, self.KERNEL, 4, self.log)
        self.operations._run.assert_called_once_with(
            ["make", "modules", "-j4", f"KERNEL_UNAME={self.KERNEL}"],
            cwd=self.source, log=self.log, timeout=3600)
        self.operations._run.reset_mock()
        atomic_write(self.build_dir / ".config", b"CONFIG_CC_IS_GCC=y\n")
        self.operations.build(self.source, self.KERNEL, 4, self.log)
        self.operations._run.assert_called_once_with(
            ["make", "modules", "-j4", f"KERNEL_UNAME={self.KERNEL}"],
            cwd=self.source, log=self.log, timeout=3600)

    def test_build_with_clang_lld_thinlto_passes_llvm_and_extra_env(self):
        self.write_tools()
        atomic_write(self.build_dir / ".config",
                     b"CONFIG_CC_IS_CLANG=y\nCONFIG_LD_IS_LLD=y\nCONFIG_LTO_CLANG_THIN=y\n")
        self.operations.build(self.source, self.KERNEL, 4, self.log)
        self.operations._run.assert_called_once_with(
            ["make", "modules", "-j4", f"KERNEL_UNAME={self.KERNEL}", "LLVM=1"],
            cwd=self.source, log=self.log, timeout=3600,
            extra_env={"CC": "clang", "KERNEL_CC": "clang", "LD": "ld.lld", "KERNEL_LD": "ld.lld"})

    def test_run_merges_and_validates_extra_env(self):
        from nvidia_vbios.lifecycle import system
        ops = SystemOperations.__new__(SystemOperations)
        ops.filesystem_root = self.root
        ops.log = None
        captured = {}

        class FakeProcess:
            pid = 12345
            returncode = 0

            def communicate(self, timeout=None):
                return (b"", b"")

        def fake_popen(arguments, **kwargs):
            captured["arguments"] = arguments
            captured["env"] = kwargs["env"]
            return FakeProcess()

        with patch.object(ops, "command_path", return_value="/usr/bin/make"), \
             patch.object(system, "checked_path"), \
             patch.object(system.subprocess, "Popen", side_effect=fake_popen):
            ops._run(["make", "modules", "-j4", "LLVM=1"],
                     extra_env={"CC": "clang", "KERNEL_CC": "clang", "LD": "ld.lld", "KERNEL_LD": "ld.lld"})
        self.assertEqual(captured["env"]["CC"], "clang")
        self.assertEqual(captured["env"]["KERNEL_CC"], "clang")
        self.assertEqual(captured["env"]["LD"], "ld.lld")
        self.assertEqual(captured["env"]["KERNEL_LD"], "ld.lld")
        self.assertEqual(captured["env"]["LC_ALL"], "C")

        with patch.object(ops, "command_path", return_value="/usr/bin/make"), \
             patch.object(system, "checked_path"):
            for bad_env in ({"bad_key": "1"}, {"CC": "clang\nevil"}, {"CC": "clang\0evil"}):
                with self.subTest(bad_env=bad_env), self.assertRaisesRegex(LifecycleError, "unsafe environment"):
                    ops._run(["make"], extra_env=bad_env)

    def test_missing_clang_or_lld_fails_closed_before_make(self):
        atomic_write(self.build_dir / ".config", b"CONFIG_CC_IS_CLANG=y\nCONFIG_LD_IS_LLD=y\n")
        with self.assertRaisesRegex(LifecycleError, "install the clang package"):
            self.operations.build(self.source, self.KERNEL, 4, self.log)
        self.operations._run.assert_not_called()

        atomic_write(self.root / "usr/bin/clang", b"\x7fELFclang", 0o755)
        with self.assertRaisesRegex(LifecycleError, "install the lld package"):
            self.operations.build(self.source, self.KERNEL, 4, self.log)
        self.operations._run.assert_not_called()

    def test_untrusted_config_or_toolchain_binary_fails_closed(self):
        self.write_tools()
        config = self.build_dir / ".config"
        atomic_write(config, b"CONFIG_CC_IS_CLANG=y\nCONFIG_LD_IS_LLD=y\n")
        config.chmod(0o666)
        with self.assertRaisesRegex(LifecycleError, "untrusted"):
            self.operations.build(self.source, self.KERNEL, 4, self.log)
        config.chmod(0o600)

        (self.root / "usr/bin/clang").chmod(0o666)
        with self.assertRaisesRegex(LifecycleError, "untrusted"):
            self.operations.build(self.source, self.KERNEL, 4, self.log)
        (self.root / "usr/bin/clang").chmod(0o755)

        (self.root / "usr/bin/ld.lld").chmod(0o666)
        with self.assertRaisesRegex(LifecycleError, "untrusted"):
            self.operations.build(self.source, self.KERNEL, 4, self.log)
        self.operations._run.assert_not_called()

    def test_missing_mokutil_in_prerequisites_includes_package_hint(self):
        from nvidia_vbios.lifecycle import system
        from nvidia_vbios.lifecycle.portable import BootOperations
        from nvidia_vbios.lifecycle.security import checked_path as real_checked_path

        for name in ("make", "modinfo", "depmod", "dracut", "lsinitrd", "grub2-editenv"):
            atomic_write(self.root / f"usr/bin/{name}", b"bin", 0o755)
        atomic_write(self.root / f"boot/vmlinuz-{self.KERNEL}", b"kernel", 0o644)
        atomic_write(self.root / f"boot/initramfs-{self.KERNEL}.img", b"initrd", 0o644)

        def map_root(value):
            path = Path(value)
            return path if path.is_relative_to(self.root) else self.root / str(path).lstrip("/")

        fake_commands = {name: str(self.root / f"usr/bin/{name}")
                         for name in ("make", "modinfo", "depmod", "dracut", "lsinitrd", "grub2-editenv", "mokutil")}
        sys_ops = SystemOperations.__new__(SystemOperations)
        sys_ops.log = None
        with patch.dict(system.COMMANDS, fake_commands), \
             patch.object(system, "Path", side_effect=map_root), \
             patch.object(system, "checked_path",
                          side_effect=lambda path, *args, **kwargs: real_checked_path(path, self.root)):
            with self.assertRaisesRegex(LifecycleError, r"missing trusted path:.*install the mokutil package"):
                sys_ops.prerequisites(self.KERNEL, {})

        base = SystemOperations.__new__(SystemOperations)
        base.filesystem_root = self.root
        base.log = None
        base._run = MagicMock()
        boot_ops = BootOperations(base, self.root, {"boot": {"backend": "grub", "initramfs": "mkinitcpio"}})
        with patch.object(base, "command_path", side_effect=lambda name: str(self.root / f"usr/bin/{name}")):
            with self.assertRaisesRegex(LifecycleError, r"missing trusted path:.*install the mokutil package"):
                boot_ops.prerequisites(self.KERNEL, {})


if __name__ == "__main__":
    unittest.main()
