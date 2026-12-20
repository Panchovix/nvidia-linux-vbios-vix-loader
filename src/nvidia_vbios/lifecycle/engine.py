"""Transactional Fedora per-kernel reconciliation; no module load/unload actions."""
from __future__ import annotations
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile
import time
from ..limits import REGISTRY_STRING_MAX_BYTES
from . import distribution_patches, vfe_layouts
from .boot import boot_file_matches
from .config import load_config, resume_command, select_source
from .security import (LifecycleError, LockBusy, atomic_write, checked_path, digest, hash_file, json_write, locked,
                       nvidia_activation, token, exchange_directory)

STATE = "/var/lib/nvidia-vbios/lifecycle"
CONFIG = "/etc/nvidia-vbios/lifecycle.json"
MODULES = ("nvidia.ko", "nvidia-modeset.ko", "nvidia-drm.ko", "nvidia-uvm.ko")
# Any build of the NVIDIA modules an image can early-load (Debian names them nvidia-current*).
NVIDIA_MODULE = r"nvidia(?:-current)?(?:-(?:modeset|drm|uvm|peermem))?\.ko(?:\.(?:xz|gz|zst))?"
BOOTABLE_IMAGES = ("clean", "matching")
ACTIVATION_PATH = "etc/modprobe.d/zz-vbios-override-test.conf"
FORCE_PATH = "etc/cmdline.d/20-force_drivers.conf"
FORCE_BYTES = b"rd.driver.pre=nvidia\n"
MODULE_STRING_MAX_BYTES = REGISTRY_STRING_MAX_BYTES
ACTIVATION_GENERATION = 4
# The installed runtime release (written by `install`); a new loader retries a failed build.
INSTALLED = "/var/lib/nvidia-vbios/bootstrap/installed.json"
# An automatic run does not repeat a failed build with the same inputs within this time.
BUILD_RETRY_SECONDS = 24 * 3600


# Free-space preflight (see Reconciler._space_needs): each filesystem that receives new boot files
# must hold their estimated size plus this margin before anything is built.
SPACE_MARGIN = 32 << 20
# The override image adds a roughly fixed amount to the normal initramfs (NVIDIA modules, GSP firmware,
# payloads): about 100-110 MiB compressed when the normal image has no NVIDIA driver (measured on Fedora).
OVERRIDE_ALLOWANCE = 160 << 20


def override_image_estimate(normal):
    """Estimated override image size from the normal initramfs size: normal + max(25 %, OVERRIDE_ALLOWANCE)."""
    return normal + max(normal // 4, OVERRIDE_ALLOWANCE)


def _filesystem(path):
    """(device, mount point, available bytes) of the filesystem that holds `path`, or would once it is created."""
    path = Path(path)
    while not path.exists() and path != path.parent:
        path = path.parent
    device = path.stat().st_dev
    mount = path
    while mount != mount.parent and mount.parent.stat().st_dev == device:
        mount = mount.parent
    stats = os.statvfs(path)
    return device, mount, stats.f_bavail * stats.f_frsize


def check_free_space(needs):
    """Refuse, before any build and without changing state, when a filesystem cannot take the new files.

    `needs` maps each new file (physical path) to its estimated size in bytes."""
    totals = {}
    for path, size in needs.items():
        device, mount, available = _filesystem(path)
        totals.setdefault(device, [mount, available, SPACE_MARGIN])[2] += size
    for mount, available, needed in totals.values():
        if needed > available:
            raise LifecycleError(f"not enough free space on {mount}: the new boot generation needs about "
                                 f"{-(-needed >> 20)} MiB there, {available >> 20} MiB available; free space on {mount} "
                                 "(for example remove unused kernels or old boot images) and retry")


class BuildBackoff(LifecycleError):
    """An automatic run skipped a build that already failed with the same inputs."""
    def __init__(self, kernel, memo):
        failed, retry = memo["finished"], memo["finished"] + BUILD_RETRY_SECONDS
        def shown(value):
            return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(value))
        super().__init__(
            f"build skipped: it failed at {shown(failed)} with the same kernel, driver, source, configuration and "
            f"loader ({memo.get('error')}); automatic runs try again after {shown(retry)}, after a kernel or "
            f"NVIDIA package update or on any change, and `nvbios system reconcile --kernel {kernel}` tries now")
        self.details = {"failed": failed, "retry_after": retry}


def regenerate_argv(raw, kernel, image=None):
    """The distribution command that rebuilds the normal initramfs of `kernel`; dracut writes `image` when given
    (its default name is Fedora's, not Debian's initrd.img-KERNEL)."""
    builder = raw.get("boot", {}).get("initramfs", "dracut")
    if builder == "initramfs-tools":
        return ["update-initramfs", "-u", "-k", kernel]
    if builder == "mkinitcpio":
        return ["mkinitcpio", "-P"]
    return ["dracut", "-f", image, kernel] if image else ["dracut", "-f", "--kver", kernel]


def regenerate_command(raw, kernel, image=None):
    return " ".join(regenerate_argv(raw, kernel, image))


def firmware_filename(device):
    """Compact request_firmware name; integrity always uses the full SHA256."""
    return f"{device['bdf']}-{device['sha256'][:16]}.bin"


def _validate_parameter_lengths(parameters):
    # The patched driver accepts bounded strings; leave room for sysfs newline
    # and NUL in a 4 KiB readback. Check decoded values, not kmod quoting.
    for name, value in parameters.items():
        size = len(value.encode("utf-8"))
        if size > MODULE_STRING_MAX_BYTES:
            raise LifecycleError(f"{name} is {size} bytes; driver registry string parameter limit is {MODULE_STRING_MAX_BYTES} bytes")


def activation(devices, version, current=None):
    """Preserve reviewed unrelated registry settings, replace all override scopes."""
    current = current or {}
    allowed = {"NVreg_RegistryDwords", "NVreg_RegistryDwordsPerDevice", "NVreg_RegistryBinaryFilePerDevice"}
    if not isinstance(current, dict) or set(current) - allowed:
        raise LifecycleError("unsupported preserved registry parameters")
    def parse(value, scoped=False):
        if not isinstance(value, str) or (value and not re.fullmatch(r"[A-Za-z0-9_=;:./,+-]+", value)):
            raise LifecycleError("registry parameters contain unsafe syntax")
        result, scope = {}, None
        for field in value.split(";"):
            if not field:
                continue
            if field.count("=") != 1:
                raise LifecycleError("malformed registry parameter")
            key, data = field.split("=", 1)
            if not key or not data:
                raise LifecycleError("empty registry key/value")
            if scoped and key == "pci":
                from .config import BDF
                if not BDF.fullmatch(data):
                    raise LifecycleError("preserved registry BDF must be canonical")
                scope = data
                result.setdefault(scope, {})
            elif scoped:
                if scope is None:
                    raise LifecycleError("registry key has no PCI scope")
                result[scope][key] = data
            else:
                result[key] = data
        return result
    global_keys = parse(current.get("NVreg_RegistryDwords", ""))
    dwords = parse(current.get("NVreg_RegistryDwordsPerDevice", ""), True)
    binary = parse(current.get("NVreg_RegistryBinaryFilePerDevice", ""), True)
    for key in ("RmLinuxVbiosOverride", "RmLinuxVbiosOverrideSize", "RmLinuxVbiosOverrideImage"):
        global_keys.pop(key, None)
        for scope in dwords.values():
            scope.pop(key, None)
        for scope in binary.values():
            scope.pop(key, None)
    global_keys["RmLinuxVbiosOverrideDisable"] = "0"
    for device in devices:
        bdf = device["bdf"]
        filename = firmware_filename(device)
        dwords.setdefault(bdf, {}).update(RmLinuxVbiosOverride="2", RmLinuxVbiosOverrideSize=str(device["size"]))
        binary.setdefault(bdf, {})["RmLinuxVbiosOverrideImage"] = f"{version}/vbios-override/{filename}"
    def serialize(scopes):
        return ";".join(part for bdf, values in scopes.items() if values
                        for part in ["pci=" + bdf, *[f"{key}={value}" for key, value in values.items()]])
    parameters = {"NVreg_RegistryDwords": ";".join(f"{key}={value}" for key, value in global_keys.items()),
                  "NVreg_RegistryDwordsPerDevice": serialize(dwords),
                  "NVreg_RegistryBinaryFilePerDevice": serialize(binary)}
    _validate_parameter_lengths(parameters)
    return [f"nvidia.{name}={value}" for name, value in parameters.items()]


def device_evidence(device):
    """runtime_tested is a legacy boot-only assertion for this payload/GPU.

    It never verifies requested field effects. Explicit evidence takes priority;
    missing assertions remain unverified and never gate structural enrollment.
    """
    evidence = device.get("evidence", {})
    return {"boot": evidence.get("boot", "verified" if device.get("runtime_tested") is True else "unverified"),
            "application": evidence.get("application", "unverified"), "fields": evidence.get("fields", {})}

def typed_parameters(devices, version, current=None):
    return {name.removeprefix("nvidia."): value for argument in activation(devices, version, current)
            for name, value in [argument.split("=", 1)]}


def modprobe_configuration(devices, version, current=None):
    parameters = typed_parameters(devices, version, current)
    # Values have already passed the strict registry grammar. Quoting is kmod
    # syntax, not shell syntax; typed strings/size/mode are preserved exactly.
    return ("# NVIDIA VBIOS override: included only in the separate initramfs.\n"
            "options nvidia " + " ".join(f'{name}="{value}"' for name, value in parameters.items()) + "\n").encode()


def parse_bls(data: bytes, kernel: str | None = None, *, supplemental_initrd=("$tuned_initrd",),
              option_variables=("tuned_params", "kernelopts")):
    try:
        text = data.decode()
        if any(character in text for character in ("\x00", "\r")):
            raise LifecycleError("BLS contains invalid control bytes")
        lines = text.splitlines()
    except UnicodeError as exc:
        raise LifecycleError("BLS entry is not UTF-8") from exc
    values = {}
    for line in lines:
        parts = line.split(None, 1)
        if not parts or parts[0].startswith("#"):
            continue
        if parts[0] in ("title", "version", "linux", "initrd", "options"):
            if len(parts) != 2 or parts[0] in values:
                raise LifecycleError("unsupported duplicate/empty BLS fields")
            values[parts[0]] = parts[1]
    if not all(name in values for name in ("title", "linux", "initrd", "options")):
        raise LifecycleError("incomplete Fedora BLS entry")
    if kernel is None:
        kernel = values["linux"].removeprefix("/vmlinuz-")
    token(kernel)
    primary = f"/initramfs-{kernel}.img"
    images = values["initrd"].split()
    if values["linux"] != f"/vmlinuz-{kernel}" or images.count(primary) != 1:
        raise LifecycleError("expected one conventional Fedora primary kernel/initrd; UKI needs an adapter")
    for image in images:
        if image == primary:
            continue
        if image not in supplemental_initrd:
            raise LifecycleError("unreviewed supplemental initrd token")
        if image != "$tuned_initrd" and (not re.fullmatch(r"/[A-Za-z0-9_./+-]+", image) or ".." in Path(image).parts or "//" in image):
            raise LifecycleError("unsafe supplemental initrd token")
    options = values["options"]
    if nvidia_activation(options) or any(character in options for character in ("`", ";", "\x00", "\r", "\n")) or "$(" in options:
        raise LifecycleError("normal fallback contains NVIDIA activation or unsafe options")
    pattern = r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))"
    for variable in re.finditer(pattern, options):
        if (variable[1] or variable[2]) not in option_variables:
            raise LifecycleError("unreviewed BLS option variable")
    if "$" in re.sub(pattern, "", options):
        raise LifecycleError("invalid BLS option variable syntax")
    return kernel, values


def managed_bls(base: bytes, kernel: str, image: str, *, supplemental_initrd=("$tuned_initrd",),
                option_variables=("tuned_params", "kernelopts")):
    _, values = parse_bls(base, kernel, supplemental_initrd=supplemental_initrd, option_variables=option_variables)
    token(image, "managed initramfs filename")
    primary = f"/initramfs-{kernel}.img"
    values.update(title=values["title"] + " (VBIOS override)",
                  initrd=" ".join("/" + image if word == primary else word for word in values["initrd"].split()))
    # Preserve all normal options and supplemental tokens; activation is inside
    # the image. No NVreg options are appended to the kernel command line.
    return ("# Managed by nvidia-vbios lifecycle; normal entry retained.\n" + "\n".join(
        f"{line.split(None, 1)[0]} {values[line.split(None, 1)[0]]}"
        if line.split() and line.split(None, 1)[0] in values else line
        for line in base.decode().splitlines()) + "\n").encode()


# Fedora's grub2-mkconfig (10_linux update_bls_cmdline) rewrites the options line of every BLS
# file from /etc/default/grub and drops $tuned_params. 20-grub.install runs it on a kernel install
# whenever /etc/kernel/cmdline is older than /etc/default/grub, which every TuneD update touches.
# TuneD's kernel-install hook re-adds the variable only to <machine-id>-*.conf, never to vbios-*.
TUNED_PARAMS = ("$tuned_params", "${tuned_params}")


def tuned_params_repair(data: bytes) -> bytes | None:
    """`data` with $tuned_params appended again to its single options line, else None."""
    lines = data.split(b"\n")
    found = [index for index, line in enumerate(lines) if line.split(None, 1)[:1] == [b"options"]]
    if len(found) != 1 or any(name.encode() in lines[found[0]] for name in TUNED_PARAMS):
        return None
    lines[found[0]] = lines[found[0]].rstrip(b" \t") + b" $tuned_params"
    return b"\n".join(lines)


def follows_normal_options(data: bytes, base: bytes, kernel: str, image: str, **bls_options) -> bool:
    """A managed entry equal to managed_bls(base, kernel, image) except for an options line with
    the normal entry's words, $tuned_params aside: a command-line update applied to every BLS
    file (grub2-mkconfig after editing /etc/default/grub, grubby --update-kernel=ALL). `image`
    comes from the entry's own ID, so the initrd it boots stays the recorded one."""
    def words(line):
        return [word for word in re.split(r"[ \t]+", line.strip(" \t"))[1:] if word not in TUNED_PARAMS]
    if b"\r" in data or b"\x00" in data:
        return False
    try:
        actual = data.decode().split("\n")
        expected = managed_bls(base, kernel, image, **bls_options).decode().split("\n")
    except (LifecycleError, UnicodeError):
        return False
    if len(actual) != len(expected):
        return False
    for mine, theirs in zip(actual, expected):
        if mine == theirs:
            continue
        # The kernel splits its command line on spaces only; GRUB passes the line as typed.
        if (not re.fullmatch(r"options[ \t][\x20-\x7e\t]*", mine) or not theirs.startswith("options ")
                or words(mine) != words(theirs) or nvidia_activation(mine)):
            return False
    return True


class Reconciler:
    """Inject operations and root for tests; default operations never act on an alternate root.

    Operations implement installed_version, inspect_source, prepare_source,
    prerequisites, inventory, build, modinfo, sign, depmod, selected_module,
    initramfs, extract, grub_environment and set_default, and patch when the
    distribution's dkms.conf selects build fixes. None uses a shell.
    """
    def __new__(cls, root=Path("/"), operations=None, config_path=CONFIG):
        # Existing schema-1 Fedora profiles retain the original implementation.
        if cls is Reconciler:
            boundary = Path(root).absolute()
            path = boundary / str(config_path).lstrip("/")
            if path.exists():
                checked_path(path, boundary)
                try:
                    raw = json.loads(path.read_bytes())
                except (ValueError, OSError):
                    raw = {}
                if isinstance(raw, dict) and isinstance(raw.get("boot"), dict) and raw["boot"].get("backend") in ("grub", "systemd-boot", "uki"):
                    from .portable import PortableReconciler
                    return object.__new__(PortableReconciler)
        return object.__new__(cls)

    def __init__(self, root=Path("/"), operations=None, config_path=CONFIG):
        self.root = Path(root).absolute()
        if operations is None:
            if self.root != Path("/"):
                raise LifecycleError("synthetic root requires explicitly injected operations")
            from .system import SystemOperations
            operations = SystemOperations()
        self.ops = operations
        self.config_path = self.path(config_path)
        self.state = self.path(STATE)

    def path(self, value):
        return self.root / str(value).lstrip("/")

    def trusted(self, path, missing=False):
        return checked_path(path, self.root, missing=missing)

    def _json(self, path, default=None):
        if not path.exists():
            return {} if default is None else default
        self.trusted(path)
        try:
            return json.loads(path.read_text())
        except (ValueError, OSError) as exc:
            raise LifecycleError(f"invalid state {path}: {exc}") from exc

    def _effective_fleet(self, config):
        fleet = self._json(self.state / "fleet.json")
        if not fleet.get("last_ready") and config.raw.get("seed_previous_ready"):
            fleet = dict(fleet, last_ready=config.raw["seed_previous_ready"])
        return fleet

    def _bls_options(self, config):
        layout = config.raw.get("bls", {})
        return {"supplemental_initrd": layout.get("supplemental_initrd", ["$tuned_initrd"]),
                "option_variables": layout.get("option_variables", ["tuned_params", "kernelopts"])}

    def _managed_entry_matches(self, path, sha256, kernel, config=None, *, repair=False):
        """Recorded bytes of a trusted file, or a managed BLS entry whose options line Fedora rewrote.

        The exact TuneD repair restores the bytes this lifecycle published; only callers holding
        reconcile.lock pass `repair` to write them back. An options line that follows the normal
        entry stays as the user set it. The kernel and initramfs it boots keep exact records;
        anything else is still a change.
        """
        if hash_file(path) == sha256:
            return True
        prefix = f"vbios-{kernel}-"
        if (path.parent != self.path("/boot/loader/entries") or path.suffix != ".conf"
                or not path.name.startswith(prefix)):
            return False
        data = path.read_bytes()
        restored = tuned_params_repair(data)
        if restored is not None and digest(restored) == sha256:
            if repair:
                try:
                    atomic_write(path, restored, path.stat().st_mode & 0o777)
                    self.ops.restore_labels([path])
                except (LifecycleError, OSError):
                    pass  # the recorded bytes are proven; writing them back is only tidying
            return True
        image = f"initramfs-{kernel}-vbios-{path.stem.removeprefix(prefix)}.img"
        try:
            base = self._base_entry(kernel, config)
            return follows_normal_options(data, base.read_bytes(), kernel, image,
                                          **(self._bls_options(config) if config else {}))
        except (LifecycleError, OSError):
            return False

    def _normal_follows_ready(self, entry, fleet, config):
        """The normal entry is still the base of the READY entry, a Fedora options rewrite aside.

        Its fingerprint is refreshed at every commit. In between, grub2-mkconfig or grubby can
        rewrite its options line together with the READY entry's (see follows_normal_options).
        """
        last = fleet.get("last_ready") or {}
        kernel, name = last.get("kernel"), last.get("entry", "")
        managed = f"/boot/loader/entries/{name}.conf"
        sha256 = next((record["sha256"] for record in last.get("boot_files", []) if record["path"] == managed), None)
        if not kernel or not sha256 or not name.startswith(f"vbios-{kernel}-"):
            return False
        try:
            token(name, "last ready entry")
            path = self.path(managed)
            self.trusted(path)
            image = f"initramfs-{kernel}-vbios-{name.removeprefix(f'vbios-{kernel}-')}.img"
            return (self._managed_entry_matches(path, sha256, kernel, config)
                    and follows_normal_options(path.read_bytes(), entry.read_bytes(), kernel, image,
                                               **self._bls_options(config)))
        except (LifecycleError, OSError):
            return False

    def _fallback(self, config, fleet):
        fallback = fleet.get("normal_fallback", {"entry": config.fallback_entry,
                                                "sha256": config.raw["fallback_sha256"], "boot_files": config.raw["fallback_files"]})
        path = self.path(f"/boot/loader/entries/{token(fallback['entry'], 'entry')}.conf")
        self.trusted(path)
        last = fleet.get("last_ready")
        if last:
            # Stock akmods/dracut may legitimately rebuild the normal image
            # during a driver-only update. The separate immutable ready image
            # is the protected fallback once the lifecycle has a commit.
            for record in last["boot_files"]:
                protected = self.path(record["path"])
                self.trusted(protected)
                if not self._managed_entry_matches(protected, record["sha256"], last["kernel"], config):
                    raise LifecycleError("last ready boot artifact changed; cannot use it as fallback")
        elif hash_file(path) != fallback["sha256"]:
            raise LifecycleError("enrolled normal fallback BLS changed or missing")
        kernel, _ = parse_bls(path.read_bytes(), **self._bls_options(config))
        names = (f"/boot/vmlinuz-{kernel}", f"/boot/initramfs-{kernel}.img")
        if set(fallback.get("boot_files", {})) != set(names):
            raise LifecycleError("fallback does not record exact kernel/initramfs fingerprints")
        for name in names:
            self.trusted(self.path(name))
            if not last and hash_file(self.path(name)) != fallback["boot_files"][name]:
                raise LifecycleError("normal fallback kernel/initramfs bytes changed")
        return fallback

    def _check_option_variables(self, config, environment):
        variables = self._bls_options(config)["option_variables"]
        pattern = r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))"
        for name in variables:
            value = environment.get(name, "")
            if (not isinstance(value, str) or any(ord(character) < 32 or ord(character) > 126 for character in value)
                    or any(character in value for character in (";", "`", "\\")) or "$(" in value):
                raise LifecycleError(f"unsafe GRUB option variable {name}")
            if nvidia_activation(value):
                raise LifecycleError(f"GRUB option variable {name} contains foreign VBIOS activation")
            for match in re.finditer(pattern, value):
                if (match[1] or match[2]) not in variables:
                    raise LifecycleError(f"GRUB option variable {name} expands an unreviewed variable")
            if "$" in re.sub(pattern, "", value):
                raise LifecycleError(f"invalid GRUB option variable syntax in {name}")

    def _saved_normal_kernel(self, config, saved):
        """Kernel of the conventional normal entry `saved` on this installation, else None."""
        if not isinstance(saved, str):
            return None
        try:
            token(saved, "saved entry")
            path = self.path(f"/boot/loader/entries/{saved}.conf")
            self.trusted(path)
            kernel, _ = parse_bls(path.read_bytes(), **self._bls_options(config))
            return kernel if path == self._base_entry(kernel, config) else None
        except (LifecycleError, OSError):
            return None

    def _drift_normal(self, config, kernel):
        """The normal entry for `kernel`, only when its kernel and initramfs are present."""
        entry = self._base_entry(kernel, config)
        for name in (f"/boot/vmlinuz-{kernel}", f"/boot/initramfs-{kernel}.img"):
            if not self.trusted(self.path(name)).is_file():
                raise LifecycleError(f"normal boot file missing: {name}")
        return entry.stem

    @staticmethod
    def _managed_entries(fleet):
        return {entry for entry in (fleet.get("last_ready", {}).get("entry"),
                                    *(record.get("entry") for record in fleet.get("kernels", {}).values())) if entry}

    def _guard_drift(self, config, fleet):
        """Driver drift: a normal entry at least as new as the drift kernel is the safe default."""
        from .__main__ import kernel_key
        drift = fleet["drift"]
        environment = self.ops.grub_environment()
        if environment.get("next_entry") or environment.get("prev_saved_entry"):
            raise LifecycleError("another boot transition is pending; refusing to change boot selection")
        self._check_option_variables(config, environment)
        saved = environment.get("saved_entry")
        kernel = self._saved_normal_kernel(config, saved)
        if (saved and saved == drift.get("entry")) or (kernel and kernel_key(kernel) >= kernel_key(drift["kernel"])):
            return saved
        managed = self._managed_entries(fleet)
        if saved not in managed:
            raise LifecycleError("foreign or unrelated boot default preserved; explicit selection required")
        target = drift.get("entry")
        if not target:
            return saved
        if target not in managed and self._drift_normal(config, drift["kernel"]) != target:
            raise LifecycleError("driver-drift normal entry changed; explicit selection required")
        self.ops.set_default(target)
        if self.ops.grub_environment().get("saved_entry") != target:
            raise LifecycleError("could not select the driver-drift boot entry")
        return target

    def _guard_default(self, config, fleet, select=None):
        if fleet.get("drift"):
            return self._guard_drift(config, fleet)
        last = fleet.get("last_ready")
        if last:
            for record in last["boot_files"]:
                path = self.path(record["path"])
                self.trusted(path)
                if not self._managed_entry_matches(path, record["sha256"], last["kernel"], config, repair=True):
                    raise LifecycleError("last ready boot artifact changed; cannot use it as fallback")
            target = token(last["entry"], "last ready entry")
        else:
            target = self._fallback(config, fleet)["entry"]
        env = self.ops.grub_environment()
        if env.get("next_entry") or env.get("prev_saved_entry"):
            raise LifecycleError("another GRUB transition is pending; refusing to change boot selection")
        self._check_option_variables(config, env)
        saved = env.get("saved_entry")
        if saved == target:
            return target
        if select and self._saved_normal_kernel(config, saved) == select:
            # Only `reconcile --kernel K --select-default` (setup after disable, never
            # hooks): the conventional normal entry of K stays the previous default.
            return saved
        # Recognize an actual normal entry on this installation as an update
        # candidate. A different OS, legacy entry not explicitly seeded, older
        # managed entry, or deliberate same-kernel normal choice is preserved.
        candidate = self._saved_normal_kernel(config, saved)
        eligible = not last and saved == config.fallback_entry
        if last and candidate:
            from .__main__ import kernel_key
            queued = self._json(self.state / "pending" / (candidate + ".json"))
            eligible = kernel_key(candidate) > kernel_key(last["kernel"]) or (
                candidate == last["kernel"] and queued.get("action") == "add" and queued.get("kernel") == candidate)
        if not eligible:
            raise LifecycleError("foreign or unrelated GRUB default preserved; explicit selection required")
        self.ops.set_default(target)
        if self.ops.grub_environment().get("saved_entry") != target:
            raise LifecycleError("could not retain the last ready boot default")
        return target

    def _normal_entry_id(self, kernel, config):
        explicit = config.raw.get("bls", {}).get("entry_prefix")
        if explicit is not None:
            return token(explicit + kernel, "normal BLS entry")
        original = next(name.removeprefix("/boot/vmlinuz-") for name in config.raw["fallback_files"]
                        if name.startswith("/boot/vmlinuz-"))
        if not config.fallback_entry.endswith("-" + original):
            if kernel == original:
                return config.fallback_entry
            raise LifecycleError("nonstandard normal BLS ID requires an explicit reviewed entry_prefix")
        return config.fallback_entry[:-len(original)] + kernel

    def _base_entry(self, kernel, config=None):
        entries = self.path("/boot/loader/entries")
        self.trusted(entries)
        matches = []
        expected_id = self._normal_entry_id(kernel, config) if config else None
        for path in entries.glob("*.conf"):
            if path.name.startswith("vbios-") or (expected_id and path.stem != expected_id):
                continue
            self.trusted(path)
            try:
                parse_bls(path.read_bytes(), kernel, **(self._bls_options(config) if config else {}))
            except LifecycleError:
                continue
            matches.append(path)
        if len(matches) != 1:
            raise LifecycleError(f"expected exactly one conventional normal BLS entry for {kernel}")
        return matches[0]

    def guard_default(self):
        """Hook-time safeguard: no RPM queries/builds while the transaction is active."""
        self.trusted(self.state, missing=True)
        self.state.mkdir(mode=0o700, parents=True, exist_ok=True)
        with locked(self.state / "reconcile.lock", self.root):
            self.ops.set_log(self.state / "queue-commands.log")
            config = load_config(self.config_path, self.root)
            return self._guard_default(config, self._effective_fleet(config))

    def restore_normal_default(self):
        """Explicit disable/recovery action: restore only our owned saved default.

        No file removal, module action, foreign default, or one-time transition
        is touched. A changed normal recovery artifact fails before selection.
        """
        self.trusted(self.state, missing=True)
        with locked(self.state / "reconcile.lock", self.root):
            return self._restore_normal_default_locked()

    def _restore_normal_default_locked(self):
        """Caller MUST hold state/reconcile.lock across its whole disable action.

        Bootstrap uses this helper after disabling triggers/profile under the
        same lock. Reacquiring flock through a different descriptor would fail.
        """
        self.ops.set_log(self.state / "disable-commands.log")
        config = load_config(self.config_path, self.root, require_enabled=False)
        fleet = self._effective_fleet(config)
        normal = fleet.get("normal_fallback", {"entry": config.fallback_entry,
            "sha256": config.raw["fallback_sha256"], "boot_files": config.raw["fallback_files"]})
        environment = self.ops.grub_environment()
        self._check_option_variables(config, environment)
        if environment.get("next_entry") or environment.get("prev_saved_entry"):
            return {"state": "preserved", "reason": "pending GRUB transition", "entry": environment.get("saved_entry")}
        current = environment.get("saved_entry")
        if current == normal["entry"]:
            return {"state": "normal", "entry": current}
        if current != fleet.get("last_ready", {}).get("entry"):
            return {"state": "preserved", "reason": "foreign or unrelated GRUB default", "entry": current}
        entry = self.path(f"/boot/loader/entries/{token(normal['entry'], 'normal entry')}.conf")
        self.trusted(entry)
        if hash_file(entry) != normal["sha256"] and not self._normal_follows_ready(entry, fleet, config):
            raise LifecycleError("normal recovery BLS changed; disable selection requires review")
        kernel, _ = parse_bls(entry.read_bytes(), **self._bls_options(config))
        names = {f"/boot/vmlinuz-{kernel}", f"/boot/initramfs-{kernel}.img"}
        if set(normal["boot_files"]) != names:
            raise LifecycleError("normal recovery files do not match BLS")
        for name, sha in normal["boot_files"].items():
            self.trusted(self.path(name))
            if hash_file(self.path(name)) != sha:
                raise LifecycleError("normal recovery bytes changed; disable selection requires review")
        self.ops.set_default(normal["entry"])
        if self.ops.grub_environment().get("saved_entry") != normal["entry"]:
            raise LifecycleError("normal recovery boot selection did not persist")
        return {"state": "normal", "entry": normal["entry"]}

    def _boot_file_records(self, entry=None, fleet=None):
        fleet = self._json(self.state / "fleet.json") if fleet is None else fleet
        records = {}
        if entry:
            for item in fleet.get("boot_generations", {}).get(entry, {}).get("files", []):
                records[item["path"]] = item
        last = fleet.get("last_ready") or {}
        if not entry or last.get("entry") == entry:
            for item in last.get("boot_files", []):
                records.setdefault(item["path"], item)
        return records

    def _deployment_file_matches(self, path, record, boot_files):
        expected = record["after_sha256"]
        if hash_file(path) == expected:
            return True
        boot_record = boot_files.get(record["path"])
        return bool(boot_record and boot_record.get("sha256") == expected and boot_file_matches(path, boot_record))

    def ready_status(self, kernel):
        """Read-only installer gate for the current profile and actual artifacts."""
        kernel = token(kernel)
        plan = self.plan(kernel, require_enabled=False)
        status = self._json(self.state / f"status-{kernel}.json")
        if (status.get("state") != "ready" or status.get("driver") != plan["version"]
                or status.get("generation_sha256") != plan["generation_sha256"]
                or status.get("activation_config_sha256") != plan["activation_config_sha256"]
                or not status.get("deployment")):
            raise LifecycleError("current profile/kernel has not completed a verified lifecycle reconciliation")
        boot_files = self._boot_file_records(status.get("entry"))
        for record in status["deployment"]:
            path = self.path(record["path"])
            self.trusted(path)
            if not self._deployment_file_matches(path, record, boot_files):
                raise LifecycleError("ready deployment artifact changed")
        for name in status["module_metadata"]:
            expected = self.path(f"/usr/lib/modules/{kernel}/updates/vbios-override/{name}")
            self._check_module(expected, plan["version"], kernel, primary=name == "nvidia.ko")
            if Path(self.ops.selected_module(kernel, name.removesuffix(".ko"))).resolve() != expected.resolve():
                raise LifecycleError("ready deployment lost depmod selection")
        return status

    def plan(self, kernel, *, require_enabled=True):
        kernel = token(kernel)
        config = load_config(self.config_path, self.root, require_enabled=require_enabled)
        version = self.ops.installed_version(config.raw)
        source, inspection = select_source(config, version, self.ops.inspect_source, self.root)
        base = self._base_entry(kernel, config)
        self._fallback(config, self._effective_fleet(config))
        _, bls_values = parse_bls(base.read_bytes(), kernel, **self._bls_options(config))
        for name in bls_values["initrd"].split():
            if name.startswith("/") and name != f"/initramfs-{kernel}.img":
                self.trusted(self.path("/boot" + name))
        payloads = {}
        actual = self.ops.inventory()
        for device in config.devices:
            observed = actual.get(device["bdf"])
            if observed is None or any(observed.get(k) != device[k] for k in ("uuid", "vendor", "device")):
                raise LifecycleError(f"physical GPU UUID/BDF identity unavailable or changed at {device['bdf']}; no module load/reload attempted")
            path = self.path(device["payload_path"])
            self.trusted(path)
            data = path.read_bytes()
            if len(data) != device["size"] or digest(data) != device["sha256"]:
                raise LifecycleError(f"selected ROM bytes changed at {device['bdf']}")
            self.ops.validate_payload(data, device)
            payloads[device["bdf"]] = data
        self.ops.prerequisites(kernel, config.raw)
        activation_bytes = modprobe_configuration(config.devices, version, config.raw.get("parameters"))
        generation = digest((f"initramfs-activation-v{ACTIVATION_GENERATION}:" + kernel + version + config.fingerprint + hash_file(base)).encode())
        tag = generation[:20]
        return {"kernel": kernel, "version": version, "source": source,
                "source_inspection": inspection, "configuration_sha256": config.fingerprint,
                "entry": f"vbios-{kernel}-{tag}", "image": f"initramfs-{kernel}-vbios-{tag}.img",
                "base_entry": str(base), "base_sha256": hash_file(base),
                "generation_sha256": generation, "module_parameters": typed_parameters(config.devices, version, config.raw.get("parameters")),
                "activation_config_sha256": digest(activation_bytes), "activation_bytes": activation_bytes,
                "config": config, "payloads": payloads}

    def dry_run(self, kernel):
        plan = self.plan(kernel)
        return {key: value for key, value in plan.items() if key not in ("config", "payloads", "activation_bytes")}

    def _retained_generation(self, entry):
        """A profile can return to an earlier generation ID still kept by retention. Dracut output
        is not byte-reproducible, so that ID gets a new suffix instead of being rebuilt in place.
        Only intact history-registered generations qualify; unmanaged files still block."""
        from .retention import _history
        try:
            record = _history(self)["generations"].get(entry)
        except (LifecycleError, OSError, KeyError, TypeError, ValueError):
            return False
        return bool(record) and record["state"] != "removed" and all(
            self.path(name).is_file() and self._managed_entry_matches(self.path(name), sha256, record["kernel"])
            for name, sha256 in record["files"].items())

    def _publish_boot(self, plan, config, fleet, kernel, workspace, journal, targets):
        if fleet.get("last_ready", {}).get("entry") == plan["entry"] or self._retained_generation(plan["entry"]):
            nonce = digest(journal["id"].encode())[:12]
            plan["entry"] += "-" + nonce
            plan["image"] = plan["image"].removesuffix(".img") + "-" + nonce + ".img"
            # Rollback/recovery must own the actual newly allocated ID,
            # including failures after GRUB selection but before commit.
            journal["entry"] = plan["entry"]
            json_write(self.state / "transaction.json", journal)
        image = self.path("/boot/" + plan["image"])
        self.trusted(image, missing=True)
        fd, tempname = tempfile.mkstemp(prefix=".vbios-initramfs-", suffix=".img", dir=image.parent)
        os.close(fd)
        temporary = Path(tempname)
        try:
            activation_input = workspace / "activation.conf"
            force_input = workspace / "force-drivers.conf"
            atomic_write(activation_input, plan["activation_bytes"])
            atomic_write(force_input, FORCE_BYTES)
            self.ops.initramfs(kernel, temporary, list(targets), activation_config=activation_input, force_config=force_input)
            if self.ops.extract(temporary, ACTIVATION_PATH) != plan["activation_bytes"]:
                raise LifecycleError("initramfs lacks exact typed NVIDIA activation configuration")
            if self.ops.extract(temporary, FORCE_PATH) != FORCE_BYTES:
                raise LifecycleError("initramfs lacks exact NVIDIA force-driver marker")
            for target, data in targets.items():
                relative = str(target.relative_to(self.root))
                alternatives = [relative]
                if relative.startswith("usr/lib/"):
                    alternatives.append(relative.removeprefix("usr/"))
                if not any(self.ops.extract(temporary, name) == data for name in alternatives):
                    raise LifecycleError(f"initramfs lacks exact expected bytes: {target.name}")
            image_bytes = temporary.read_bytes()
            self._validate_existing(config, fleet, kernel, {image: image_bytes})
            self._stage_write(journal, image, image_bytes, mode=0o600, prepared_path=temporary)
        finally:
            temporary.unlink(missing_ok=True)
        entry_path = self.path(f"/boot/loader/entries/{plan['entry']}.conf")
        entry_data = managed_bls(Path(plan["base_entry"]).read_bytes(), kernel, plan["image"], **self._bls_options(config))
        self._validate_existing(config, fleet, kernel, {entry_path: entry_data})
        self._stage_write(journal, entry_path, entry_data)
        base = Path(plan["base_entry"])
        return {"paths": [image, entry_path],
                "normal_fallback": {"entry": base.stem, "sha256": plan["base_sha256"],
                    "boot_files": {name: hash_file(self.path(name)) for name in
                        (f"/boot/vmlinuz-{kernel}", f"/boot/initramfs-{kernel}.img")}},
                "boot_files": [{"path": "/" + str(p.relative_to(self.root)), "sha256": hash_file(p)}
                    for p in (entry_path, image, self.path(f"/boot/vmlinuz-{kernel}"))]}

    def _record_boot_publication(self, fleet, plan, publication, deployment):
        """Portable backends register generation-owned kernels and boot descriptors."""

    def _space_needs(self, plan):
        """New boot files and their estimated sizes for the free-space preflight (override_image_estimate)."""
        normal = self.path(f"/boot/initramfs-{plan['kernel']}.img")
        self.trusted(normal)
        return {self.path("/boot/" + plan["image"]): override_image_estimate(normal.stat().st_size)}

    def _check_module(self, path, version, kernel, primary=False, signed=False):
        self.trusted(path)
        details = self.ops.modinfo(path)
        if details.get("version") != version or details.get("vermagic", "").split()[:1] != [kernel]:
            raise LifecycleError(f"module version/vermagic mismatch: {path.name}")
        if primary and (details.get("vbios_override_per_gpu") != "1"
                        or details.get("vbios_override_param_bytes") != str(REGISTRY_STRING_MAX_BYTES)
                        or not details.get("srcversion")):
            raise LifecycleError("nvidia.ko is missing the per-GPU/string-capacity patch markers/srcversion")
        if signed and not details.get("signer"):
            raise LifecycleError("Secure Boot requires every installed module to be signed")
        return details

    def _stage_write(self, journal, target, data, mode=0o644, *, publish=True, prepared_path=None):
        self.trusted(target, missing=True)
        if prepared_path is not None:
            self.trusted(prepared_path)
            if (not publish or prepared_path == target or prepared_path.parent != target.parent
                    or not prepared_path.is_file() or hash_file(prepared_path) != digest(data)):
                raise LifecycleError("prepared publication must be the verified same-directory file")
        # Persist both before and expected-after hashes before publishing any bytes.
        before = target.read_bytes() if target.exists() else None
        backup = self.state / "transactions" / journal["id"] / "backups" / str(len(journal["files"]))
        if before is not None:
            atomic_write(backup, before, target.stat().st_mode & 0o777)
        record = {"path": "/" + str(target.relative_to(self.root)),
                  "before_sha256": digest(before) if before is not None else None,
                  "after_sha256": digest(data), "backup": str(backup) if before is not None else None,
                  "mode": target.stat().st_mode & 0o777 if before is not None else mode}
        journal["files"].append(record)
        json_write(self.state / "transaction.json", journal)
        if publish:
            if prepared_path is None:
                atomic_write(target, data, mode)
            else:
                # Dracut already produced and byte-verified this file in /boot.
                # Journal first, then publish that inode; do not allocate a second
                # complete initramfs on the same small boot filesystem.
                prepared_path.chmod(mode)
                with prepared_path.open("rb") as stream:
                    os.fsync(stream.fileno())
                os.replace(prepared_path, target)
                directory = os.open(target.parent, os.O_DIRECTORY)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)

    def _remove_module_stage(self, stage, journal):
        self.trusted(stage)
        allowed = {}
        for record in journal["files"]:
            path = self.path(record["path"])
            if path.suffix == ".ko":
                allowed.setdefault(path.name, set()).update((record["before_sha256"], record["after_sha256"]))
        for path in stage.iterdir():
            self.trusted(path)
            if not path.is_file() or hash_file(path) not in allowed.get(path.name, set()):
                raise LifecycleError("staging cleanup refuses externally changed module bytes")
        shutil.rmtree(stage)

    def _module_access(self, kernel, *, reuse=False):
        """Recover old depmod output under the publication locks. Never chmod existing directories."""
        directory = self.path(f"/usr/lib/modules/{token(kernel)}")
        updates = directory / "updates"
        warnings = []
        for parent in (updates, updates / "vbios-override"):
            self.trusted(parent)
            if not parent.stat().st_mode & stat.S_IXOTH:
                warnings.append(f"{parent} is not traversable by other users; review its permissions "
                                "before using modinfo without root (existing directory mode preserved)")
        # Only generated indexes, not modules.builtin, modules.order or other package files.
        names = ("modules.dep", "modules.dep.bin", "modules.alias", "modules.alias.bin",
                 "modules.symbols", "modules.symbols.bin", "modules.softdep", "modules.weakdep",
                 "modules.devname", "modules.builtin.bin", "modules.builtin.alias.bin")
        def private_indexes():
            found = []
            for name in names:
                path = directory / name
                if not path.exists() and not path.is_symlink():
                    continue
                self.trusted(path)
                info = path.stat()
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise LifecycleError(f"unexpected depmod index: {path}")
                if stat.S_IMODE(info.st_mode) == 0o600:
                    found.append(name)
            return found

        restricted = private_indexes()
        if reuse and restricted:
            # A READY from before the child umask fix can keep old 0600 indexes indefinitely.
            self.ops.depmod(kernel)
            restricted = private_indexes()
        if restricted:
            warnings.append(f"private depmod indexes for {kernel}: {', '.join(restricted)}; "
                            "check module discovery as an unprivileged user")
        return warnings

    def _install_modules(self, journal, targets):
        directory = next(iter(targets)).parent
        self.trusted(directory, missing=True)
        directory.parent.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        try:
            directory.parent.mkdir(mode=0o755, exist_ok=False)
        except FileExistsError:
            pass
        else:
            # Keep the newly created updates/ directory traversable for unprivileged modinfo under UMask=0077.
            directory.parent.chmod(0o755)
        existed = directory.exists()
        previous_members = sorted(path.name for path in directory.iterdir()) if existed else []
        if set(previous_members) - {path.name for path in targets}:
            raise LifecycleError("managed module directory contains unexpected files")
        stage = self.path("/usr/lib/modules/.vbios-modules-" + journal["id"])
        self.trusted(stage, missing=True)
        journal.setdefault("staging", []).append(str(stage))
        json_write(self.state / "transaction.json", journal)
        stage.mkdir(mode=0o700)
        record = {"path": "/" + str(directory.relative_to(self.root)), "stage": str(stage),
                  "existed": existed, "previous_members": previous_members,
                  "members": sorted(path.name for path in targets),
                  "mode": directory.stat().st_mode & 0o777 if existed else 0o755}
        for target, data in targets.items():
            self._stage_write(journal, target, data, publish=False)
            atomic_write(stage / target.name, data, 0o644)
        stage.chmod(0o755)
        # Only a complete snapshot may be rolled back as a complete directory.
        journal.setdefault("directories", []).append(record)
        json_write(self.state / "transaction.json", journal)
        exchange_directory(stage, directory)
        if stage.exists():
            # The exchanged old set is also preserved in per-file backups.
            self._remove_module_stage(stage, journal)

    def _validate_existing(self, config, fleet, kernel, targets):
        registered = {record["path"]: record["after_sha256"] for record in
                      fleet.get("kernels", {}).get(kernel, {}).get("deployment", [])}
        adopted = config.raw.get("adopt_existing", {})
        for path, data in targets.items():
            self.trusted(path, missing=True)
            if not path.exists():
                continue
            name = "/" + str(path.relative_to(self.root))
            observed = hash_file(path)
            if observed == digest(data):
                continue
            if observed not in (registered.get(name), adopted.get(name)):
                raise LifecycleError(f"existing deployment changed or is unmanaged; explicit adoption required: {path}")

    def _rollback(self, journal):
        token(journal["id"], "transaction id")
        token(journal["kernel"])
        token(journal["entry"], "managed entry")
        if journal.get("boot"):
            from .boot import entry_identity
            entry_identity(journal["previous_default"], journal["boot"]["backend"])
        else:
            token(journal["previous_default"], "previous default")
        for record in journal["files"]:
            target = self.path(record["path"])
            self.trusted(target, missing=True)
            observed = hash_file(target) if target.exists() else None
            if observed not in (record["before_sha256"], record["after_sha256"]):
                raise LifecycleError(f"rollback refuses externally changed file: {target}")
            if record["backup"]:
                backup = Path(record["backup"])
                if not backup.is_relative_to(self.state / "transactions" / journal["id"]):
                    raise LifecycleError("rollback backup outside transaction")
                self.trusted(backup)
                if hash_file(backup) != record["before_sha256"]:
                    raise LifecycleError("rollback backup hash mismatch")
        for directory in journal.get("directories", []):
            target = self.path(directory["path"])
            self.trusted(target, missing=True)
            if target.exists() and {path.name for path in target.iterdir()} not in (
                    set(directory["members"]), set(directory["previous_members"])):
                raise LifecycleError("module rollback refuses unexpected directory members")
        environment = self.ops.grub_environment()
        selected = environment.get("saved_entry")
        if selected == journal.get("entry"):
            self.ops.set_default(journal["previous_default"])
            # A boot-loader command can exit without persisting: then keep the new, complete entry and its
            # files rather than delete them under a default that still names it. The next reconcile retries.
            if self.ops.grub_environment().get("saved_entry") != journal["previous_default"]:
                raise LifecycleError("the previous boot default did not persist; the new entry stays the default")
        elif selected != journal["previous_default"]:
            raise LifecycleError("GRUB default changed externally during rollback")
        module_paths = set()
        for directory in journal.get("directories", []):
            target = self.path(directory["path"])
            self.trusted(target, missing=True)
            if target.exists():
                observed_members = {path.name for path in target.iterdir()}
                if observed_members not in (set(directory["members"]), set(directory["previous_members"])):
                    raise LifecycleError("module rollback refuses unexpected directory members")
            records = [record for record in journal["files"] if self.path(record["path"]).parent == target]
            module_paths.update(record["path"] for record in records)
            stage = self.path("/usr/lib/modules/.vbios-rollback-" + journal["id"])
            self.trusted(stage, missing=True)
            if stage.exists():
                raise LifecycleError("interrupted rollback staging directory requires review")
            already_before = (not target.exists() and not directory["existed"]) or (
                target.exists() and directory["existed"]
                and {path.name for path in target.iterdir()} == set(directory["previous_members"])
                and all((hash_file(self.path(record["path"])) if self.path(record["path"]).exists() else None)
                        == record["before_sha256"] for record in records))
            if already_before:
                pass
            elif directory["existed"]:
                stage.mkdir(mode=0o700)
                for record in records:
                    if record["backup"]:
                        atomic_write(stage / self.path(record["path"]).name, Path(record["backup"]).read_bytes(), record["mode"])
                stage.chmod(directory.get("mode", 0o755))
                exchange_directory(stage, target)
                if stage.exists():
                    self._remove_module_stage(stage, journal)
            elif target.exists():
                shutil.rmtree(target)
            staged = Path(directory["stage"])
            if staged.exists():
                self.trusted(staged)
                self._remove_module_stage(staged, journal)
        for record in reversed(journal["files"]):
            if record["path"] in module_paths:
                continue
            target = self.path(record["path"])
            if record["backup"]:
                atomic_write(target, Path(record["backup"]).read_bytes(), record["mode"])
            elif target.exists():
                target.unlink()
        for name in journal.get("staging", []):
            stage = Path(name)
            if stage != self.path("/usr/lib/modules/.vbios-modules-" + journal["id"]):
                raise LifecycleError("invalid module staging path in journal")
            if stage.exists():
                self.trusted(stage)
                self._remove_module_stage(stage, journal)
        self.ops.depmod(journal["kernel"])
        journal["phase"] = "rolled-back"
        json_write(self.state / "transaction.json", journal)

    def _prune_kernel_modules(self, kernel, deployment):
        """Hash-owned override modules of a removed kernel, then the directories this leaves empty.

        The kernel package removes its own tree but not updates/vbios-override. Nothing is
        deleted while the package still ships a vmlinuz there, or if any file in the directory
        is not a recorded module with the recorded bytes. Returns (done, warnings): until done,
        the caller keeps the kernel's record, the only proof of ownership for a later run or a
        reinstall of that kernel. Firmware payloads are per driver version and not touched here.
        """
        directory = self.path(f"/usr/lib/modules/{kernel}/updates/vbios-override")
        if self.path(f"/usr/lib/modules/{kernel}/vmlinuz").exists():
            return False, []
        if not directory.exists():
            return True, []
        self.trusted(directory)
        owned = {record["path"]: record["after_sha256"] for record in deployment
                 if record["path"].startswith(f"/usr/lib/modules/{kernel}/updates/vbios-override/")}
        members = sorted(directory.iterdir())
        for member in members:
            self.trusted(member)
            if not member.is_file() or owned.get("/" + str(member.relative_to(self.root))) != hash_file(member):
                return False, [f"{kernel}: override modules left in place, unowned or changed file {member.name}"]
        for member in members:
            member.unlink()
        for path in (directory, directory.parent, directory.parent.parent):
            try:
                path.rmdir()
            except OSError:
                break
        return True, []

    def _prune_removed_kernels(self):
        """Delete only hash-owned boot artifacts and modules whose kernel image was removed."""
        fleet = self._json(self.state / "fleet.json")
        environment = self.ops.grub_environment()
        protected = {environment.get(name) for name in ("saved_entry", "next_entry", "prev_saved_entry")}
        warnings = []
        changed = False
        for kernel, ready in list(fleet.get("kernels", {}).items()):
            token(kernel)
            if self.path(f"/boot/vmlinuz-{kernel}").exists() or kernel == os.uname().release or ready["entry"] in protected:
                continue
            boot_records = [record for record in ready["deployment"] if
                            record["path"].startswith(f"/boot/initramfs-{kernel}-vbios-") or
                            record["path"].startswith(f"/boot/loader/entries/vbios-{kernel}-")]
            try:
                for record in boot_records:
                    path = self.path(record["path"])
                    self.trusted(path, missing=True)
                    if path.exists() and not self._managed_entry_matches(path, record["after_sha256"], kernel):
                        raise LifecycleError("stale managed boot artifact changed externally")
                for record in boot_records:
                    self.path(record["path"]).unlink(missing_ok=True)
                done, problems = self._prune_kernel_modules(kernel, ready["deployment"])
                warnings.extend(problems)
                if done:
                    del fleet["kernels"][kernel]
                    changed = True
            except (LifecycleError, OSError) as exc:
                warnings.append(f"{kernel}: {exc}")
        if changed:
            json_write(self.state / "fleet.json", fleet)
        return warnings

    def _retain_boots(self, status, config):
        # Retention cannot invalidate an already committed READY deployment.
        from .retention import prune
        try:
            status["retention"] = prune(self, status, config.raw.get("retain_boot_generations", 3))
        except (LifecycleError, OSError, KeyError, TypeError, ValueError) as exc:
            status["retention"] = {"state": "deferred", "warnings": [str(exc)]}

    def _ready_artifacts_intact(self, status, kernel):
        """Validate a previous disk commit without depending on live GPU/userspace.

        ready_status() still validates the current profile and inventory. Keeping
        this record is not a claim that a failing new request is ready.
        """
        if (status.get("state") != "ready" or status.get("marker") != "VBIOS_READY"
                or status.get("kernel") != kernel or not status.get("deployment")):
            return False
        try:
            fleet = self._json(self.state / "fleet.json")
            if fleet.get("kernels", {}).get(kernel, {}).get("entry") != status.get("entry"):
                return False
            boot_files = self._boot_file_records(status.get("entry"), fleet)
            for record in status["deployment"]:
                path = self.path(record["path"])
                self.trusted(path)
                if not (self._deployment_file_matches(path, record, boot_files)
                        or self._managed_entry_matches(path, record["after_sha256"], kernel)):
                    return False
            for name in status.get("module_metadata", {}):
                expected = self.path(f"/usr/lib/modules/{kernel}/updates/vbios-override/{name}")
                if Path(self.ops.selected_module(kernel, name.removesuffix(".ko"))).resolve() != expected.resolve():
                    return False
            return bool(status.get("module_metadata"))
        except (LifecycleError, OSError, KeyError, TypeError, ValueError):
            return False

    def _image_modules_state(self, kernel, version, names, read):
        """What an image early-loads for `kernel`, from its full member list.

        clean: no NVIDIA module; matching: every one reports `version`;
        contains-override: our module; mismatched: another version or none.
        """
        pattern = re.compile(rf"(?:usr/)?lib/modules/{re.escape(kernel)}/(?:[^/]+/)*{NVIDIA_MODULE}")
        found = sorted({name for name in names if pattern.fullmatch(name)})
        if any("/updates/vbios-override/" in name for name in found):
            return "contains-override"
        with tempfile.TemporaryDirectory(prefix=".vbios-image-", dir=self.state) as work:
            for index, name in enumerate(found):
                data = read(name)
                if not data:
                    raise LifecycleError(f"cannot read {name} from the normal initramfs")
                module = Path(work) / f"{index}-{Path(name).name}"
                module.write_bytes(data)
                if self.ops.modinfo(module).get("version") != version:
                    return "mismatched"
        return "matching" if found else "clean"

    def _normal_image_state(self, config, kernel, version):
        """State of the normal initramfs (see _image_modules_state); unknown when it cannot be read."""
        try:
            image = self.path(f"/boot/initramfs-{kernel}.img")
            self.trusted(image)
            return self._image_modules_state(kernel, version, self.ops.initramfs_members(image),
                                             lambda name: self.ops.extract(image, name))
        except (LifecycleError, OSError, ValueError):
            return "unknown"

    def _recover_fallback_locked(self, config, kernel, error):
        """Portable backends may recover a removed OS kernel after clean rollback."""
        return None

    def _drift_version(self, config):
        """Installed userspace version when it differs from the last READY build, else None."""
        last = self._effective_fleet(config).get("last_ready")
        if not last:
            return None
        version = self.ops.installed_version(config.raw)
        return version if version != last["version"] else None

    def _park_despite(self, config, refusal):
        """A refused normal default (a deliberate user choice) still loads our old modules under drift."""
        try:
            return (not isinstance(refusal, LockBusy) and self._drift_version(config) is not None
                    and self._saved_normal_kernel(config, self.ops.grub_environment().get("saved_entry")) is not None)
        except (LifecycleError, OSError):
            return False

    def _stock_module(self, kernel, parked):
        """(path, version) of the nvidia.ko depmod selects for `kernel`; "missing" without one."""
        try:
            stock = str(self.ops.selected_module(kernel, "nvidia"))
        except LifecycleError:
            return "missing", None
        chosen = Path(stock).resolve()
        if any(chosen.is_relative_to(self.path(path).resolve()) for path in
               (f"/usr/lib/modules/{kernel}/updates/vbios-override", *(record["path"] for record in parked))):
            raise LifecycleError("depmod still selects the override modules")
        try:
            return stock, self.ops.modinfo(Path(stock)).get("version")
        except (LifecycleError, OSError, ValueError):
            return stock, None

    def _fail_safe_locked(self, config, kernel, version, error):
        """Installed driver no longer matches the built one and no usable source exists.

        Park our modules for every kernel with a normal entry, let depmod select
        the distribution's own, and make the newest normal entry whose module is
        the installed driver the default; without one the default stays.
        Idempotent. No journal: a rollback would restore the old modules. Caller
        holds reconcile.lock and the package locks.
        """
        raw = self._json(self.state / "fleet.json")
        fleet = self._effective_fleet(config)
        # The normal entry an earlier fail-safe selected is ours to move to a newer kernel.
        managed = self._managed_entries(fleet) | {(fleet.get("drift") or {}).get("entry")} - {None}
        normal = self._drift_normal(config, kernel)
        normals = {kernel: normal}
        for each in fleet.get("kernels", {}):
            try:
                normals.setdefault(each, self._drift_normal(config, each))
            except LifecycleError:
                continue  # removed kernel: no normal entry loads its modules
        image = self._normal_image_state(config, kernel, version)
        environment = self.ops.grub_environment()
        current = environment.get("saved_entry")
        drift = dict(fleet.get("drift") or {"kernel": kernel}, version=version)
        parked = list(drift.get("parked", []))
        # Any normal entry, the newest kernel's or one the user chose, loads these over the distribution's.
        for each in sorted(normals):
            relative = f"/usr/lib/modules/{each}/updates/vbios-override"
            directory = self.path(relative)
            self.trusted(directory, missing=True)
            if not directory.exists():
                continue
            expected = {Path(record["path"]).name: record["after_sha256"]
                        for record in fleet.get("kernels", {}).get(each, {}).get("deployment", [])
                        if record["path"].startswith(relative + "/")}
            members = list(directory.iterdir())
            for member in members:
                self.trusted(member)
            actual = {member.name: hash_file(member) for member in members if member.is_file()}
            # nvidia-installer (.run) moves every nvidia*.ko of the running kernel away,
            # ours included: park what is left of the deployment, refuse anything else.
            if len(actual) != len(members) or any(expected.get(name) != sha for name, sha in actual.items()):
                raise LifecycleError(f"override module directory of {each} differs from the committed deployment; not parked")
            if actual:
                # Outside {kernel}/: depmod also scans dot-directories inside it.
                destination = self.path(f"/usr/lib/modules/.vbios-parked-{each}-{time.time_ns()}")
                self.trusted(destination, missing=True)
                parked.append({"kernel": each, "path": "/" + str(destination.relative_to(self.root)), "files": actual})
                drift["parked"] = parked
                json_write(self.state / "fleet.json", dict(raw, drift=drift))
                os.rename(directory, destination)
                if each != kernel:
                    self.ops.depmod(each)
        self.ops.depmod(kernel)
        stock, stock_version = self._stock_module(kernel, parked)
        if image == "contains-override":
            # A normal image that early-loads our module mismatches userspace just the same: keep
            # the default and the modules parked so that a regenerated image takes the distribution's.
            json_write(self.state / "fleet.json", dict(raw, drift=dict(drift, parked=parked, kernel=kernel, entry=current)))
            raise LifecycleError(f"the normal initramfs of {kernel} embeds the override module, so every entry loads "
                                 f"the old driver; regenerate it with `{regenerate_command(config.raw, kernel)}`")
        # Without a normal entry that loads the installed driver the default stays: the old
        # READY image still loads a module, so post-install can read the GPU identity.
        # The image is checked too: it may early-load another NVIDIA build.
        from .__main__ import kernel_key
        choice = next(((each, entry) for each, entry in sorted(normals.items(), key=lambda item: kernel_key(item[0]), reverse=True)
                       if self._stock_module(each, parked)[1] == version
                       and self._normal_image_state(config, each, version) in BOOTABLE_IMAGES), None)
        if choice:
            drift.update(kernel=choice[0], entry=choice[1])
            if (current != choice[1] and current in managed
                    and not environment.get("next_entry") and not environment.get("prev_saved_entry")):
                self._check_option_variables(config, environment)
                self.ops.set_default(choice[1])
                current = self.ops.grub_environment().get("saved_entry")
                if current != choice[1]:
                    raise LifecycleError("could not select the normal boot entry")
        elif current in managed:
            drift.update(kernel=self._saved_normal_kernel(config, current) or kernel, entry=current)
        drift["parked"] = parked
        json_write(self.state / "fleet.json", dict(raw, drift=drift))
        # Report what the default loads: a user-chosen normal entry may be another kernel's.
        shown = self._saved_normal_kernel(config, current)
        shown_image = image
        if shown and shown != kernel:
            stock, stock_version = self._stock_module(shown, parked)
            shown_image = self._normal_image_state(config, shown, version)
        return {"state": "driver-drift", "marker": "VBIOS_DRIFT", "kernel": kernel,
                "installed_driver": version, "built_driver": fleet["last_ready"]["version"],
                "entry": current, "parked": [record["path"] for record in parked], "stock_module": stock,
                "stock_module_version": stock_version,
                # akmods/DKMS may have failed, or a .run was installed without kernel modules.
                "boots_normal_driver": shown is not None and stock_version == version and shown_image in BOOTABLE_IMAGES,
                "normal_image": image, "error": str(error), "resume": resume_command(config.raw),
                "finished": time.time()}

    def _build_inputs(self, plan, planned):
        """What a module build depends on: kernel, driver, source, configuration, DKMS preparation, loader."""
        try:
            release = self._json(self.path(INSTALLED)).get("release")
        except (LifecycleError, AttributeError):
            release = None
        return {"kernel": plan["kernel"], "driver": plan["version"],
                "source_tree_sha256": plan["source"].get("tree_sha256"),
                "configuration_sha256": plan["configuration_sha256"], "generation_sha256": plan["generation_sha256"],
                "preparation_sha256": planned["record"]["preparation_sha256"] if planned else None,
                "release": release}

    def _failed_build(self, kernel, inputs):
        """The remembered failure of exactly this build while an automatic retry still waits, else None."""
        try:
            memo = self._json(self.state / f"failed-build-{kernel}.json")
            if (memo.get("inputs") != inputs or
                    not memo["finished"] <= time.time() < memo["finished"] + BUILD_RETRY_SECONDS):
                return None
            # A package transaction or kernel event queued since that build started may have fixed it.
            pending = self.state / "pending"
            self.trusted(pending, missing=True)
            if pending.is_dir() and any(event.stat().st_mtime > memo["started"] for event in pending.glob("*.json")):
                return None
            return memo
        except (LifecycleError, OSError, AttributeError, KeyError, TypeError):
            return None  # an unreadable memo never stops a build

    def _remove_parked(self, drift):
        """After a new READY commit, delete parked modules that are still byte-identical."""
        warnings = []
        for record in drift.get("parked", []):
            try:
                path = self.path(record["path"])
                if path.parent != self.path("/usr/lib/modules") or not path.name.startswith(".vbios-parked-"):
                    raise LifecycleError("invalid parked module path")
                if not path.exists():
                    continue
                self.trusted(path)
                members = list(path.iterdir())
                for member in members:
                    self.trusted(member)
                if {member.name: hash_file(member) for member in members if member.is_file()} != record["files"] \
                        or len(members) != len(record["files"]):
                    raise LifecycleError("parked modules changed; left in place")
                shutil.rmtree(path)
            except (LifecycleError, OSError, KeyError, TypeError) as exc:
                warnings.append(f"{record.get('path') if isinstance(record, dict) else record}: {exc}")
        return warnings

    def reconcile(self, kernel, *, dry_run=False, select_default=False, automatic=False):
        # Every run that is not a dry run brings the runtime VFE layout store up to date as soon as it holds
        # reconcile.lock (it never fails; uninstall holds the lock too), so an enrolled host gets it on its next
        # timer run; what it changed or warned joins the result.
        # `automatic` (the service of the timer, the path unit and the package hooks) skips a build that
        # already failed with the same inputs; explicit commands always build.
        if dry_run:
            return self._reconcile(kernel, dry_run=True, select_default=select_default)
        layouts = {}
        result = self._reconcile(kernel, select_default=select_default, layouts=layouts, automatic=automatic)
        if any(layouts.values()) and isinstance(result, dict):
            result = dict(result, vfe_layouts=layouts)
        return result

    def _reconcile(self, kernel, *, dry_run=False, select_default=False, layouts=None, automatic=False):
        if dry_run:
            result = self.dry_run(kernel)
            planned = distribution_patches.plan(self.root, result["version"], token(kernel))
            if planned is not None:
                result["distribution_patches"] = distribution_patches.preview(planned)
            return result
        kernel = token(kernel)
        select = kernel if select_default else None
        self.trusted(self.state, missing=True)
        self.state.mkdir(mode=0o700, parents=True, exist_ok=True)
        status_path = self.state / f"status-{kernel}.json"
        journal = None
        rollback_error = None
        prepared = None
        distribution = None
        existing = {}
        attempt_path = self.state / f"attempt-{kernel}.json"
        failed_build_path = self.state / f"failed-build-{kernel}.json"
        building = None  # inputs and start of the build below while it runs, remembered if it fails
        owns_lock = False
        package_locks = False
        default_guarded = False
        profile_disabled = False
        with ExitStack() as locks:
            try:
                locks.enter_context(locked(self.state / "reconcile.lock", self.root))
                owns_lock = True
                if layouts is not None:
                    layouts.update(vfe_layouts.sync(self.root))
                self.ops.set_log(self.state / f"commands-{kernel}.log")
                previous_status = self._json(status_path)
                if not isinstance(previous_status, dict):
                    raise LifecycleError("invalid prepared-status object")
                existing = previous_status
                config = load_config(self.config_path, self.root, require_enabled=False)
                if not config.raw["enabled"]:
                    profile_disabled = True
                    raise LifecycleError("lifecycle profile is disabled; committed readiness preserved")
                fleet = self._effective_fleet(config)
                old = self._json(self.state / "transaction.json")
                refused = None
                if old.get("phase") not in ("installing", "selecting", "rollback-failed"):
                    try:
                        self._guard_default(config, fleet, select)
                    except LifecycleError as problem:
                        if not self._park_despite(config, problem):
                            raise
                        refused = problem
                # A callback cannot wait for its own parent RPM transaction.
                # Probe and release first, before synchronous systemctl/akmods.
                if hasattr(self.ops, "publication_locks"):
                    self.ops.assert_transaction_idle(self.root)
                    self.ops.coordinate_stock_build(kernel, config.raw)
                    locks.enter_context(self.ops.publication_locks(self.root))
                else:
                    with locked(self.path("/usr/lib/sysimage/rpm/.rpm.lock"), self.root, rpm=True):
                        pass
                    self.ops.coordinate_akmods(kernel, config.raw)
                    locks.enter_context(locked(self.path("/run/akmods/akmods.lock"), self.root, akmods=True))
                    locks.enter_context(locked(self.path("/usr/lib/sysimage/rpm/.rpm.lock"), self.root, rpm=True))
                package_locks = True
                if refused:
                    raise refused  # the handler below parks our modules; the default stays
                if old.get("phase") in ("installing", "selecting", "rollback-failed"):
                    # fleet.json is the commit record. A crash after publishing it must
                    # retain the committed artifacts rather than roll them back.
                    committed = fleet.get("transaction_id") == old.get("id")
                    if committed:
                        for record in old["files"]:
                            if hash_file(self.path(record["path"])) != record["after_sha256"]:
                                raise LifecycleError("committed transaction artifact changed after interruption")
                        old["phase"] = "ready"
                        json_write(self.state / "transaction.json", old)
                    else:
                        try:
                            self._rollback(old)
                        except Exception as problem:
                            rollback_error = str(problem)  # no fail-safe below: the journal needs review
                            raise LifecycleError("the interrupted transaction could not be rolled back") from problem
                previous = self._guard_default(config, fleet, select)
                default_guarded = True
                # Save the prior committed boot pair before a same-kernel update
                # replaces its fleet slot. Failure only disables this optional cleanup.
                from .retention import remember
                try:
                    remember(self)
                except (LifecycleError, OSError, KeyError, TypeError, ValueError):
                    pass
                plan = self.plan(kernel)
                running = {"state": "running", "kernel": kernel, "started": time.time(),
                           "completion_marker": "VBIOS_READY", "failure_marker": "VBIOS_BLOCKED"}
                json_write(attempt_path, running)
                if existing.get("state") != "ready":
                    json_write(status_path, running)
                # The distribution's DKMS build fixes for this kernel (None without a dkms.conf). A new
                # selection, for example from a new package revision, rebuilds a READY kernel as DKMS would.
                planned = distribution_patches.plan(self.root, plan["version"], kernel)
                existing_boot_files = self._boot_file_records(existing.get("entry"), fleet)
                if (existing.get("state") == "ready" and existing.get("configuration_sha256") == plan["configuration_sha256"]
                        and existing.get("driver") == plan["version"]
                        and existing.get("generation_sha256") == plan["generation_sha256"]
                        and existing.get("activation_config_sha256") == plan["activation_config_sha256"]
                        and existing.get("base_sha256") == plan["base_sha256"]
                        and not distribution_patches.changed_selection(existing, planned)
                        and existing.get("deployment") and all(
                            self.path(record["path"]).is_file() and not self.path(record["path"]).is_symlink()
                            and self.trusted(self.path(record["path"]))
                            and self._deployment_file_matches(self.path(record["path"]), record, existing_boot_files)
                            for record in existing["deployment"])):
                    access_warnings = self._module_access(kernel, reuse=True)
                    if access_warnings:
                        existing["module_access_warnings"] = access_warnings
                    else:
                        existing.pop("module_access_warnings", None)
                    for name in existing["module_metadata"]:
                        expected = self.path(f"/usr/lib/modules/{kernel}/updates/vbios-override/{name}")
                        self._check_module(expected, plan["version"], kernel, primary=name == "nvidia.ko")
                        chosen = Path(self.ops.selected_module(kernel, name.removesuffix(".ko")))
                        if chosen.resolve() != self.path(f"/usr/lib/modules/{kernel}/updates/vbios-override/{name}").resolve():
                            raise LifecycleError("a later module installer changed depmod selection")
                    warnings = self._prune_removed_kernels()
                    if warnings:
                        existing["cleanup_warnings"] = warnings
                    self._retain_boots(existing, config)
                    json_write(status_path, existing)
                    json_write(attempt_path, {"state": "ready", "marker": "VBIOS_READY", "kernel": kernel,
                                              "entry": existing["entry"], "reused": True, "finished": time.time()})
                    failed_build_path.unlink(missing_ok=True)
                    return existing
                check_free_space(self._space_needs(plan))
                inputs = self._build_inputs(plan, planned)
                memo = self._failed_build(kernel, inputs) if automatic else None
                if memo:
                    raise BuildBackoff(kernel, memo)
                building = {"inputs": inputs, "started": time.time()}
                transaction_id = f"{kernel}-{time.time_ns()}"
                workspace = self.state / "transactions" / transaction_id
                workspace.mkdir(mode=0o700, parents=True)
                prepared = workspace / "source"
                source = self.path(plan["source"]["path"])
                # The distribution's DKMS build fixes go into the copy before the override patch. The record
                # fills in as they run, so that a failed attempt still shows them.
                distribution = json.loads(json.dumps(planned["record"])) if planned else None
                if planned and (planned["patches"] or planned.get("pre_build")):
                    def before_patch(tree):
                        distribution_patches.apply(
                            planned, tree, self.ops, guarded=list(plan["source_inspection"]["source_hashes"]),
                            log=workspace / "build.log", work=workspace / "distribution-patches", record=distribution)
                    manifest = self.ops.prepare_source(source, prepared, before_patch=before_patch)
                else:
                    manifest = self.ops.prepare_source(source, prepared)
                if (manifest.get("version") != plan["version"]
                        or manifest.get("module_metadata", {}).get("vbios_override_per_gpu") != "1"
                        or manifest.get("module_metadata", {}).get("vbios_override_param_bytes") != str(REGISTRY_STRING_MAX_BYTES)
                        or manifest.get("prepared_source") != str(prepared)
                        or manifest.get("prepared_modules") != str(prepared / "kernel-open")
                        or any(manifest.get("source_hashes", {}).get(name) != expected
                               for name, expected in plan["source_inspection"]["source_hashes"].items())):
                    raise LifecycleError("driver adapter did not produce the validated isolated source/hash/module manifest")
                if distribution is not None:
                    manifest = dict(manifest, distribution_patches=distribution)
                json_write(workspace / "source-manifest.json", manifest)
                self.ops.build(prepared, kernel, config.raw.get("jobs", 1), workspace / "build.log")
                built = prepared / "kernel-open"
                names = list(MODULES)
                if (built / "nvidia-peermem.ko").exists():
                    names.append("nvidia-peermem.ko")
                secure = self.ops.sign([built / name for name in names], kernel, config.raw)
                modules, metadata = {}, {}
                for name in names:
                    path = built / name
                    metadata[name] = self._check_module(path, plan["version"], kernel, name == "nvidia.ko", secure)
                    modules[name] = path.read_bytes()
                building = None
                # These inputs build: a remembered failure for this kernel no longer applies, even if a later
                # step (publication, initramfs, boot entry) fails and the next automatic run retries.
                failed_build_path.unlink(missing_ok=True)
                # Recheck source, package version, identities and ROM/config bytes after the long build.
                final_plan = self.plan(kernel)
                if any(final_plan[key] != plan[key] for key in ("configuration_sha256", "version", "source_inspection", "base_sha256")):
                    raise LifecycleError("enrollment/source/packages/BLS changed during build")
                final_preparation = distribution_patches.plan(self.root, plan["version"], kernel)
                if distribution_patches.changed_selection({"distribution_patches": distribution}, final_preparation):
                    raise LifecycleError("DKMS source preparation inputs changed during build")
                targets = {self.path(f"/usr/lib/modules/{kernel}/updates/vbios-override/{name}"): data
                           for name, data in modules.items()}
                for device in config.devices:
                    target = self.path(f"/usr/lib/firmware/nvidia/{plan['version']}/vbios-override/{firmware_filename(device)}")
                    targets[target] = plan["payloads"][device["bdf"]]
                self._validate_existing(config, fleet, kernel, targets)
                journal = {"id": transaction_id, "phase": "installing", "kernel": kernel,
                           "entry": plan["entry"], "previous_default": previous, "files": []}
                if config.raw.get("boot"):
                    # Rollback may run before image publication, including for
                    # nested GRUB defaults that are menu selectors, not tokens.
                    journal["boot"] = config.raw["boot"]
                json_write(self.state / "transaction.json", journal)
                module_targets = {target: data for target, data in targets.items() if target.suffix == ".ko"}
                self._install_modules(journal, module_targets)
                for target, data in targets.items():
                    if target not in module_targets:
                        self._stage_write(journal, target, data)
                self.ops.depmod(kernel)
                access_warnings = self._module_access(kernel)
                for name in names:
                    chosen = self.ops.selected_module(kernel, name.removesuffix(".ko"))
                    if Path(chosen).resolve() != self.path(f"/usr/lib/modules/{kernel}/updates/vbios-override/{name}").resolve():
                        raise LifecycleError(f"depmod did not select managed {name}")
                boot_publication = self._publish_boot(plan, config, fleet, kernel, workspace, journal, targets)
                self.ops.restore_labels([*targets, *boot_publication["paths"]])
                # Byte-check everything at the commit boundary; no action can load a module.
                self._fallback(config, self._effective_fleet(config))
                for record in journal["files"]:
                    if hash_file(self.path(record["path"])) != record["after_sha256"]:
                        raise LifecycleError("staged deployment changed before boot selection")
                commit_plan = self.plan(kernel)
                if any(commit_plan[key] != plan[key] for key in ("configuration_sha256", "version", "source_inspection", "base_sha256", "generation_sha256")):
                    raise LifecycleError("enrollment/source/packages/boot inputs changed during image construction")
                environment = self.ops.grub_environment()
                self._check_option_variables(config, environment)
                if environment.get("saved_entry") != previous or environment.get("next_entry") or environment.get("prev_saved_entry"):
                    raise LifecycleError("GRUB selection changed during reconciliation")
                journal["phase"] = "selecting"
                json_write(self.state / "transaction.json", journal)
                self.ops.set_default(plan["entry"])
                if self.ops.grub_environment().get("saved_entry") != plan["entry"]:
                    raise LifecycleError("GRUB did not select the validated ready entry")
                known_kernels = fleet.get("kernels", {})
                deployment = [record for record in journal["files"] if not record.get("shared_boot")]
                known_kernels[kernel] = {"entry": plan["entry"], "driver": plan["version"], "deployment": deployment}
                fleet = dict(fleet, transaction_id=transaction_id, kernels=known_kernels,
                    normal_fallback=boot_publication["normal_fallback"],
                    last_ready={"entry": plan["entry"], "kernel": kernel, "version": plan["version"],
                                "boot_files": boot_publication["boot_files"]})
                drift = fleet.pop("drift", None)
                self._record_boot_publication(fleet, plan, boot_publication, deployment)
                json_write(self.state / "fleet.json", fleet)
                journal["phase"] = "ready"
                json_write(self.state / "transaction.json", journal)
                status = {"state": "ready", "marker": "VBIOS_READY", "kernel": kernel,
                          "driver": plan["version"], "entry": plan["entry"], "module_metadata": metadata,
                          "source_manifest": str(workspace / "source-manifest.json"), "finished": time.time(),
                          "runtime_tested": False, "boot_verification": "unverified", "application_verification": "unverified",
                          "enrollment_evidence": {device["bdf"]: device_evidence(device) for device in config.devices},
                          "activation_config_sha256": plan["activation_config_sha256"], "force_driver_sha256": boot_publication.get("force_driver_sha256", digest(FORCE_BYTES)),
                          "activation_generation": ACTIVATION_GENERATION, "module_parameters": plan["module_parameters"],
                          "generation_sha256": plan["generation_sha256"], "configuration_sha256": plan["configuration_sha256"], "base_sha256": plan["base_sha256"],
                          "deployment": deployment, "distribution_patches": distribution}
                if access_warnings:
                    status["module_access_warnings"] = access_warnings
                # Keep manifests and logs; discard the large expendable working copy.
                if config.raw.get("retain_build_tree") is not True:
                    try:
                        self.trusted(prepared)
                        shutil.rmtree(prepared)
                    except (LifecycleError, OSError) as problem:
                        status.setdefault("cleanup_warnings", []).append(str(problem))
                status.setdefault("cleanup_warnings", []).extend(self._prune_removed_kernels())
                if drift:
                    status["cleanup_warnings"].extend(self._remove_parked(drift))
                if not status["cleanup_warnings"]:
                    status.pop("cleanup_warnings")
                self._retain_boots(status, config)
                json_write(status_path, status)
                json_write(attempt_path, {"state": "ready", "marker": "VBIOS_READY", "kernel": kernel,
                                          "entry": status["entry"], "reused": False, "finished": time.time()})
                failed_build_path.unlink(missing_ok=True)
                return status
            except Exception as exc:
                if not owns_lock or profile_disabled:
                    # Another owner, or an explicitly disabled profile, keeps
                    # its committed status/recovery. Even writing
                    # "blocked" here would corrupt that owner's active result.
                    raise LifecycleError(str(exc)) from exc
                if journal and journal.get("phase") != "ready":
                    # A durable fleet commit takes precedence over a later status-write error.
                    committed = self._json(self.state / "fleet.json").get("transaction_id") == journal.get("id")
                    try:
                        if committed:
                            journal["phase"] = "ready"
                            json_write(self.state / "transaction.json", journal)
                        else:
                            self._rollback(journal)
                    except Exception as problem:
                        rollback_error = str(problem)
                        journal["phase"] = "rollback-failed"
                        json_write(self.state / "transaction.json", journal)
                if prepared is not None and prepared.exists() and config.raw.get("retain_build_tree") is not True:
                    # Keep build.log and the manifest; a retried failure must not pile up source copies.
                    try:
                        self.trusted(prepared)
                        shutil.rmtree(prepared)
                    except (LifecycleError, OSError):
                        pass
                if building is not None:
                    # Automatic runs skip this exact build for a while (see _failed_build).
                    try:
                        json_write(failed_build_path, dict(building, schema_version=1, error=str(exc),
                                                           finished=time.time()))
                    except (LifecycleError, OSError):
                        pass
                backoff = {"build_backoff": exc.details} if isinstance(exc, BuildBackoff) else {}
                fail_safe_error = None
                if package_locks and rollback_error is None and not isinstance(exc, LockBusy):
                    # Only after a clean rollback and with the package locks held.
                    try:
                        installed = self._drift_version(config)
                        if installed:
                            result = dict(self._fail_safe_locked(config, kernel, installed, exc), **backoff)
                            json_write(status_path, result)
                            json_write(attempt_path, result)
                            return result
                        result = self._recover_fallback_locked(config, kernel, exc) if default_guarded else None
                        if result is not None:
                            result = dict(result, **backoff)
                            json_write(status_path, result)
                            json_write(attempt_path, result)
                            return result
                    except Exception as problem:
                        fail_safe_error = str(problem)
                status = {"state": "blocked", "marker": "VBIOS_BLOCKED", "kernel": kernel,
                          "error": str(exc), "rollback_error": rollback_error, "finished": time.time(), **backoff}
                if fail_safe_error:
                    status["fail_safe_error"] = fail_safe_error
                if distribution is not None:
                    status["distribution_patches"] = distribution
                preserved = journal is None and self._ready_artifacts_intact(existing, kernel)
                json_write(attempt_path, dict(status, preserved_ready=preserved,
                                             previous_ready=existing.get("entry") if preserved else None))
                if not preserved:
                    json_write(status_path, status)
                raise LifecycleError(f"{exc}" + (f"; rollback requires review: {rollback_error}" if rollback_error else "")
                                     + (f"; fail-safe: {fail_safe_error}" if fail_safe_error else "")) from exc
