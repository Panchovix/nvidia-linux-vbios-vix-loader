# NVIDIA Linux VBIOS Vix Loader

English | [Español](README_es.md)

Loads a modified VBIOS for each NVIDIA GPU at boot on Linux, **in memory**: the card's flash chip is never
written. It patches the NVIDIA open kernel modules so the GSP firmware starts with your VBIOS image, builds
them in a separate boot entry, rebuilds them automatically after kernel updates, and keeps your normal boot
entry as a fallback.

Works with NVIDIA 615.x (R615) and 620.x drivers (tested on 620.70.06 and 620.85.02). It may stop working in a future driver if NVIDIA decides to
change or remove the override, so after every driver update run `nvbios system status` and check an edited value
(for example the power limits in `nvidia-smi -q -d POWER`).

**Driver 620.** 620.70.06 is supported from loader 0.1.5. Loader 0.1.4 refused its source, so a 620 install made
with it runs without the override (see [Kernel and driver updates](#kernel-and-driver-updates) for what boots then).

To get the override back, update the installed loader first. Pulling the clone is not enough, because the window keeps
using the installed copy until `install` replaces it. From the updated clone, follow
[Updating an existing loader installation](#updating-an-existing-loader-installation) with `disable` in place of
`pre-install`, which refuses while a normal entry is the default:

```sh
sudo nvbios system disable
sudo nvbios system install --repository "$PWD"
sudo nvbios system post-install --source /path/to/open-gpu-kernel-modules-620.70.06
```

Instead of the last command you can open the window, choose to download the source and press **Load**. Reboot when
it finishes. P2P builds still need a 620 P2P source tree, passed with `--p2p-preferred`.

Thanks to **@pantsoftime** ([overclock.net](https://www.overclock.net)), whose original `vbios_override` patch
this project is built on. Without it, none of this would have been possible.

To modify the VBIOS, use [NVIDIA VBIOS Vix Editor](https://github.com/Panchovix/nvidia-vbios-vix-editor).
This repository only loads it. On Windows, use
[NVIDIA Windows VBIOS Vix Loader](https://github.com/Panchovix/nvidia-windows-vbios-vix-loader).

This project is not affiliated with or endorsed by NVIDIA. NVIDIA and GeForce are trademarks of NVIDIA
Corporation.

> **Warning.** A modified VBIOS can raise power, clocks and voltages beyond the card's design limits. You can
> damage hardware. Keep a copy of your original ROM and use this at your own risk.

## Status

| Platform | State |
| --- | --- |
| Fedora 43 and 44, GRUB/BLS, dracut, DNF5, NVIDIA 615.x or 620.x (620.70.06, 620.85.02) open kernel modules installed with the `.run` installer | **Supported**: used on real hardware |
| RHEL family, Debian/Ubuntu, Arch/CachyOS/EndeavourOS, systemd-boot, UKI, Secure Boot (all with the `.run` driver) | **Experimental**: users report it working on Ubuntu, Kubuntu, Debian, CachyOS and Arch Linux; the maintainer only uses Fedora |
| NVIDIA drivers from a package manager (RPM Fusion, NVIDIA repos, apt, pacman), open kernel modules 615+ | **Experimental**: a user reports it working on Ubuntu 26.04 with apt, with the source registered by hand; the automatic download after a driver upgrade has synthetic tests only |
| NixOS with NVIDIA 615+ open kernel modules, through the [NixOS module](#nixos) instead of `nvbios system` | **Experimental**: evaluated and built in a container with nixos-unstable (620.73.04) and with NixOS 26.05 plus `mkDriver`; not yet booted on hardware |
| rpm-ostree, proprietary NVIDIA kernel modules, drivers older than 615 | Not supported |

After a package-manager driver upgrade the loader downloads the matching tag from github.com/NVIDIA/open-gpu-kernel-modules
once, compares it with the distribution's own copy of the source when it recognises the package layout, and rebuilds.
NVIDIA's repositories and Arch install the whole tree, which is compared whole. RPM Fusion and Ubuntu install only
kernel-open, so the tag's top-level Makefiles and `src/` are trusted on GitHub's TLS alone
(`cross_check: kernel-open-only` in `nvbios system status`).
Offline, with a P2P profile, or on any mismatch, it moves its modules aside and selects the newest normal entry whose
own NVIDIA module (from the distribution) was built for the new version, and whose boot image does not load another
NVIDIA build; it boots without the override. If there is none, the previous entry stays the default.
`nvbios system status` shows the post-install command.
`--no-auto-source` (on `prepare`) turns off the download.

Tested working on: RTX PRO 6000 Blackwell Max-Q, RTX PRO 6000 Blackwell Workstation Edition, GeForce RTX 5090,
5080, 5070 Ti, 5070, 5060 Ti and RTX 2000 Ada. It works on Turing, Ampere, Ada and Blackwell GPUs, desktops and
laptops alike (Ada laptop GPUs: see below).

Ada GSP firmware loads at most 512 KiB, counted from the payload's legacy image, so Ada payloads must be relocated
with Vix Editor:

- RTX 2000 Ada (tested): `nvbios normalize edited.rom gpu0.bin --representation ada-relocated-v1` (0.1.5 or newer).
- Other desktop and workstation Ada GPUs, with
  `--representation ada-relocated-v2` (0.1.6 or newer). It works offline on images of the RTX 4090, 4080 (SUPER),
  4070 Ti SUPER, 4070 (SUPER), 4060 Ti, 4060 and RTX 6000/5000/4500/4000 Ada; anything that does not verify is refused.
- Ada laptop GPUs (GeForce and RTX Ada), with `--representation ada-relocated-v2` (0.1.52 or newer): the
  tables above the limit go into the unused FWSEC_DBG firmware slot. Experimental: one RTX 4070 Laptop GPU has loaded
  such a payload through another override tool, and this loader has not loaded one yet.

Ampere GA102–GA107 has the same known **512 KiB GSP load limit**, counted from the
selected legacy image to the end of the payload. The loader rejects oversized
images during preparation and enrollment, rather than letting firmware silently
use the stock VBIOS. Plain normalized Ampere ROMs exceed it. Use
`nvbios normalize edited.rom gpu0.bin --representation ampere-relocated-v1`
(Vix Editor 0.1.9 or newer) drops the UEFI image and the bytes after the last data image, which
leaves about 443–506 KiB from the legacy image on the images examined (the file keeps
a ~37 KiB prefix that is not sent); anything that does not verify is refused.
GA100 uses different firmware
and is outside this capacity audit.

**Turing (TU102, TU104, TU106, TU116, TU117).** The patched
module accepts these chips, and their GSP firmware (`gsp_tu10x.bin`) has the same override receiver and
512 KiB limit (found by static analysis of 615.78.08). A single-bank Turing payload sends
250-355 KB from the legacy image (the file keeps a prefix of up to ~162 KiB that is not sent) and needs no
relocation: `nvbios normalize edited.rom gpu0.bin`. Vix Editor 0.1.18 or newer also saves
`<name>-loader-e0end.bin` (`--representation turing-e0-end-v1`), a variant to try when the first file loads
but the edit does not apply. If GSP refuses an image, the card runs its stock VBIOS. If an edit does not apply, the
[Turing tester guide](https://github.com/Panchovix/nvidia-vbios-vix-editor/blob/main/docs/turing.md) shows how to check it: load your unmodified ROM first, then a power-limit edit, and compare
`nvidia-smi -q -d POWER` before and after and the `vbios_override` line of `journalctl -k -b`.

## Multiple GPUs

Select **1–32 GPUs**, repeating `--device INDEX PAYLOAD` for each one. Indices are
resolved to UUID and PCI address during preparation; assignments and full payload
hashes are checked separately. The configuration is stored in the initramfs,
without adding every GPU to the kernel command line.

The patched module accepts **4094 bytes per registry parameter**. A typical
17-GPU configuration uses 1733 bytes for firmware filenames; 32 GPUs use 3263
bytes. Preserved extra registry settings count toward the same budget. Oversized
configurations fail before publication. Rebuild through the updated loader: an
old module with the original 1024-byte limit cannot load the expanded values.
Support above eight GPUs has offline tests; a 17- or 32-GPU hardware boot has not
yet been verified.

## NixOS

`nvbios system` and the window refuse NixOS. Their boot entries, initramfs, hooks and units are what NixOS already
generates on every `nixos-rebuild`, so on NixOS use the module in `packaging/nixos` and skip the rest of this
guide. It builds NVIDIA's open kernel modules with the override patch (the same patcher `nvbios system` uses),
installs each payload as firmware and sets the driver options. NixOS rebuilds the modules after kernel and driver
updates, and the previous generation stays in the boot menu as the fallback. A driver the patcher does not
recognise fails the build instead of booting without the override.

It needs NVIDIA 615 or newer with `hardware.nvidia.open = true`. nixos-unstable ships 620.73.04 as
`nvidiaPackages.stable` and 615.78.08 as `new_feature`. NixOS 26.05 ships only 595, whose GSP firmware has no
override (see the end of this section).

With flakes, add the input and the module:

```nix
inputs.vix-loader.url = "github:Panchovix/nvidia-linux-vbios-vix-loader";
# in nixpkgs.lib.nixosSystem { modules = [ ... ]; }
vix-loader.nixosModules.default
```

Without flakes, import it in `configuration.nix` (replace `main` with a commit to pin it):

```nix
imports = [
  "${builtins.fetchTarball "https://github.com/Panchovix/nvidia-linux-vbios-vix-loader/archive/main.tar.gz"}/packaging/nixos/module.nix"
];
```

Then configure one entry per GPU:

```nix
hardware.nvidia.open = true;
services.xserver.videoDrivers = [ "nvidia" ];
hardware.nvidiaVbiosOverride = {
  enable = true;
  # driverPackage = config.boot.kernelPackages.nvidiaPackages.latest;
  devices = [
    { pci = "0000:01:00.0"; payload = ./gpu0.bin; size = 1961983; }
  ];
};
```

- `pci`: the address from `lspci -D -d 10de:` or `nvidia-smi --query-gpu=pci.bus_id --format=csv`.
- `payload`: the `<name>-loader.bin` that Vix Editor saves next to an edited copy, or the output of
  `nvbios normalize`. Ampere and Ada need the relocated payloads described above. In a flake the file must be
  tracked by git.
- `size`: `stat -c %s gpu0.bin`. The build checks each payload with the same rules as `nvbios system prepare`
  (one legacy image, checksum, the 512 KiB GSP limit of Turing, Ampere and Ada) and prints the right size when it
  differs. The driver checks at boot that the payload is for the GPU at that address.
- The module sets `hardware.nvidia.package`. Choose the driver with `hardware.nvidia.branch` or `driverPackage`
  instead, and remove `hardware.nvidia.package` from your configuration. Patches already on its `open` are kept,
  so a P2P build goes in `driverPackage`:

  ```nix
  hardware.nvidiaVbiosOverride.driverPackage = let base = config.boot.kernelPackages.nvidiaPackages.stable; in
    base // { open = base.open.overrideAttrs (old: { patches = (old.patches or [ ]) ++ [ ./p2p.patch ]; }); };
  ```

Apply it with `sudo nixos-rebuild boot` and reboot. `journalctl -k -b | grep vbios_override` shows a `selected`
line per GPU, and the edited values show up in `nvidia-smi -q -d POWER`. If the computer or a GPU misbehaves, boot
the previous generation from the boot menu and set `enable = false`. To change a payload, replace the file and
rebuild.

On NixOS 26.05, build a 615+ driver with `mkDriver`, using the hashes from nixos-unstable's
`pkgs/os-specific/linux/nvidia-x11/default.nix`:

```nix
hardware.nvidiaVbiosOverride.driverPackage = config.boot.kernelPackages.nvidiaPackages.mkDriver {
  version = "620.73.04";
  sha256_64bit = "sha256-tfLi1dqENbMlOTBAFbib9+si/grsjNaQW3puip+bjxs=";
  sha256_aarch64 = "sha256-45QZFS3Hs9hN4tKRrfmripADVpZQqksB7pAEZaS+XkA=";
  openSha256 = "sha256-+GPU2bXC/QWZTt0eH3dTvI0bMAta1GCdU2WFI4E4LWE=";
  settingsSha256 = "sha256-Wrv0F7Eo9X/0Xv5DclI9aIe3FcRtbu9okQJuWBjL8es=";
  persistencedSha256 = "sha256-QOndl1q7veD5aB6AfEe0/K2QHR8+ftLsei/aQrUCN3Q=";
};
```

## What you need

- A working NVIDIA 615.x (R615) or 620.x (620.70.06, 620.85.02) driver with the **open** kernel modules; `nvidia-smi` must list your GPUs.
- The unpatched source of the open kernel modules for the **exact** installed version, for example:
  `git clone --depth 1 --branch 620.85.02 https://github.com/NVIDIA/open-gpu-kernel-modules`
- Python 3.11 or newer, the headers for the running kernel (`kernel-devel` on Fedora), `make`, `dracut`,
  `grub2-editenv` and `mokutil` (`mokutil` is required even when Secure Boot is disabled, for example on minimal Arch
  Linux installs, so Secure Boot state can be verified). Kernels built with Clang/LLD/LTO (such as CachyOS) also
  require `clang` and `lld` (detected automatically from the kernel configuration, matching DKMS). With DNF5, also
  `libdnf5-plugin-actions`. For a distribution's DKMS build fixes (step 4 of Install), also GNU `patch`, which Ubuntu
  installs with `dkms`.
- GRUB with `GRUB_DEFAULT=saved` and `GRUB_ENABLE_BLSCFG=true` (Fedora's defaults). On other GRUB systems
  (Ubuntu, Debian), set `GRUB_DEFAULT=saved` in `/etc/default/grub` and run `sudo update-grub`. Btrfs subvolume layouts
  (such as `/@/boot/...` or `/@boot/...` on Arch and CachyOS) are supported. Leave the saved entry
  unset or set it by id, never by menu position: after `sudo grub-set-default 0`, `reconcile` stops with
  `foreign or unrelated boot default preserved`. The id to use is the normal entry that `prepare` records as
  `fallback_entry` in the profile (on Ubuntu, `gnulinux-simple-` followed by the root file system's UUID).
- Secure Boot off, or your own module signing key: pass `--signing-key` and `--signing-certificate` to `prepare`.
  Where the kernel enforces module signatures under Secure Boot (Fedora, RHEL, Ubuntu and Debian lock the kernel
  down when Secure Boot is on), that key must be enrolled as a MOK (`mokutil --import`). With Secure Boot using
  your own firmware keys (for example sbctl) and no shim/MOK, the kernel does not trust those keys for modules, so
  this works only when the kernel does not enforce module signatures, which is Arch's default (no
  `CONFIG_MODULE_SIG_FORCE` or Secure Boot lockdown, no `module.sig_enforce=1` or `lockdown=` in the options). Then a
  module signing key is optional and needs no MOK. The UKI itself is still signed with the key in your firmware db
  (`--uki-key`, `--uki-certificate`).
- Room on the boot partition. The loader keeps `retain_boot_generations` generations (default 3) and removes older
  ones only after you boot into the new one, so the partition needs room for that many generations plus the one being
  built, plus the distribution's own files. On a small ESP, set `"retain_boot_generations": 2` in `profile.json`
  before `enroll`. Per generation: GRUB puts a kernel copy,
  microcode and the override initramfs in `/boot`; systemd-boot puts the same plus its entry on the ESP (or
  XBOOTLDR); UKI puts only the `.efi` on the ESP (kernel, microcode and override initramfs embedded) and keeps the
  copies under `/var/lib/nvidia-vbios`; Fedora puts the override initramfs and its entry in `/boot`. The override
  initramfs is about your normal one plus the NVIDIA modules, GSP firmware and payloads (about 100-150 MB, less if
  your normal initramfs already has the NVIDIA driver), so a UKI generation is about your distribution's own UKI plus
  that: check with `ls -l /boot/EFI/Linux` (or `/boot/initramfs-*` and `/boot/vmlinuz-*`) and
  `df -h /boot`. `reconcile` checks the free space before it builds and names the mount point if it is short.
- One VBIOS **payload** per GPU: a single-chain image for that exact card. Full ROM dumps that contain two
  banks are refused. With Vix Editor's command-line tool: `./nvbios-<version>-linux-x86_64 normalize edited.rom gpu0.bin`.
  For Ada and Ampere, add the `--representation` given above (`ada-relocated-v1`, `ada-relocated-v2` or
  `ampere-relocated-v1`); without it the payload exceeds the 512 KiB GSP limit and is refused. Vix Editor
  0.1.11 or newer also saves this payload as `<name>-loader.bin` next to an edited Ada or Ampere copy.
  Turing needs no `--representation` (see above).

## Window

On Fedora and RHEL-family systems the loader also has a window, as an alternative to the steps under
[Install](#install). It needs GTK 4.10 or newer and PyGObject (`sudo dnf install python3-gobject gtk4`).

```sh
./vbios-loader-gui
```

Run it from a clone, **without** `sudo`. It shows the driver, kernel, Secure Boot and boot setup it detected and
one row per GPU. For each GPU choose **New file** (the `.rom` or `<name>-loader.bin` the editor saved, checked as
soon as you pick it), **Keep the current file** or **Own VBIOS (no override)**. Choose where the NVIDIA source comes from (the copy saved
at the last Load, a download of the installed version, or a folder; mark P2P sources), then press **Load**. It asks
for your password once and runs `nvbios system setup`, which does steps 2-4 below, with live progress. Then reboot;
your normal boot entry stays in the menu and never loads the override. **Remove override** runs `nvbios system
disable`. Menu > **Details** shows `nvbios system status`.

Tested on Fedora 43 with eight GPUs: two new files (an RTX PRO 4000 Blackwell SFF and an RTX 2000 Ada, both
raised to a 106 W power limit) and six kept; after the reboot both reported the new limit.

The window refuses to start as root. Without a graphical password agent (for example over SSH) it prints the
`sudo` command instead. Secure Boot with your own signing key, other distributions and driver updates with the
`.run` installer still use the command-line steps.

## Install

Run these from a clone of this repository.

1. List the GPUs. Note each GPU's index (as in `nvidia-smi`) and match it to its own payload.

   ```sh
   sudo ./nvbios system devices
   ```

2. Prepare a profile, with one `--device` per GPU (`--userspace manual` for the `.run` driver; `rpm`, `deb` or
   `pacman` for a package-manager driver). This step only writes the output directory.

   ```sh
   sudo ./nvbios system prepare \
     --device 0 /path/to/gpu0.bin \
     --device 1 /path/to/gpu1.bin \
     --driver-source /path/to/open-gpu-kernel-modules \
     --userspace manual --output "$PWD/gpu-profile"
   ```

   A device can also be selected by GPU UUID or PCI address (`--device 0000:03:00.0 ...`). Builds use as many
   compile jobs as there are CPUs, at most 8; `--jobs N` changes that.

3. Install the tool and enroll the profile. `--dry-run` shows what would change.

   ```sh
   sudo ./nvbios system install --repository "$PWD"
   sudo /usr/local/bin/nvbios system enroll --profile "$PWD/gpu-profile/profile.json"
   ```

4. Build the modules and the boot entry, which becomes the default, then turn on automatic rebuilds after
   updates. Building takes a few minutes.

   ```sh
   sudo /usr/local/bin/nvbios system reconcile --kernel "$(uname -r)"
   sudo /usr/local/bin/nvbios system enable --kernel "$(uname -r)"
   sudo /usr/local/bin/nvbios system status
   ```

   Ubuntu fixes some NVIDIA build failures on its own kernels in its DKMS package, not in the source: the
   `PATCH[n]` entries of `/usr/src/nvidia-VERSION/dkms.conf` (for example the fixes its 7.0 kernels need). They come
   with `nvidia-dkms-VERSION-open`, which `nvidia-driver-VERSION-open` installs; `nvidia-headless-no-dkms-VERSION-open`
   has no `dkms.conf`, so install `nvidia-dkms-VERSION-open` as well. `reconcile` applies the ones DKMS would apply for
   the kernel it builds for, in the same order and before the override patch, and builds a kernel again when a new
   package revision changes them. A `--driver-source` you supplied gets them too, and a patch that is already in it is
   detected and left as it is.

   Local overrides for the `nvidia` DKMS module are read after the package configuration, in this order:
   `/etc/dkms/nvidia.conf`, `nvidia-VERSION.conf`, `nvidia-VERSION-KERNEL.conf`, and
   `nvidia-VERSION-KERNEL-ARCH.conf` in the same directory. Later assignments replace earlier ones. Patch files in
   `/etc/dkms/nvidia/patches/` take precedence over the package's patches.

   Configuration is read, never executed. Literal `PATCH`, `PATCH_MATCH` and `PRE_BUILD` directives are supported;
   source-preparation syntax that needs arbitrary shell evaluation stops the build with an explanation.
   `reconcile --dry-run` shows the selected inputs without running a script. Each patch must apply as DKMS applies
   it (exactly, or with GNU patch's default fuzz) and must leave the files read by the override patch unchanged.

   A selected executable `PRE_BUILD` runs after the distribution patches and before the override patch, with the
   build's privileges, a 120-second timeout and its output in the build log. It runs on disposable copies: package
   scripts use the copied DKMS source root, while `/etc/dkms/nvidia/` script overrides use a copied support directory.
   This is not a security sandbox: scripts must be trusted, and hardcoded absolute paths are not redirected. Additional
   source helpers must already be in the selected driver source. Only literal arguments and the `kernelver`, `arch`
   and `kernel_source_dir` substitutions are supported. A failing script or an edit to an override anchor blocks
   publication. Configuration, patch and script changes invalidate cached builds and are checked again after building.

   Without a package `dkms.conf`, as with the `.run` driver, nothing changes. `sudo nvbios system status` lists the
   preparation under `distribution_patches` (for a failed build, also under `last_attempt`); the per-kernel status
   keeps the input hashes, and any PRE_BUILD failure names its log. These paths have synthetic tests, not a hardware
   update test. Other DKMS module names and dynamic configuration are outside this preparation adapter.

5. Reboot. Your normal entry stays in the boot menu. After the reboot, `sudo nvbios system status` compares the
   loaded module and parameters with the prepared ones.

## Updating an existing loader installation

After updating this checkout, replace the installed runtime and rebuild for the
running kernel using the source for your **currently installed** NVIDIA driver:

```sh
sudo nvbios system pre-install
sudo nvbios system install --repository "$PWD"
sudo nvbios system post-install --source /path/to/current-open-kernel-modules
```

Keep `--p2p-preferred` on `post-install` if your existing profile requires a P2P
source. This sequence updates the loader and builds a new boot image; it does not
reinstall NVIDIA userspace or reload active GPU modules. Wait for `post-install`
to complete, then reboot. An older installed runtime or module does not gain the
expanded GPU count merely by downloading this repository.

## Kernel and driver updates

**Wait for the target kernel before rebooting.** DNF4 and DNF5 now queue the build and return
without waiting for akmods, like APT and pacman. A successful package transaction does not
confirm a successful build. After the transaction ends, run these commands in order. Replace
`KERNEL_RELEASE` with the full version you intend to boot (look under `/usr/lib/modules/`).

```sh
sudo systemctl start nvidia-vbios-reconcile.service
sudo nvbios system status --kernel KERNEL_RELEASE
```

Proceed only when the check exits 0 with `ready: true` and the intended `entry` equals
`selected_entry`. This is a disk check without GPU queries. A queued or failed build, a different
boot selection or an outstanding one-time boot returns a nonzero exit code. Check `last_attempt`,
`pending` and `journalctl -u nvidia-vbios-reconcile.service` for details. Without `--kernel`, status
checks the running kernel, which may still be ready even if the new build failed.

On a reused build, the loader regenerates old private depmod indexes (0600) without a driver rebuild.
Existing directory permissions are preserved. If `module_access_warnings` lists a private `updates/`
directory, check its ownership, ACLs and local policy before granting traversal on that directory.
Check `modinfo -k KERNEL_RELEASE -n nvidia` without sudo afterwards. It should resolve to the managed
module in `updates/vbios-override/`. Do not change permissions recursively. Thanks to Mabdelhafiz18
for the DNF, depmod, MOK and queue fixes in [PR #14](https://github.com/Panchovix/nvidia-linux-vbios-vix-loader/pull/14).

- **Kernel updates** are handled automatically: the package hook and a retry timer rebuild the modules and the
  boot entry for the new kernel, with the distribution's DKMS build fixes for that kernel (see step 4 of Install).
  If a build fails, the timer repeats it only after 24 hours, unless the package hook runs again or the kernel,
  driver, source, profile or loader changes. `sudo nvbios system reconcile` tries it at once.
- **Fedora's `grub2-mkconfig`** rewrites the kernel command line of every boot entry, the override entries
  included, when a kernel install follows a TuneD update or a change to `/etc/default/grub` (a Fedora release
  upgrade does this). Since 0.1.9 the loader accepts that rewrite and keeps the override as the default, so update
  the loader before upgrading Fedora. With 0.1.8 or older the upgraded kernel could start without the NVIDIA driver
  (`VBIOS_BLOCKED: last ready boot artifact changed`). To recover, choose the previous kernel's "VBIOS override"
  entry in the boot menu, run `sudo nvbios system disable`, update this checkout and install it with
  `sudo ./nvbios system install --repository "$PWD"`, then follow "If you already ran `disable`" under
  [Add a GPU to an existing setup](#add-a-gpu-to-an-existing-setup) with the same files. Then
  `sudo nvbios system reconcile` builds the new kernel; check that kernel with `status --kernel KERNEL_RELEASE` before rebooting.
- **Secure Boot with sbctl or sbsign** (Arch, CachyOS and others): their hooks sign kernel images in place, both
  `/boot/vmlinuz-<pkgbase>` and the copies the loader publishes under `nvidia-vbios/`. Since 0.1.10 the loader
  compares kernel images without their signature (the certificate table, its header entry and the header checksum),
  so re-signing no longer stops a kernel update with `VBIOS_BLOCKED: rolling kernel image does not match the
  requested installed kernel` or `last ready boot artifact changed`. A copy published by 0.1.9 or older, which
  recorded only its raw hash, is accepted when removing the signature gives back exactly the recorded bytes. Any
  other change to a kernel image still stops it. Contributed by Blank517.
- **Driver updates** (`.run` installs): run `sudo nvbios system pre-install` before removing the old driver,
  install the new driver, then register the matching unpatched source of the new version:

  ```sh
  sudo nvbios system post-install --source /path/to/open-gpu-kernel-modules-NEW
  ```

  It builds and selects the new boot entry and resumes automatic updates. Reboot when it finishes.

  Run `post-install` **before rebooting**. Until then the modules built for the previous driver take priority in
  every boot entry, including the normal one, so the NVIDIA driver will not start. If you already rebooted, run
  `post-install` from that boot; it works even while `nvidia-smi` fails.
- **Driver updates** (package manager, experimental): the deferred worker downloads the matching
  source, applies the distribution's DKMS build fixes and rebuilds (see Status). Check the target as
  above before rebooting. If it could not rebuild, a normal entry with the distribution's new
  module is the default (or the previous entry, if there is none) and `status` shows the `post-install` command.

## Add a GPU to an existing setup

`enroll` replaces the whole profile, so prepare a new one with every GPU: the ones already loaded, with the same
payloads, and the new one. The enrolled payloads are kept in `/var/lib/nvidia-vbios/roms/`, and
`/etc/nvidia-vbios/lifecycle.json` gives each GPU's file (by `bdf`) as `payload_path`. List the GPUs again first
(`sudo ./nvbios system devices`): indices can change when a GPU is added, so select each GPU by its PCI address
(`--device 0000:03:00.0 FILE`). On Fedora and RHEL the window does all of it: **Keep the current file** for the
loaded GPUs, **New file** for the new one, then **Load**.

On the command line, `enroll` needs the automatic rebuilds off. Turn them off with `pre-install` rather than
`disable`: it stops them the same way but keeps the current override entry as the default, which `reconcile` needs.

1. `prepare` with all the GPUs and a new `--output` (step 2 of Install). It changes nothing on the system.
2. `sudo nvbios system pre-install`, then `sudo nvbios system enroll --profile NEW-OUTPUT/profile.json`. The
   `post-install` command that `pre-install` prints is for driver updates; it is not needed here.
3. `sudo nvbios system reconcile --kernel "$(uname -r)"` and `sudo nvbios system enable --kernel "$(uname -r)"`.
   The new override entry becomes the default. Reboot.

If you already ran `disable`, the automatic rebuilds are off and the normal entry is the default. In step 2 skip
`pre-install` (it stops with `select the existing READY default ...`) and run only `enroll`. In step 3 add
`--select-default` to `reconcile`, with any boot setup:
`sudo nvbios system reconcile --kernel "$(uname -r)" --select-default`, then
`sudo nvbios system enable --kernel "$(uname -r)"`. Without it, `reconcile` keeps the normal entry as your own choice
and stops with `... default preserved`. The new override entry becomes the default. Reboot.

`--select-default` only replaces the normal entry that `disable` restored, also when an update rebuilt its initramfs
since. With another default, or a one-time boot still pending (reboot once first), it stops and changes nothing. After
a kernel update that entry may start the new kernel (the first GRUB entry on Ubuntu and Debian, or an Arch entry or
UKI that the kernel package rewrites): then reboot first, so that `uname -r` is that kernel; the error names the
kernel to use. An installed runtime older than this version refuses the flag (`only reviewed for Fedora BLS entries`
outside Fedora) or does not know it (`unrecognized arguments`): update it first from this checkout with
`sudo nvbios system install --repository "$PWD"`.

## RTX 50 black-screen workaround

On some RTX 50 boards (GB202 to GB207, from a list built into the driver) NVIDIA lowers the MSVDD voltage limit by
50 mV as a workaround for black screens. The loader can set this per GPU. `off` turns the workaround off, `on`
applies it even on boards outside NVIDIA's list, and `default` goes back to NVIDIA's own behaviour.

```sh
sudo nvbios system black-screen-fix show
sudo nvbios system black-screen-fix set --device 0000:03:00.0 off
sudo nvbios system black-screen-fix set --device 0000:03:00.0 default
```

`show` lists the GPUs you changed. It works for enrolled RTX 50 GPUs with automatic rebuilds turned on, selected by
PCI address (`sudo nvbios system devices` lists them), and `--dry-run` shows the change without making it. Nothing is
sent to the GPU right away. The rebuild service makes a new boot image and the setting applies at the next boot. Older
installed versions do not have the command, so update the installed loader first (see [Updating an existing loader
installation](#updating-an-existing-loader-installation)).

Tested on an RTX 5090, 5080 and 5070 Ti, where with `off` the MSVDD limit offset reads 0 mV instead of -50 mV. This
is NVIDIA's own workaround, so turning it off could bring back the black screens it is meant to prevent on your card.
Whether to change it is your decision. If the display goes black after turning it off, set `default` again.

## If something goes wrong

With the `pacman` driver provider, a failed rebuild after a rolling kernel update also checks whether the old
READY kernel still has its OS module tree. Keeping its private kernel and initramfs does not preserve modules
removed by the package manager. If that tree is missing or incomplete, the loader selects the new kernel's normal
entry only after verifying its module inventory, compatible NVIDIA driver and boot image. Status reports `fallback`
with `VBIOS_BLOCKED`: the override build failed and the next boot uses the normal entry. It does not claim that the
currently running GPUs changed. A later successful rebuild restores an override entry. Foreign defaults, pending
one-shot boots, rejected `--select-default` requests and failed rollbacks are preserved. If no normal entry verifies,
the default is unchanged and the failure explains why; an independently installed fallback kernel is still useful.
This recovery has synthetic tests only and detects missing indexed modules, not every possible OS corruption.

- Choose your **normal** entry in the boot menu (press Esc or hold Shift while the computer starts); it does not
  load any override. It still uses the modules this tool built, so it does not help after a driver update without
  `post-install` (see above).
- `sudo nvbios system disable` stops automatic rebuilds and restores the normal entry as default.
- To remove the loader completely, see [Uninstall](#uninstall).
- If `nvidia-smi` stops listing a GPU after you boot an override, the NVIDIA driver most likely could not use that
  GPU's override (`sudo dmesg | grep NVRM` shows the error). The loader then refuses to load ("NVIDIA driver did not
  initialize GPU ..."). Reboot and choose the **normal** entry (without "VBIOS override" in its name), then pick
  another file or **Own VBIOS (no override)** for that GPU and press **Load**. **Remove override** and a reboot also
  work.
- `sudo nvbios system rollback TRANSACTION_ID` undoes one install, enroll or enable step; the IDs are printed
  by those commands.

## Uninstall

Run it from an up-to-date clone of this repository: an installed `/usr/local/bin/nvbios` has the command only when it
was installed from this version or a later one.

```sh
sudo ./nvbios system uninstall --dry-run
sudo ./nvbios system uninstall
```

The command is new and has only been tested on synthetic systems so far. Run `--dry-run` first, and if anything in
its output looks wrong, open an issue with that output before running it for real.

`--dry-run` lists what would be removed and changes nothing. Uninstall works on every distribution and boot setup this
tool supports, and it needs neither the GPU nor a working NVIDIA driver, so it also works after the driver was removed
or replaced. In order, it:

1. Removes the package, kernel and systemd hooks, so nothing builds the override again.
2. With GRUB, makes a normal entry the default, preferring kernels that keep an NVIDIA driver: on Fedora the entry of
   the override's kernel, elsewhere the newest kernel's (the menu's top entry, which follows later kernels). With
   systemd-boot, clears the override default. A default you chose yourself, such as another system, stays.
3. Removes the override boot entries and their images.
4. Removes the modules it built, runs `depmod`, and rebuilds a kernel's normal initramfs if it contains them. A normal
   UKI that contains them is left to the tool that made it, unless that is mkinitcpio: uninstall names the command
   (such as `kernel-install add KERNEL /usr/lib/modules/KERNEL/vmlinuz`) and finishes when run again.
5. Removes the VBIOS files it gave the driver, its state (`/etc/nvidia-vbios/lifecycle.json` and
   `/var/lib/nvidia-vbios`) and, last, `nvbios` itself.

On GRUB systems other than Fedora, `GRUB_DEFAULT=saved` stays in `/etc/default/grub`. If you set it only for the
loader, set `GRUB_DEFAULT=0` again and run `sudo update-grub` (or `sudo grub-mkconfig -o /boot/grub/grub.cfg`) and
`sudo grub-set-default 0`.

It deletes only the loader's own files; anything else it finds is listed under `kept`. On a boot or EFI partition
shared with another system that also uses the loader, that system's entries and images are kept as well. The enrolled
payloads in `/var/lib/nvidia-vbios/roms` are deleted too, so copy that folder first if you need them. Your signing
keys and your Secure Boot key (MOK) are not touched. If it stops halfway, it says why and keeps what it needs to
finish: fix that and run it again. Running it twice is harmless. Reboot when it is done, before suspending or using
CUDA.

The modules this tool builds can be the **only** NVIDIA kernel modules of a kernel, for example a kernel installed
after a `.run` driver. Uninstall then stops before changing anything and names that kernel. Install the driver's own
module for it and run uninstall again:

- `.run` driver: `sudo sh NVIDIA-Linux-x86_64-VERSION.run --kernel-module-only --kernel-name=KERNEL`, with the
  version of the installed driver.
- Package-manager driver: reinstall its kernel module package, or rebuild the module with
  `sudo akmods --force --kernels KERNEL`. DKMS can refuse to install over the loader's module: use
  `sudo dkms install --force NAME/VERSION -k KERNEL`, with the name and version `dkms status` lists, or run uninstall
  with `--allow-missing-module` and then `sudo dkms autoinstall -k KERNEL`.

`--allow-missing-module` removes them anyway; that kernel then starts without the NVIDIA driver until you install one.

### If the computer no longer starts

- GRUB: open the boot menu (press Esc or hold Shift while the computer starts), select the normal entry (without
  "VBIOS override" in its name), press `e`, add `module_blacklist=nvidia,nvidia_drm,nvidia_modeset,nvidia_uvm,nvidia_peermem`
  at the end of the `linux` line and start it with Ctrl+X or F10. With systemd-boot, select the normal entry, press
  `e`, add the same text and press Enter. NVIDIA stays off for that boot only. Then run the uninstall from a clone.
- Recovery mode works too: first run `mount -o remount,rw /` and, if `/boot` or the EFI partition is separate,
  `mount -a`. The clone must already be on the computer, or turn on networking in the recovery menu to download it.
- From a live USB (the only way with a signed UKI, whose command line cannot be edited): mount the installed system on
  `/mnt`, with `/boot` and the EFI partition at their usual places below it, copy this repository (a clone or the
  extracted ZIP from GitHub) to `/mnt/opt/vix-loader`, then run:

  ```sh
  for d in dev proc sys run; do sudo mount --rbind /$d /mnt/$d; done
  sudo chroot /mnt /usr/bin/python3 /opt/vix-loader/nvbios system uninstall
  ```

### Manual removal

Only if the command cannot run at all. As root:

1. `systemctl disable --now nvidia-vbios-reconcile.path nvidia-vbios-reconcile.timer` (in a chroot, without `--now`).
   Delete whichever of these exist, then run `systemctl daemon-reload`:
   `/usr/lib/systemd/system/nvidia-vbios-reconcile.{service,path,timer}`,
   `/usr/lib/kernel/install.d/99-nvidia-vbios.install`, `/etc/kernel/postinst.d/zz-nvidia-vbios`,
   `/etc/kernel/postrm.d/zz-nvidia-vbios`, `/etc/apt/apt.conf.d/99-nvidia-vbios`,
   `/etc/pacman.d/hooks/99-nvidia-vbios.hook`, `/etc/dnf/libdnf5-plugins/actions.d/nvidia-vbios.actions` and
   `/etc/dnf/plugins/post-transaction-actions.d/nvidia-vbios.action`.
2. Make a normal entry the default: `grub2-set-default 0` (Fedora), `grub-set-default 0` (other GRUB systems) or
   `bootctl set-default ""` (systemd-boot).
3. Delete the override boot files. On Fedora: `/boot/loader/entries/vbios-*.conf` and `/boot/initramfs-*-vbios-*.img`.
   Elsewhere: `/etc/grub.d/41_nvidia_vbios`, `/boot/grub/nvidia-vbios-entries`, and on `/boot` or the EFI partition
   the `nvidia-vbios` folder and the `vbios-*` files in `loader/entries` or `EFI/Linux` (if another system on the
   computer also uses the loader, only the `vbios-*` folders and files of this system's kernels). With GRUB, then
   delete `/boot/grub/nvidia-vbios.cfg` and run `update-grub` (or `grub-mkconfig -o /boot/grub/grub.cfg`). With a
   hand-written `grub.cfg`, run neither: delete its line `source $prefix/nvidia-vbios.cfg`, then
   `/boot/grub/nvidia-vbios.cfg`.
4. Move each `/usr/lib/modules/KERNEL/updates/vbios-override` to a backup folder of its own (for example
   `/var/backups/vbios-override-KERNEL`), and `/usr/lib/modules/.vbios-*` too. Run `depmod -a KERNEL` for every
   installed kernel and check that `modinfo -k KERNEL -F filename nvidia` prints a module (if not, see above, or move
   that kernel's folder back and run `depmod -a KERNEL` again).
5. Rebuild the normal initramfs: `dracut -f --kver KERNEL`, `update-initramfs -u -k all` or `mkinitcpio -P`.
6. Delete `/usr/lib/firmware/nvidia/*/vbios-override`, `/usr/local/bin/nvbios`, `/usr/libexec/nvidia-vbios`,
   `/usr/local/lib/nvidia-vbios-tools`, `/etc/nvidia-vbios` and `/var/lib/nvidia-vbios`. First move out any key you
   keep in `/etc/nvidia-vbios`, and copy `/var/lib/nvidia-vbios/roms` if you want the payloads. Reboot, check that
   `nvidia-smi` works, then delete the module backups.

## Tests

```sh
PYTHONPATH=src python3 -m unittest discover -s tests
```

The tests use synthetic files only; they never touch a GPU, `/boot` or the installed system.

## License

Copyright (C) 2026 panchovix. GNU General Public License v3.0 or later (`GPL-3.0-or-later`), see
[LICENSE](LICENSE): you can use, study, change and share it, and changed versions you share must stay under
the same license.

The kernel module patches (`patches/*.patch`) and `src/nvidia_vbios/driver/_payload.py` derive from NVIDIA's
open kernel modules and stay under the MIT license, so a patched module can still be built and shared with the
Linux kernel (GPLv2). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Earlier versions were released under
the MIT license.
