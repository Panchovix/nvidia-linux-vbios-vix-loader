# NixOS module: per-GPU NVIDIA VBIOS override, loaded at boot in memory (the flash chip is never written).
#
# It replaces `nvbios system` on NixOS. NixOS already rebuilds kernel modules after every kernel or driver
# change and keeps the previous generation in the boot menu, so this module only declares what the loader
# would install: NVIDIA's open kernel modules with the override patch, each payload as firmware, and the
# driver's per-GPU registry options.
{
  config,
  options,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.hardware.nvidiaVbiosOverride;
  driver = cfg.driverPackage;
  version = driver.version;
  python = pkgs.buildPackages.python3;
  limit = 4094; # bytes per registry option accepted by the patched driver

  # Only the patcher and the payload check, so unrelated loader changes do not rebuild the modules.
  package = ../../src/nvidia_vbios;
  loader = lib.fileset.toSource {
    root = ../../src;
    fileset = lib.fileset.unions (
      map (name: package + "/${name}") [
        "__init__.py"
        "limits.py"
        "families.py"
        "payload.py"
        "driver/__init__.py"
        "driver/_payload.py"
      ]
    );
  };

  # nvidia-smi prints an 8-digit domain (00000000:01:00.0), lspci -D a 4-digit one (0000:01:00.0).
  canonicalPci =
    pci:
    let
      parts = lib.splitString ":" (lib.toLower pci);
      domain = builtins.head parts;
      extra = builtins.stringLength domain - 4;
      zeros = lib.concatStrings (lib.genList (_: "0") extra);
      short =
        if extra > 0 && builtins.substring 0 extra domain == zeros then
          builtins.substring extra 4 domain
        else
          domain;
    in
    lib.concatStringsSep ":" ([ short ] ++ builtins.tail parts);

  devices = map (
    device:
    let
      pci = canonicalPci device.pci;
      payload = builtins.path {
        path = device.payload;
        name = "nvidia-vbios-payload.bin";
      };
    in
    {
      inherit pci payload;
      inherit (device) size;
      file = "${pci}-${builtins.substring 0 16 (builtins.hashFile "sha256" device.payload)}.bin";
    }
  ) cfg.devices;

  directory = "nvidia/${version}/vbios-override";

  # Left uncompressed, like nixpkgs does for NVIDIA's own firmware (GSP images).
  firmware =
    pkgs.runCommand "nvidia-vbios-override-firmware-${version}"
      {
        nativeBuildInputs = [ python ];
        passthru.compressFirmware = false;
      }
      (
        ''
          mkdir -p "$out/lib/firmware/${directory}"
        ''
        + lib.concatMapStrings (device: ''
          python3 -I -B ${./check-payload.py} ${loader} ${device.payload} ${toString device.size} ${device.pci}
          install -m 0444 ${device.payload} "$out/lib/firmware/${directory}/${device.file}"
        '') devices
      );

  open =
    if driver.open or null == null then
      null
    else
      driver.open.overrideAttrs (old: {
        pname = "${old.pname}-vbios-override";
        nativeBuildInputs = (old.nativeBuildInputs or [ ]) ++ [ python ];
        postPatch = (old.postPatch or "") + ''
          python3 -I -B ${./patch-driver.py} ${loader} .
        '';
      });

  dwords = lib.concatMapStringsSep ";" (
    device: "pci=${device.pci};RmLinuxVbiosOverride=2;RmLinuxVbiosOverrideSize=${toString device.size}"
  ) devices;
  binary = lib.concatMapStringsSep ";" (
    device: "pci=${device.pci};RmLinuxVbiosOverrideImage=${version}/vbios-override/${device.file}"
  ) devices;

  # nvidia_drm or nvidia_modeset in the initrd pull nvidia.ko in with them, and it probes the GPUs there.
  initrd = config.boot.initrd;
  inInitrd = lib.any (name: lib.hasPrefix "nvidia" name) (initrd.kernelModules ++ initrd.availableKernelModules);
  # The driver keeps the last value of a module option, so ours must be the only one.
  occurrences = name: builtins.length (lib.splitString name config.boot.extraModprobeConfig) - 1;
  prefix = "hardware.nvidiaVbiosOverride";
in
{
  options.hardware.nvidiaVbiosOverride = {
    enable = lib.mkEnableOption "a per-GPU VBIOS override, loaded at boot in memory";

    driverPackage = lib.mkOption {
      type = lib.types.package;
      # The default of hardware.nvidia.package, so hardware.nvidia.branch and datacenter.enable still apply.
      default = options.hardware.nvidia.package.default;
      defaultText = lib.literalExpression "config.boot.kernelPackages.nvidiaPackages.\${config.hardware.nvidia.branch}";
      example = lib.literalExpression "config.boot.kernelPackages.nvidiaPackages.latest";
      description = ''
        NVIDIA driver to patch, 615 or newer. This module sets `hardware.nvidia.package` to it with the
        override patch, so choose the driver here (or with `hardware.nvidia.branch`) and do not set
        `hardware.nvidia.package` yourself. Patches already on its `open` (for example P2P) are kept.
      '';
    };

    devices = lib.mkOption {
      default = [ ];
      description = "One entry per GPU, up to 32.";
      type = lib.types.listOf (
        lib.types.submodule {
          options = {
            pci = lib.mkOption {
              type = lib.types.strMatching "[0-9a-fA-F]{4,8}:[0-9a-fA-F]{2}:[01][0-9a-fA-F]\\.[0-7]";
              example = "0000:01:00.0";
              description = ''
                PCI address of the GPU, as `lspci -D -d 10de:` or
                `nvidia-smi --query-gpu=pci.bus_id --format=csv` prints it.
              '';
            };
            payload = lib.mkOption {
              type = lib.types.path;
              example = lib.literalExpression "./gpu0.bin";
              description = ''
                Payload for this GPU: the `<name>-loader.bin` that Vix Editor saves next to an edited copy,
                or the output of `nvbios normalize`. In a flake it must be tracked by git.
              '';
            };
            size = lib.mkOption {
              type = lib.types.ints.between 512 4194304;
              example = 1048576;
              description = ''
                Size of the payload in bytes (`stat -c %s gpu0.bin`). The driver reads it from a module
                option, and the build stops with the right value when it does not match.
              '';
            };
          };
        }
      );
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = config.hardware.nvidia.enabled;
        message = ''
          ${prefix}: the NVIDIA driver is not enabled. Add "nvidia" to services.xserver.videoDrivers
          (also on a headless system) or enable hardware.nvidia.datacenter.
        '';
      }
      {
        assertion = config.hardware.nvidia.open == true;
        message = "${prefix} patches NVIDIA's open kernel modules: set hardware.nvidia.open = true.";
      }
      {
        assertion = open != null;
        message = "${prefix}: NVIDIA ${version} has no open kernel modules in nixpkgs.";
      }
      {
        assertion = lib.versionAtLeast version "615";
        message = ''
          ${prefix}: NVIDIA ${version} is older than 615, whose GSP firmware has no VBIOS override.
          Set ${prefix}.driverPackage to a 615 or newer driver: nvidiaPackages.stable on
          nixos-unstable, or nvidiaPackages.mkDriver on NixOS 26.05 (see the loader's README).
        '';
      }
      {
        assertion = devices != [ ] && builtins.length devices <= 32;
        message = "${prefix}: list between 1 and 32 GPUs in ${prefix}.devices.";
      }
      {
        assertion = builtins.length (lib.unique (map (device: device.pci) devices)) == builtins.length devices;
        message = "${prefix}: each PCI address can appear only once in ${prefix}.devices.";
      }
      {
        assertion = builtins.stringLength dwords <= limit && builtins.stringLength binary <= limit;
        message = "${prefix}: the registry options exceed the driver's ${toString limit}-byte limit.";
      }
      {
        assertion =
          occurrences "NVreg_RegistryDwordsPerDevice=" == 1 && occurrences "NVreg_RegistryBinaryFilePerDevice=" == 1;
        message = ''
          ${prefix} writes NVreg_RegistryDwordsPerDevice and NVreg_RegistryBinaryFilePerDevice, and
          another module option line (boot.extraModprobeConfig or hardware.nvidia.moduleParams) sets one
          of them too. The driver keeps only the last value, which would drop the override.
        '';
      }
    ];

    hardware.nvidia.package = driver // {
      inherit open;
    };
    hardware.firmware = [ firmware ];
    boot.extraModprobeConfig = ''
      options nvidia NVreg_RegistryDwordsPerDevice="${dwords}" NVreg_RegistryBinaryFilePerDevice="${binary}"
    '';
    # The driver reads the payload while it probes each GPU, so it must be in the initrd when nvidia loads there.
    boot.initrd.extraFirmwarePaths = lib.mkIf inInitrd (map (device: "${directory}/${device.file}") devices);
  };
}
