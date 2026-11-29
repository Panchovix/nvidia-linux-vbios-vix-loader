{
  description = "NVIDIA Linux VBIOS Vix Loader: per-GPU VBIOS override for NixOS";

  outputs =
    { self }:
    {
      nixosModules.default = ./packaging/nixos/module.nix;
    };
}
