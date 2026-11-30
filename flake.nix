{
  description = "The GhostRack customer CLI";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      releaseId =
        if self ? rev && self ? lastModifiedDate then
          let
            date = builtins.substring 0 8 self.lastModifiedDate;
            time = builtins.substring 8 6 self.lastModifiedDate;
            revision = builtins.substring 0 12 self.rev;
          in
          "${date}T${time}Z-${revision}"
        else
          null;
    in
    {
      packages = nixpkgs.lib.genAttrs systems (system: {
        cli = nixpkgs.legacyPackages.${system}.callPackage ./nix/package.nix {
          src = self;
          inherit releaseId;
        };
      });
    };
}
