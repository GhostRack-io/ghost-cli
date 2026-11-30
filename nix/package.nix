{
  lib,
  rustPlatform,
  cmake,
  pkg-config,
  makeWrapper,
  bash,
  aws-lc,
  gitMinimal,
  gnutar,
  openssh,
  zstd,
  src,
  releaseId,
}:

rustPlatform.buildRustPackage {
  pname = "ghostrack-cli";
  version = (builtins.fromTOML (builtins.readFile ../Cargo.toml)).package.version;
  inherit src;

  cargoLock = {
    lockFile = ../Cargo.lock;
    # Use Nix's build-time Git fetcher for the shared ghostd source.
    outputHashes."ghostd-client-0.2.0" = "sha256-g2WNfxrW6q09mgToUCDgduNgtzxVbtHb7JW7ZoGT/q4=";
  };
  cargoBuildFlags = [
    "--bin"
    "ghost"
  ];
  nativeBuildInputs = [
    cmake
    pkg-config
    makeWrapper
  ];

  buildInputs = [
    aws-lc
    zstd
  ];

  # Cargo CI runs the workspace tests. Nix CI exercises the installed CLI.
  doCheck = false;

  postInstall = lib.optionalString (releaseId != null) ''
    install -d "$out/lib/ghostrack"
    printf '%s\n' ${lib.escapeShellArg releaseId} > "$out/lib/ghostrack/cli-release"
  '';

  # Use the locked OpenSSH and GNU archive tools. Git and sh are fallbacks.
  postFixup = ''
    wrapProgram "$out/bin/ghost" \
      --prefix PATH : ${lib.makeBinPath [ openssh gnutar zstd ]} \
      --suffix PATH : ${lib.makeBinPath [ gitMinimal bash ]}
  '';

  meta = {
    description = "The GhostRack customer CLI";
    homepage = "https://github.com/GhostRack-io/ghost-cli";
    license = lib.licenses.asl20;
    mainProgram = "ghost";
  };
}
