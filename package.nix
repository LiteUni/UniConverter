{
  lib,
  pkgs,
}: let
  workspacePkg = (lib.importTOML ./Cargo.toml).workspace.package;
  workspaceCrates = builtins.attrNames cargoNix.workspaceMembers;
  crateSrc = name: let
    crateDir = ./crates + "/${name}";
  in
    lib.fileset.toSource {
      root = crateDir;
      fileset = lib.fileset.unions [
        (crateDir + "/Cargo.toml")
        (crateDir + "/src")
      ];
    };
  cargoNix = import ./Cargo.nix {
    inherit pkgs;
    defaultCrateOverrides =
      pkgs.defaultCrateOverrides
      // lib.genAttrs workspaceCrates (
        name: _: {
          RUSTC_BOOTSTRAP = 1;
          src = crateSrc name;
        }
      );
  };
in
  cargoNix.workspaceMembers.clash2sing-box.build.overrideAttrs (old: {
    name = "clash2sing-box-${workspacePkg.version}";

    # buildRustCrate's split "lib" output and the binary reference each other, a cycle Nix rejects
    outputs = ["out"];
    outputDev = ["out"];
    installPhase = ''
      runHook preInstall
      mkdir -p $out/bin
      cp -rP target/bin/* $out/bin/
      runHook postInstall
    '';

    doInstallCheck = true;
    installCheckPhase = ''
      runHook preInstallCheck
      $out/bin/clash2sing-box --version | grep -F "${workspacePkg.version}"
      $out/bin/clash2sing-box convert --help >/dev/null
      runHook postInstallCheck
    '';

    meta =
      old.meta
      // {
        inherit (workspacePkg) description;
        homepage = workspacePkg.repository;
        license = lib.licenses.gpl3Only;
        mainProgram = "clash2sing-box";
        platforms = [
          "x86_64-linux"
          "aarch64-linux"
          "aarch64-darwin"
        ];
      };
  })
