{
  description = "Per-process L7 egress inspector, policy/rewrite proxy, AI & DNS guard, and fail-closed File Vault";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in {
      packages = forAllSystems (pkgs:
        let
          pname = "glasstap";
          version = nixpkgs.lib.removeSuffix "\n" (builtins.readFile ./VERSION);
        in {
          default = pkgs.rustPlatform.buildRustPackage {
            inherit pname version;
            src = ./.;
            cargoLock.lockFile = ./Cargo.lock;

            nativeBuildInputs = with pkgs; [
              pkg-config
            ];

            buildInputs = pkgs.lib.optionals pkgs.stdenv.isLinux [
              pkgs.fuse3
            ];

            # Tests that inspect host kernel/network or spawn listeners run in CI;
            # keep flake build reproducible and sandbox-safe.
            doCheck = false;

            meta = with pkgs.lib; {
              description = "Per-process L7 egress inspector, secret-redacting proxy, AI/MCP decoder, and File Vault";
              homepage = "https://correlens.github.io/glasstap/";
              license = licenses.asl20;
              mainProgram = "glasstap";
              platforms = platforms.unix;
            };
          };
        });

      nixosModules.default = { config, lib, pkgs, ... }:
        let
          cfg = config.services.glasstap;
        in {
          options.services.glasstap = {
            enable = lib.mkEnableOption "Glasstap L7 egress inspector daemon";
            package = lib.mkOption {
              type = lib.types.package;
              default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
              description = "The glasstap package to use.";
            };
            extraArgs = lib.mkOption {
              type = lib.types.listOf lib.types.str;
              default = [ "start" ];
              description = "Arguments passed to glasstap on startup.";
            };
          };

          config = lib.mkIf cfg.enable {
            systemd.services.glasstap = {
              description = "Glasstap L7 egress inspector";
              wantedBy = [ "multi-user.target" ];
              after = [ "network-online.target" ];
              wants = [ "network-online.target" ];
              serviceConfig = {
                ExecStart = "${cfg.package}/bin/glasstap ${lib.escapeShellArgs cfg.extraArgs}";
                Restart = "on-failure";
                RestartSec = "3s";
                AmbientCapabilities = [ "CAP_NET_ADMIN" ];
                CapabilityBoundingSet = [ "CAP_NET_ADMIN" ];
                NoNewPrivileges = true;
              };
            };
          };
        };
    };
}
