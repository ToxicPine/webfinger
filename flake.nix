{
  description = "WebFinger responder served as a Tailscale Service";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    go2nix = {
      url = "github:numtide/go2nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    nix2container = {
      url = "github:nlewo/nix2container";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  # Evaluating `webfinger` or `image` needs go2nix's resolver, a Nix plugin
  # that only loads into the exact Nix it was built against. `nix` below is that
  # Nix with the plugin preloaded, so builds work whatever Nix the host runs:
  #
  #   nix run .#nix -- build .#image
  outputs =
    {
      self,
      nixpkgs,
      go2nix,
      nix2container,
    }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f system nixpkgs.legacyPackages.${system});
      uid = 65532;
    in
    {
      packages = forAllSystems (
        system: pkgs:
        let
          go = pkgs.go_1_27;
          goEnv = go2nix.lib.mkGoEnv {
            inherit go;
            inherit (pkgs) callPackage;
            go2nix = go2nix.packages.${system}.go2nix;
            # Pure Go throughout, the standard library included: a static binary.
            goEnv.CGO_ENABLED = "0";
          };

          requirePlugin =
            drv:
            if builtins ? resolveGoPackages then
              drv
            else
              throw "go2nix's plugin is not loaded; build with: nix run .#nix -- build .#<package>";

          webfinger = requirePlugin (
            goEnv.buildGoApplication {
              pname = "webfinger";
              version = "0.1.0";
              src = pkgs.lib.fileset.toSource {
                root = ./.;
                fileset = pkgs.lib.fileset.unions [
                  ./go.mod
                  ./go.sum
                  ./cmd
                  ./internal
                ];
              };
              goLock = ./go2nix.toml;
              subPackages = [ "./cmd/webfinger" ];
              # Compile out Tailscale's log uploader (logtail) altogether.
              tags = [ "ts_omit_logtail" ];
              ldflags = [
                "-s"
                "-w"
              ];
            }
          );

          # Writable state for tsnet and the database; mount a volume here.
          stateDirs = pkgs.runCommand "webfinger-dirs" { } "mkdir -p $out/var/lib/webfinger $out/tmp";
        in
        {
          inherit webfinger;
          default = webfinger;

          image = nix2container.packages.${system}.nix2container.buildImage {
            name = "webfinger";
            tag = webfinger.version;
            copyToRoot = [
              pkgs.cacert # trust roots for api.tailscale.com
              stateDirs
            ];
            perms = [
              {
                path = stateDirs;
                regex = "/var/lib/webfinger";
                mode = "0700";
                inherit uid;
                gid = uid;
              }
              {
                path = stateDirs;
                regex = "/tmp";
                mode = "1777";
              }
            ];
            config = {
              Entrypoint = [ "${webfinger}/bin/webfinger" ];
              User = "${toString uid}:${toString uid}";
              Env = [
                "WEBFINGER_TS_STATE_DIR=/var/lib/webfinger/tailscale"
                "WEBFINGER_DB_PATH=/var/lib/webfinger/accounts.db"
              ];
              Volumes."/var/lib/webfinger" = { };
            };
          };

          # The resolver runs `go list` with a baked-in toolchain and
          # GOTOOLCHAIN=local, so it must carry the build's Go.
          go2nix-plugin = go2nix.packages.${system}.go2nix-nix-plugin.override {
            pkgs = pkgs // {
              inherit go;
            };
          };

          # The plugin builds against nixVersions.nix_2_34 from these pkgs; use
          # the same Nix to evaluate. It talks to the host's daemon as usual.
          nix = pkgs.writeShellScriptBin "nix" ''
            exec ${pkgs.nixVersions.nix_2_34}/bin/nix \
              --option plugin-files ${
                self.packages.${system}.go2nix-plugin
              }/lib/nix/plugins/libgo2nix_plugin.so \
              "$@"
          '';
        }
      );

      devShells = forAllSystems (
        system: pkgs: {
          default = pkgs.mkShell {
            packages = [
              pkgs.go_1_27
              go2nix.packages.${system}.go2nix
              self.packages.${system}.nix
            ];
          };
        }
      );
    };
}
