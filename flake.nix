{
  description = "Raivana: finds MCP server combinations that can leak private data, and blocks the last step. Offline.";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      inherit (nixpkgs) lib;
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      # The name, version and Python dependencies come from pyproject.toml, so a release changes nothing here.
      inherit (lib.importTOML ./pyproject.toml) project;

      mkRaivana =
        pkgs: extras:
        let
          python = pkgs.python3;
          # "pydantic>=2.6" -> python.pkgs.pydantic. The build checks the version bounds against the wheel.
          toPackage = spec: python.pkgs.${lib.toLower (builtins.head (builtins.match "([A-Za-z0-9_.-]+).*" spec))};
          specs = project.dependencies ++ lib.concatMap (e: project.optional-dependencies.${e}) extras;
        in
        python.pkgs.buildPythonApplication {
          pname = project.name;
          inherit (project) version;
          pyproject = true;

          src = lib.fileset.toSource {
            root = ./.;
            fileset = lib.fileset.unions [
              ./pyproject.toml
              ./README.md
              ./LICENSE
              ./NOTICE
              ./PATENTS.md
              ./src
            ];
          };

          build-system = [ python.pkgs.hatchling ];
          dependencies = map toPackage specs;

          # The full test suite runs in ci.yml. Here: the package imports, and the command finds a known problem offline.
          pythonImportsCheck = [ "raivana" ] ++ lib.optional (lib.elem "mcp" extras) "raivana.mcp_server";
          doInstallCheck = true;
          installCheckPhase = ''
            runHook preInstallCheck
            export HOME="$(mktemp -d)"
            cd "$HOME"
            $out/bin/raivana --version | grep -F "${project.version}"
            echo '{"mcpServers": {
              "files": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/data"]},
              "fetch": {"command": "uvx", "args": ["mcp-server-fetch"]}
            }}' > .mcp.json
            # Exit code 1 alone could also be a crash, so look for the finding too.
            status=0
            $out/bin/raivana scan .mcp.json --fail-on high > scan.txt || status=$?
            cat scan.txt
            test "$status" -eq 1
            grep -F "cross-server lethal trifecta" scan.txt
            runHook postInstallCheck
          '';

          meta = {
            inherit (project) description;
            homepage = project.urls.Homepage;
            license = lib.licenses.asl20;
            mainProgram = "raivana";
          };
        };
    in
    {
      packages = lib.genAttrs systems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          default = mkRaivana pkgs [ ];
          # Adds the MCP server: `nix run .#mcp -- mcp`
          mcp = mkRaivana pkgs [ "mcp" ];
        }
      );

      checks = lib.genAttrs systems (system: self.packages.${system});
    };
}
