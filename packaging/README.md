# Distribution & Registry Onboarding

Repository rename (`Correlens/glasstap`) and signed release pipeline (`.github/workflows/release.yml`, `docs/VERIFY.md`) are in place. Publish to `crates.io` first once `v0.6.0` is pushed, as crate names are immutable and first-come.

## Channel readiness

| Channel | Artifact in repo | External repo / secret required |
|---|---|---|
| **crates.io** | `Cargo.toml` metadata + anchored `include` list | `CARGO_REGISTRY_TOKEN` |
| **Homebrew tap** | `packaging/homebrew/glasstap.rb` | Create `Correlens/homebrew-tap` + `HOMEBREW_TAP_TOKEN` |
| **AUR** | `packaging/aur/PKGBUILD`, `packaging/aur/.SRCINFO` | AUR account + `AUR_SSH_PRIVATE_KEY` (check with `namcap PKGBUILD`) |
| **winget** | `packaging/winget/README.md` | `WINGET_TOKEN` PAT for `microsoft/winget-pkgs` PRs |
| **Nix** | `flake.nix` (`packages.default`, `nixosModules.default`) | None (`nix run github:Correlens/glasstap`) |
| **MCP registries** | `packaging/mcp/server.json`, `packaging/mcp/README.md` | Domain/GitHub verification for `registry.modelcontextprotocol.io` |
| **Claude Code plugin** | Layout below | Create `Correlens/claude-plugins` |

## Claude Code plugin layout (`Correlens/claude-plugins`)

```
Correlens/claude-plugins/
  .claude-plugin/marketplace.json
  plugins/glasstap/
    .claude-plugin/plugin.json
    skills/glasstap/SKILL.md          # copied from skills/glasstap.md
    commands/glasstap.md              # /glasstap egress summary command
    hooks/hooks.json                  # SessionStart & Stop hooks calling local 127.0.0.1:8090 API
```

Install snippet once created:

```text
/plugin marketplace add Correlens/claude-plugins
```

## Note on AUR archive naming

`scripts/package-local.sh` emits `linux-arm64.tar.gz`, while `PKGBUILD` uses Arch's `aarch64` arch identifier. Keep `source_aarch64` pointing to `linux-arm64.tar.gz` (already handled in `publish-packages.yml`) so checksums and filenames match the GitHub Release asset.
