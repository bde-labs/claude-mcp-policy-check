# claude-mcp-policy-check

Claude Code MCP settings can shadow one another or leave servers outside the intended policy.

[![Checks](https://github.com/bde-labs/claude-mcp-policy-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/claude-mcp-policy-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-blue)

This offline linter inspects saved MCP configuration and policy, without reading your live configuration or environment.

## Quickstart

```sh
uvx --from git+https://github.com/bde-labs/claude-mcp-policy-check claude-mcp-policy-check samples/clean-bundle.json
pipx install git+https://github.com/bde-labs/claude-mcp-policy-check
python3 -B -m claude_mcp_policy_check samples/clean-bundle.json
```

The last command prints:

```text
servers:
  org-search [managed-settings, http]: allowed (skips allowlist: managedMcpServers)
  docs-api [project, http]: allowed (matched managedSettings.allowedMcpServers[0] serverUrl)
  local-fs [project, stdio]: allowed (matched managedSettings.allowedMcpServers[1] serverCommand)
findings: 0 errors, 0 warnings, 0 notes
```

Audit a single saved project config:

```sh
python3 -B -m claude_mcp_policy_check --project samples/project-only.mcp.json
```

```text
servers:
  docs [project, http]: allowed (no allowlist active)
findings: 0 errors, 0 warnings, 0 notes
```

A bundle is a JSON object with any of `managedMcp`, `managedSettings`, `localSettings`, `projectSettings`, `userSettings`, `local`, `project`, `user`, or `claudeJson`. Use `projectPath` with `claudeJson` for an exact project selection, and `env` for a synthetic string-to-string environment map. Alternatively, pass explicit `--managed-mcp`, `--managed-settings`, `--local-settings`, `--project-settings`, `--user-settings`, `--project`, `--claude-json`, `--project-path`, and `--env-file` flags. A positional `-` reads a bundle from standard input. Findings produce exit 1 when errors exist; invalid input produces exit 2.

## What it checks

| Severity | Check IDs |
| --- | --- |
| Error | `invalid-mcp-servers-map`, `invalid-claude-json-projects`, `invalid-server-entry`, `url-without-type`, `sdk-type-in-config`, `invalid-server-type`, `invalid-timeout`, `invalid-server-field` |
| Error | `managed-servers-array-form`, `invalid-managed-servers-shape`, `invalid-managed-server-name`, `managed-server-control-char`, `managed-server-forbidden-field`, `invalid-managed-server-type`, `managed-server-non-https-url`, `managed-server-env-reference` |
| Error | `blocked-credential-env-var`, `invalid-expanded-url`, `invalid-policy-setting`, `invalid-policy-list`, `invalid-policy-entry`, `invalid-policy-server-name`, `invalid-policy-server-command`, `invalid-policy-server-url`, `dead-allowlist-server-name` |
| Warning | `timeout-below-minimum`, `managed-key-in-unmanaged-scope`, `scope-shadowing`, `duplicate-endpoint-url`, `unsupported-env-syntax`, `unset-env-var`, `empty-env-defeats-default` |
| Warning | `lock-without-managed-allowlist`, `unlocked-managed-allowlist`, `dead-allowlist-server-name-remote`, `dead-allowlist-server-name-stdio`, `denylist-port-mismatch` |
| Note | `claude-json-project-path-omitted`, `claude-json-project-path-missing`, `exclusive-control-suppressed`, `allowlist-ignored-by-lock`, `managed-mcp-var-triggers-allowlist` |

## Scope and non-goals

The rules reflect Anthropic's published Claude Code MCP documentation as read on 2026-12-05, without live Claude Code runs. The credential variables `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, `AWS_BEARER_TOKEN_BEDROCK`, `HTTPS_PROXY`, and `NPM_TOKEN` are published examples, not an exhaustive set. OAuth, execution of `headersHelper`, plugin manifests, MDM plist and registry parsing, and pinned-env policy expansion are outside the scope of this tool.

## Contributing

Issues, sanitized fixtures, and pull requests are welcome. Run `bash check` offline before submitting changes.

Report bugs or request checks at https://github.com/bde-labs/claude-mcp-policy-check/issues. Ask questions and share fixtures at https://github.com/bde-labs/claude-mcp-policy-check/discussions.
