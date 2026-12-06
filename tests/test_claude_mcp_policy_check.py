from __future__ import annotations
import json
import unittest
from claude_mcp_policy_check.cli import run_cli, FLAGS
from claude_mcp_policy_check.parser import concrete_url, load_json, pattern_url

class Tests(unittest.TestCase):
    def run_bundle(self, bundle):
        return run_cli(['-'], stdin_bytes=json.dumps(bundle).encode())
    def report(self, bundle):
        return self.run_bundle(bundle)[1]
    def project(self, entries): return {'project': {'mcpServers': entries}}
    def test_cli_no_args_exits_2(self): self.assertEqual(run_cli([])[0], 2)
    def test_cli_unknown_option_exits_2(self): self.assertEqual(run_cli(['--bogus'])[0], 2)
    def test_cli_missing_flag_values_exit_2(self):
        for flag in FLAGS: self.assertEqual(run_cli([flag])[0], 2)
    def test_cli_duplicate_flag_and_extra_positional_exit_2(self):
        self.assertEqual(run_cli(['--project', 'a', '--project', 'a'], lambda _: b'{}')[0], 2)
        self.assertEqual(run_cli(['a', 'b'])[0], 2)
    def test_cli_mix_bundle_and_flag_exits_2(self): self.assertEqual(run_cli(['a', '--project', 'b'])[0], 2)
    def test_cli_stdin_only_for_bundle_exits_2(self): self.assertEqual(run_cli(['--project', '-'])[0], 2)
    def test_cli_project_path_without_claude_json_exits_2(self): self.assertEqual(self.run_bundle({'project': {}, 'projectPath': 'x'})[0], 2)
    def test_cli_bundle_claude_json_with_local_or_user_exits_2(self):
        for key in ('local', 'user'): self.assertEqual(self.run_bundle({'claudeJson': {}, key: {}})[0], 2)
    def test_cli_unknown_and_null_bundle_keys_and_empty_bundle_exit_2(self):
        for bundle in ({}, {'x': {}}, {'project': None}, {'env': {}}): self.assertEqual(self.run_bundle(bundle)[0], 2)
    def test_parser_strict_json_rejects_bom_invalid_utf8_dups_nan_non_object_oversize(self):
        for data in (b'\xef\xbb\xbf{}', b'\xff', b'{"a":1,"a":2}', b'{"a":NaN}', b'[]', b' ' * 1000001):
            with self.assertRaises((ValueError, UnicodeError)): load_json(data)
    def test_cli_flag_mode_reads_project_only_and_stdin_bundle(self):
        self.assertEqual(run_cli(['--project', 'x'], lambda _: b'{}')[0], 0)
        self.assertEqual(self.run_bundle({'project': {}})[0], 0)
        for path in ('-', '-relative', '--other'):
            code, out, err = run_cli(['--claude-json', 'x', '--project-path', path], lambda _: json.dumps({'projects': {path: {'mcpServers': {'found': {'command': 'x'}}}}}).encode())
            self.assertEqual((code, err), (0, ''))
            self.assertIn('found [local', out)
    def test_entry_accepts_all_valid_transports_and_streamable_http_alias(self):
        entries = {t: {'type': t, 'url': ('ws' if t == 'ws' else 'https') + '://host.example.com'} for t in ('http', 'sse', 'streamable-http', 'ws')}; entries['stdio'] = {'command': 'x'}
        out = self.report(self.project(entries)); self.assertIn('streamable-http [project, http]', out); self.assertIn('0 errors', out)
    def test_entry_flags_url_without_type_and_sdk_type_and_unknown_type(self):
        out = self.report(self.project({'a': {'url': 'x'}, 'b': {'type': 'sdk'}, 'c': {'type': 'bad'}}))
        for check in ('url-without-type', 'sdk-type-in-config', 'invalid-server-type'): self.assertIn(check, out)
    def test_entry_timeout_below_minimum_and_invalid_timeout(self):
        out = self.report(self.project({'a': {'command': 'x', 'timeout': 1}, 'b': {'command': 'x', 'timeout': True}})); self.assertIn('timeout-below-minimum', out); self.assertIn('invalid-timeout', out)
    def test_entry_missing_or_invalid_required_fields(self):
        entries = {
            'empty_stdio': {},
            'bad_cmd': {'command': ''},
            'bad_args': {'command': 'x', 'args': ['ok', 1]},
            'bad_env': {'command': 'x', 'env': {'K': 1}},
            'missing_url': {'type': 'http'},
            'empty_url': {'type': 'sse', 'url': ''},
            'bad_headers': {'type': 'http', 'url': 'https://x.example.com', 'headers': {'X': 1}},
            'not_obj': 'bad',
        }
        out = self.report(self.project(entries))
        for expected in (
            'invalid-server-field project.mcpServers.empty_stdio.command:',
            'invalid-server-field project.mcpServers.bad_cmd.command:',
            'invalid-server-field project.mcpServers.bad_args.args:',
            'invalid-server-field project.mcpServers.bad_env.env:',
            'invalid-server-field project.mcpServers.missing_url.url:',
            'invalid-server-field project.mcpServers.empty_url.url:',
            'invalid-server-field project.mcpServers.bad_headers.headers:',
            'invalid-server-entry project.mcpServers.not_obj:',
        ):
            self.assertIn(expected, out)
    def test_managed_mcp_servers_array_and_non_object_keeps_policy_lists(self):
        for value in ([], 1): self.assertIn('invalid-policy-entry', self.report({'managedSettings': {'managedMcpServers': value, 'allowedMcpServers': [{}]}}))
    def test_managed_mcp_servers_strict_checks_and_partial_drop(self):
        out = self.report({'managedSettings': {'managedMcpServers': {
            'bad.name': {'type': 'stdio', 'command': 'x', 'args': ['a'], 'env': {'A': '1'}, 'headersHelper': 'h', 'url': 'http://localhost:8080', 'headers': {'X': '${V}\x00'}},
            'bad_headers': {'type': 'http', 'url': 'https://x.example.com', 'headers': {'X': 1}},
            'ok': {'type': 'http', 'url': 'https://x.example.com'},
        }}})
        for expected in (
            'invalid-managed-server-name',
            'managed-server-forbidden-field managedSettings.managedMcpServers.bad.name.command:',
            'managed-server-forbidden-field managedSettings.managedMcpServers.bad.name.args:',
            'managed-server-forbidden-field managedSettings.managedMcpServers.bad.name.env:',
            'managed-server-forbidden-field managedSettings.managedMcpServers.bad.name.headersHelper:',
            'invalid-managed-server-type',
            'managed-server-non-https-url',
            'managed-server-env-reference',
            'managed-server-control-char',
            'invalid-server-field managedSettings.managedMcpServers.bad_headers.headers:',
            'ok [managed-settings',
        ):
            self.assertIn(expected, out)
    def test_managed_key_in_unmanaged_settings_scopes_warns_and_ignores(self):
        for scope in ('localSettings', 'projectSettings', 'userSettings'):
            for key in ('managedMcpServers', 'allowManagedMcpServersOnly', 'allowAllClaudeAiMcps', 'allowClaudeInChromeWithManagedMcp'):
                with self.subTest(scope=scope, key=key):
                    out = self.report({scope: {key: {}}})
                    self.assertIn(f'managed-key-in-unmanaged-scope {scope}.{key}:', out)
    def test_claude_json_user_and_local_project_path_exact_match_and_notes(self):
        cj = {'projects': {'x': {'mcpServers': {'local': {'command': 'x'}}}}}; self.assertIn('project-path-omitted', self.report({'claudeJson': cj})); self.assertIn('local [local', self.report({'claudeJson': cj, 'projectPath': 'x'})); self.assertIn('project-path-missing', self.report({'claudeJson': cj, 'projectPath': 'X'}))
    def test_exclusive_control_including_empty_managed_mcp_and_coexistence(self):
        out = self.report({'managedMcp': {}, 'project': {'mcpServers': {'x': {'command': 'x'}}}, 'user': {'mcpServers': {'y': {'command': 'y'}}}, 'managedSettings': {'managedMcpServers': {'org': {'type': 'http', 'url': 'https://org.example.com'}}}})
        self.assertIn('exclusive-control-suppressed project.x:', out)
        self.assertIn('exclusive-control-suppressed user.y:', out)
        self.assertIn('org [managed-settings, http]:', out)
        out_shadow = self.report({'managedMcp': {'mcpServers': {'dup': {'command': 'x'}}}, 'managedSettings': {'managedMcpServers': {'dup': {'type': 'http', 'url': 'https://org.example.com'}}}})
        self.assertIn('dup [managed-mcp, stdio]:', out_shadow)
        self.assertIn('scope-shadowing managed-settings.dup:', out_shadow)
    def test_normal_precedence_and_non_merging_shadowing_skips_invalid_entries(self):
        out = self.report({'local': {'mcpServers': {'x': {}}}, 'project': {'mcpServers': {'x': {'command': 'ok'}}}}); self.assertIn('x [project', out); self.assertNotIn('scope-shadowing', out)
        out2 = self.report({'local': {'mcpServers': {'x': {'command': 'l'}}}, 'project': {'mcpServers': {'x': {'command': 'p', 'args': ['a']}}}, 'user': {'mcpServers': {'x': {'command': 'u', 'env': {'E': '1'}}}}})
        self.assertIn('x [local, stdio]:', out2)
        self.assertIn('scope-shadowing project.x: warning: shadowed by local.x without merging (fields only in shadowed entry: args)', out2)
        self.assertIn('scope-shadowing user.x: warning: shadowed by local.x without merging (fields only in shadowed entry: env)', out2)
    def test_endpoint_url_dedup_normalization_and_distinct_cases(self):
        entries = {
            'a': ('http', 'https://X.example.com:443/mcp/'),
            'b': ('http', 'https://x.example.com/mcp'),
            'c': ('http', 'http://x.example.com:80/'),
            'd': ('http', 'http://X.example.com'),
            'e': ('ws', 'ws://x.example.com:80/'),
            'f': ('ws', 'ws://x.example.com'),
            'g': ('ws', 'wss://x.example.com:443/'),
            'h': ('ws', 'wss://x.example.com'),
            'i': ('http', 'https://x.example.com/Mcp'),
            'j': ('http', 'https://x.example.com/mcp?q=1'),
            'k': ('http', 'https://svc:demo@198.51.100.10/mcp'),
            'l': ('http', 'https://198.51.100.10/mcp'),
            'm': ('http', 'https://x.example.com:8443/mcp'),
        }
        out = self.report(self.project({name: {'type': typ, 'url': url} for name, (typ, url) in entries.items()}))
        duplicates = [line for line in out.splitlines() if line.startswith('duplicate-endpoint-url ')]
        self.assertEqual(duplicates, [
            'duplicate-endpoint-url project.b: warning: duplicate endpoint URL matches project.a',
            'duplicate-endpoint-url project.d: warning: duplicate endpoint URL matches project.c',
            'duplicate-endpoint-url project.f: warning: duplicate endpoint URL matches project.e',
            'duplicate-endpoint-url project.h: warning: duplicate endpoint URL matches project.g',
        ])
    def test_env_expansion_unset_empty_default_defeat_and_broken_url(self):
        out = self.report({'project': {'mcpServers': {'x': {'type': 'http', 'url': '${BASE:-https://x.example.com}', 'headers': {'X': '${MISSING}'}}}}, 'env': {'BASE': ''}}); self.assertIn('invalid-expanded-url', out); self.assertIn('empty-env-defeats-default', out); self.assertIn('unset-env-var', out)
    def test_env_expansion_unexpanded_url_without_env_map_no_false_positive(self):
        self.assertNotIn('invalid-expanded-url', self.report(self.project({'x': {'type': 'http', 'url': '${BASE}/x'}})))
        bundle = {'project': {'mcpServers': {name: {'type': 'http', 'url': 'https://x.example.com/${A}'} for name in ('x', 'y')}}, 'env': {'A': '${B}'}, 'userSettings': {'allowedMcpServers': [{'serverUrl': 'https://x.example.com/*'}]}}
        out = self.report(bundle)
        self.assertEqual(out.count('blocked-allowlist'), 2)
        self.assertNotIn('duplicate-endpoint-url', out)
    def test_env_expansion_blocked_credential_vars_remote_only_ignores_default(self):
        for var in ('ANTHROPIC_API_KEY', 'ANTHROPIC_AUTH_TOKEN', 'AWS_BEARER_TOKEN_BEDROCK', 'HTTPS_PROXY', 'NPM_TOKEN'):
            with self.subTest(var=var):
                ref = '${' + var + ':-demo}'
                bundle = self.project({'x': {'type': 'http', 'url': 'https://x.example.com/' + ref, 'headers': {'X': ref}}, 'y': {'command': 'x', 'env': {'X': ref}}})
                out = self.report(bundle)
                findings = [line for line in out.splitlines() if line.startswith('blocked-credential-env-var ')]
                self.assertEqual(len(findings), 2)
                self.assertIn('project.x.url:', findings[1])
                self.assertIn('project.x.headers.X:', findings[0])
                self.assertNotIn('project.y.env.X:', out)
    def test_env_expansion_fail_closed_nested_and_unclosed_braces(self):
        for value in ('${A${B}}', '${A'): self.assertIn('unsupported-env-syntax', self.report(self.project({'x': {'command': value}})))
    def test_policy_entry_validation_single_key_and_server_name_charsets(self):
        out = self.report({'userSettings': {
            'allowedMcpServers': ['bad', {}, {'serverName': 'a', 'serverUrl': 'https://x.example.com'}, {'unknown': 'a'}, {'serverName': 'bad.name'}, {'serverName': ''}],
            'deniedMcpServers': [{'serverName': 'dot.name'}, {'serverName': ' lead'}, {'serverName': ''}],
        }})
        self.assertEqual(sum(line.startswith('invalid-policy-entry ') for line in out.splitlines()), 4)
        self.assertIn('invalid-policy-server-name userSettings.allowedMcpServers[4].serverName:', out)
        self.assertIn('invalid-policy-server-name userSettings.allowedMcpServers[5].serverName:', out)
        self.assertNotIn('userSettings.deniedMcpServers[0].serverName:', out)
        self.assertIn('invalid-policy-server-name userSettings.deniedMcpServers[1].serverName:', out)
        self.assertIn('invalid-policy-server-name userSettings.deniedMcpServers[2].serverName:', out)
    def test_policy_entry_validation_server_command_and_server_url_fail_closed(self):
        out = self.report({'userSettings': {'allowedMcpServers': [{'serverCommand': []}, {'serverCommand': ['ok', '']}, {'serverCommand': 'not-list'}, {'serverUrl': 'https://[::1]'}, {'serverUrl': 'https://u@198.51.100.10'}]}})
        self.assertEqual(sum(line.startswith('invalid-policy-server-command ') for line in out.splitlines()), 3)
        self.assertEqual(sum(line.startswith('invalid-policy-server-url ') for line in out.splitlines()), 2)
        for list_name in ('allowedMcpServers', 'deniedMcpServers'):
            with self.subTest(list_name=list_name):
                code, out, err = self.run_bundle({'userSettings': {list_name: [{'serverUrl': 'https://x.example.com:' + '9' * 5000}]}})
                self.assertEqual((code, err), (1, ''))
                self.assertIn('invalid-policy-server-url', out)
        self.assertEqual(pattern_url('https://x.example.com:' + '0' * 5000 + '443')['port'], 443)
        self.assertIsNone(pattern_url('https://x.example.com:65536'))
        long_zero_url = 'https://x.example.com:' + '0' * 5000 + '443/mcp'
        self.assertEqual(concrete_url(long_zero_url, {'https'})['port'], 443)
        self.assertIsNone(concrete_url('https://x.example.com:' + '9' * 5000 + '/mcp', {'https'}))
        self.assertIsNone(concrete_url('https://x.example.com:0/mcp', {'https'}))
        code, out, err = self.run_bundle(self.project({'a': {'type': 'http', 'url': 'https://x.example.com/mcp'}, 'b': {'type': 'http', 'url': long_zero_url}}))
        self.assertEqual((code, err), (0, ''))
        self.assertIn('duplicate-endpoint-url project.b: warning: duplicate endpoint URL matches project.a', out)
        code_bad, out_bad, err_bad = self.run_bundle(self.project({'a': {'type': 'http', 'url': 'https://x.example.com:' + '9' * 5000 + '/mcp'}}))
        self.assertEqual((code_bad, err_bad), (1, ''))
        self.assertIn('invalid-expanded-url project.a.url:', out_bad)
    def test_concrete_url_accepts_ipv6_literals_and_rejects_malformed_brackets(self):
        parsed = concrete_url('http://[::1]:8080/mcp', {'http', 'https'})
        self.assertIsNotNone(parsed)
        self.assertEqual((parsed['scheme'], parsed['host'], parsed['port'], parsed['path']), ('http', '[::1]', 8080, '/mcp'))
        parsed_default = concrete_url('https://[2001:0DB8::0001]/mcp', {'https'})
        self.assertIsNotNone(parsed_default)
        self.assertEqual((parsed_default['host'], parsed_default['port']), ('[2001:db8::1]', 443))
        parsed_userinfo = concrete_url('ws://svc:demo@[::1]:9000/ws', {'ws', 'wss'})
        self.assertIsNotNone(parsed_userinfo)
        self.assertEqual((parsed_userinfo['userinfo'], parsed_userinfo['host'], parsed_userinfo['port']), ('svc:demo', '[::1]', 9000))
        for bad in (
            'http://[]/mcp',
            'http://[::g]/mcp',
            'http://[::1/mcp',
            'http://::1/mcp',
            'http://[::1]extra/mcp',
            'http://[::1]:/mcp',
            'http://[::1]:0/mcp',
            'http://[::1]:65536/mcp',
            'http://[::1]:' + '9' * 5000 + '/mcp',
            'http://[fe80::1%eth0]/mcp',
            'http://[fe80::1%25eth0]/mcp',
            'http://[198.51.100.10]/mcp',
            'http://[::1]@example.com/mcp',
        ):
            with self.subTest(bad=bad):
                self.assertIsNone(concrete_url(bad, {'http', 'https'}))
        code, out, err = self.run_bundle({
            'project': {'mcpServers': {
                'v6a': {'type': 'http', 'url': 'http://[::1]:8080/mcp'},
                'v6b': {'type': 'http', 'url': 'http://[0:0:0:0:0:0:0:1]:8080/mcp/'},
            }},
            'managedSettings': {'managedMcpServers': {
                'org_v6': {'type': 'http', 'url': 'https://[2001:db8::1]:8443/mcp'},
            }},
        })
        self.assertEqual((code, err), (0, ''))
        self.assertIn('v6a [project, http]: allowed', out)
        self.assertIn('org_v6 [managed-settings, http]: allowed', out)
        self.assertIn('duplicate-endpoint-url project.v6b: warning: duplicate endpoint URL matches project.v6a', out)
        self.assertNotIn('invalid-expanded-url', out)
        self.assertNotIn('managed-server-non-https-url', out)
        code_http, out_http, err_http = self.run_bundle({'managedSettings': {'managedMcpServers': {'bad_v6': {'type': 'http', 'url': 'http://[::1]:8080/mcp'}}}})
        self.assertEqual((code_http, err_http), (1, ''))
        self.assertIn('managed-server-non-https-url managedSettings.managedMcpServers.bad_v6.url:', out_http)
        self.assertIsNone(pattern_url('http://[::1]:8080/*'))
    def test_allow_managed_mcp_servers_only_lock_merge_empty_and_all_invalid(self):
        project = {'mcpServers': {'x': {'command': 'x'}}}
        lower = {'allowedMcpServers': [{'serverName': 'x'}]}
        for managed_list in ([], [{'serverName': 'bad.name'}]):
            with self.subTest(managed_list=managed_list):
                out = self.report({'managedSettings': {'allowManagedMcpServersOnly': True, 'allowedMcpServers': managed_list}, 'userSettings': lower, 'project': project})
                self.assertIn('blocked-allowlist', out)
                self.assertIn('allowlist-ignored-by-lock', out)
        out = self.report({'managedSettings': {'allowManagedMcpServersOnly': True}, 'userSettings': lower, 'project': project})
        self.assertIn('lock-without-managed-allowlist', out)
        self.assertIn('no allowlist active', out)
        out = self.report({'managedSettings': {'allowedMcpServers': [{'serverName': 'other'}]}, 'userSettings': lower, 'project': project})
        self.assertIn('unlocked-managed-allowlist', out)
        self.assertIn('matched userSettings.allowedMcpServers[0]', out)
        out = self.report({'managedSettings': {'allowManagedMcpServersOnly': True, 'allowedMcpServers': [{'serverName': 'x'}]}, 'project': project})
        self.assertIn('matched managedSettings.allowedMcpServers[0]', out)
    def test_dead_allowlist_server_name_error_and_transport_warnings(self):
        for entries, expected in (
            ([{'serverUrl': 'https://x.example.com'}, {'serverCommand': ['x']}], 'dead-allowlist-server-name '),
            ([{'serverUrl': 'https://x.example.com'}], 'dead-allowlist-server-name-remote '),
            ([{'serverCommand': ['x']}], 'dead-allowlist-server-name-stdio '),
        ):
            with self.subTest(expected=expected):
                out = self.report({'userSettings': {'allowedMcpServers': [{'serverName': 'x'}] + entries}})
                self.assertIn(expected, out)
    def test_server_command_exact_ordered_match_ignores_env_uses_expanded_cmd(self):
        out = self.report({'project': {'mcpServers': {'x': {'command': '${CMD}', 'args': ['a'], 'env': {'Z': 'v'}}}}, 'env': {'CMD': 'run'}, 'userSettings': {'allowedMcpServers': [{'serverCommand': ['run', 'a']}]}}); self.assertIn('matched userSettings', out)
    def test_server_url_wildcards_fqdn_dot_case_sensitive_path_and_no_fnmatch(self):
        cases = (
            ('https://HOST.example.com./Path', 'HTTPS://*.EXAMPLE.COM./Path', True),
            ('https://host.example.com/path', 'https://*.example.com/Path', False),
            ('https://host.example.com/ab', 'https://*.example.com/a?', False),
            ('https://host.example.com/a?b', 'https://*.example.com/a?b', True),
            ('https://host.example.com/a1', 'https://*.example.com/a[1]', False),
            ('https://host.example.com/a[1]', 'https://*.example.com/a[1]', True),
            ('https://host.example.com?tenant=acme', 'https://host.example.com?tenant=*', True),
            ('https://host.example.com/?tenant=acme', 'https://host.example.com?tenant=*', True),
            ('https://host.example.com?other=acme', 'https://host.example.com?tenant=*', False),
        )
        for url, pattern, matched in cases:
            with self.subTest(url=url, pattern=pattern):
                out = self.report({'project': {'mcpServers': {'x': {'type': 'http', 'url': url}}}, 'userSettings': {'allowedMcpServers': [{'serverUrl': pattern}]}})
                self.assertIn('matched userSettings' if matched else 'blocked-allowlist', out)
    def test_server_url_port_rules_and_denylist_port_mismatch_warning(self):
        out = self.report({'project': {'mcpServers': {'x': {'type': 'http', 'url': 'https://x.example.com:8443/'}}}, 'userSettings': {'deniedMcpServers': [{'serverUrl': 'https://x.example.com/*'}]}})
        self.assertIn('denylist-port-mismatch', out)
        self.assertIn('x [project, http]: allowed', out)
        for pattern, expected in (
            ('https://x.example.com:8443/*', 'matched userSettings.allowedMcpServers[0]'),
            ('https://x.example.com:*/*', 'matched userSettings.allowedMcpServers[0]'),
            ('https://*.example.com/*', 'matched userSettings.allowedMcpServers[0]'),
            ('https://x.example.com/*', 'blocked-allowlist'),
        ):
            with self.subTest(pattern=pattern):
                out2 = self.report({'project': {'mcpServers': {'x': {'type': 'http', 'url': 'https://x.example.com:8443/'}}}, 'userSettings': {'allowedMcpServers': [{'serverUrl': pattern}]}})
                self.assertIn(expected, out2)
    def test_ws_transport_remote_policy_and_has_url_gating(self):
        out = self.report({'project': {'mcpServers': {'x': {'type': 'ws', 'url': 'wss://x.example.com'}}}, 'userSettings': {'allowedMcpServers': [{'serverUrl': 'wss://x.example.com'}]}})
        self.assertIn('matched userSettings', out)
        out_bad = self.report(self.project({'x': {'type': 'ws', 'url': 'https://x.example.com'}}))
        self.assertIn('invalid-expanded-url project.x.url:', out_bad)
        out_gated = self.report({'project': {'mcpServers': {'x': {'type': 'ws', 'url': 'ws://x.example.com'}}}, 'userSettings': {'allowedMcpServers': [{'serverName': 'x'}, {'serverUrl': 'https://other.example.com'}]}})
        self.assertIn('dead-allowlist-server-name-remote', out_gated)
        self.assertIn('x [project, ws]: blocked-allowlist', out_gated)
    def test_managed_mcp_allowlist_skip_and_var_outside_env_exception(self):
        out = self.report({'managedMcp': {'mcpServers': {'static': {'command': 'x', 'env': {'E': '${OK}'}}, 'templated': {'command': '${X}'}, 'denied_srv': {'command': 'bad'}}}, 'userSettings': {'allowedMcpServers': [], 'deniedMcpServers': [{'serverName': 'denied_srv'}]}})
        self.assertIn('static [managed-mcp, stdio]: allowed (skips allowlist:', out)
        self.assertIn('templated [managed-mcp, stdio]: blocked-allowlist', out)
        self.assertIn('managed-mcp-var-triggers-allowlist managed-mcp.templated:', out)
        self.assertIn('denied_srv [managed-mcp, stdio]: denied (matched userSettings.deniedMcpServers[0] serverName)', out)
    def test_bundled_samples_exact_outputs_and_exit_codes(self):
        expected = {
            'clean-bundle.json': 'servers:\n  org-search [managed-settings, http]: allowed (skips allowlist: managedMcpServers)\n  docs-api [project, http]: allowed (matched managedSettings.allowedMcpServers[0] serverUrl)\n  local-fs [project, stdio]: allowed (matched managedSettings.allowedMcpServers[1] serverCommand)\nfindings: 0 errors, 0 warnings, 0 notes\n',
            'env-and-cred-traps.json': "servers:\n  broken-base [project, http]: allowed (no allowlist active)\nblocked-credential-env-var project.broken-base.headers.Authorization: error: credential variable 'ANTHROPIC_AUTH_TOKEN' silently expands to empty in remote url/headers\nunset-env-var project.broken-base.headers.X-Trace: warning: environment variable 'TRACE_ID' is unset and has no default\nempty-env-defeats-default project.broken-base.url: warning: environment variable 'API_BASE_URL' is empty string and defeats ':-' default\ninvalid-expanded-url project.broken-base.url: error: expanded url '/mcp' is not a valid http URL\nfindings: 2 errors, 2 warnings, 0 notes (blocked-credential-env-var 1, empty-env-defeats-default 1, invalid-expanded-url 1, unset-env-var 1)\n",
            'exclusive-control.json': 'servers:\n  corp-static [managed-mcp, stdio]: allowed (skips allowlist: managed-mcp without ${VAR} outside env)\n  corp-templated [managed-mcp, http]: blocked-allowlist (no matching allowedMcpServers entry)\n  org-only [managed-settings, sse]: allowed (skips allowlist: managedMcpServers)\nmanaged-mcp-var-triggers-allowlist managed-mcp.corp-templated: note: managed-mcp.json server uses ${...} outside env and is checked against allowedMcpServers\nscope-shadowing managed-settings.corp-static: warning: shadowed by managed-mcp.corp-static without merging (fields only in shadowed entry: url)\nexclusive-control-suppressed project.suppressed-proj: note: suppressed by managed-mcp.json exclusive control\nfindings: 0 errors, 1 warnings, 2 notes (exclusive-control-suppressed 1, managed-mcp-var-triggers-allowlist 1, scope-shadowing 1)\n',
            'policy-traps.json': "servers:\n  dup-github [local, http]: allowed (matched managedSettings.allowedMcpServers[1] serverUrl)\n  github [local, http]: allowed (matched managedSettings.allowedMcpServers[1] serverUrl)\nduplicate-endpoint-url local.github: warning: duplicate endpoint URL matches local.dup-github\nunlocked-managed-allowlist managedSettings.allowedMcpServers: warning: managedSettings.allowedMcpServers is set without allowManagedMcpServersOnly: true; lower scopes can widen it\ndead-allowlist-server-name managedSettings.allowedMcpServers[0].serverName: error: serverName 'github' never matches because allowedMcpServers has both serverUrl and serverCommand entries\ndenylist-port-mismatch managedSettings.deniedMcpServers[0].serverUrl: warning: port-default denylist pattern 'https://staging.example.com/*' misses local.dup-github on port 8443\ndenylist-port-mismatch managedSettings.deniedMcpServers[0].serverUrl: warning: port-default denylist pattern 'https://staging.example.com/*' misses local.github on port 8443\nscope-shadowing project.github: warning: shadowed by local.github without merging (fields only in shadowed entry: headers)\nfindings: 1 errors, 5 warnings, 0 notes (dead-allowlist-server-name 1, denylist-port-mismatch 2, duplicate-endpoint-url 1, scope-shadowing 1, unlocked-managed-allowlist 1)\n",
            'syntax-and-managed-errors.json': "servers:\n  good-org [managed-settings, http]: allowed (skips allowlist: managedMcpServers)\n  fast-timeout [project, http]: allowed (no allowlist active)\ninvalid-managed-server-name managedSettings.managedMcpServers.bad.name: error: managedMcpServers server name must match ^[A-Za-z0-9_-]+$\nmanaged-server-forbidden-field managedSettings.managedMcpServers.bad.name.command: error: managedMcpServers forbids 'command'\nmanaged-server-control-char managedSettings.managedMcpServers.bad.name.headers.X-Env: error: managedMcpServers values must not contain Unicode control (Cc) or format (Cf) characters\nmanaged-server-env-reference managedSettings.managedMcpServers.bad.name.headers.X-Env: error: managedMcpServers values must not contain ${VAR} references\ninvalid-managed-server-type managedSettings.managedMcpServers.bad.name.type: error: managedMcpServers type must be 'http', 'sse', or 'streamable-http'\nmanaged-server-non-https-url managedSettings.managedMcpServers.bad.name.url: error: managedMcpServers url must be a valid https:// URL (http:// including localhost is rejected)\ntimeout-below-minimum project.mcpServers.fast-timeout.timeout: warning: timeout 500 is below 1000 ms and is silently ignored\nurl-without-type project.mcpServers.missing-type: error: server has 'url' without 'type'; Claude Code reads missing 'type' as 'stdio' and skips it\nsdk-type-in-config project.mcpServers.sdk-entry.type: error: type 'sdk' is always skipped in config files\nfindings: 8 errors, 1 warnings, 0 notes (invalid-managed-server-name 1, invalid-managed-server-type 1, managed-server-control-char 1, managed-server-env-reference 1, managed-server-forbidden-field 1, managed-server-non-https-url 1, sdk-type-in-config 1, timeout-below-minimum 1, url-without-type 1)\n",
            'project-only.mcp.json': 'servers:\n  docs [project, http]: allowed (no allowlist active)\nfindings: 0 errors, 0 warnings, 0 notes\n',
        }
        for name, output in expected.items():
            args = (['--project'] if name == 'project-only.mcp.json' else []) + ['samples/' + name]
            code, stdout, stderr = run_cli(args)
            self.assertEqual(stdout, output)
            self.assertEqual(stderr, '')
            self.assertEqual(code, 1 if 'errors, ' in output and not output.split('findings: ')[1].startswith('0 errors') else 0)
        self.assertEqual(run_cli(['samples/invalid.json'])[0], 2)
