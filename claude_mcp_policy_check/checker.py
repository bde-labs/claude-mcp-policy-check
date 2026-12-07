from __future__ import annotations

from collections import Counter
import math
import re
import unicodedata
from typing import Any, Callable, Dict, List, Tuple
from .parser import concrete_url, pattern_url, url_matches, DEFAULT_PORTS

REMOTE = {'http', 'sse', 'streamable-http', 'ws'}
BLOCKED = {'ANTHROPIC_API_KEY', 'ANTHROPIC_AUTH_TOKEN', 'AWS_BEARER_TOKEN_BEDROCK', 'HTTPS_PROXY', 'NPM_TOKEN'}
NAME = re.compile(r'^[A-Za-z0-9_-]+$')
TOKEN = re.compile(r'^\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}$')
SETTINGS = ('managedSettings', 'localSettings', 'projectSettings', 'userSettings')
ADMIN = ('managedMcpServers', 'allowManagedMcpServersOnly', 'allowAllClaudeAiMcps', 'allowClaudeInChromeWithManagedMcp')

Finding = Tuple[str, str, str, str]
Server = Dict[str, Any]
AddFinding = Callable[[str, str, str, str], None]


def evaluate_bundle(bundle: Dict[str, Any]) -> Tuple[List[Server], List[Finding]]:
    findings: List[Finding] = []
    error_count = 0
    def add(check: str, loc: str, severity: str, message: str) -> None:
        nonlocal error_count
        findings.append((loc, check, severity, message))
        if severity == 'error':
            error_count += 1
    def timeout(entry: Dict[str, Any], loc: str) -> bool:
        if 'timeout' not in entry: return True
        t = entry['timeout']
        if isinstance(t, bool) or not isinstance(t, (int, float)) or (isinstance(t, float) and not math.isfinite(t)):
            add('invalid-timeout', loc + '.timeout', 'error', 'timeout must be a finite number'); return False
        if t < 1000: add('timeout-below-minimum', loc + '.timeout', 'warning', f'timeout {t} is below 1000 ms and is silently ignored')
        return True
    def strmap(value: Any) -> bool: return isinstance(value, dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in value.items())
    scopes = {k: [] for k in ('managed-mcp', 'managed-settings', 'local', 'project', 'user')}
    declared = {k: set() for k in scopes}
    def standard(section: Dict[str, Any], scope: str, prefix: str) -> None:
        servers = section.get('mcpServers', {})
        if not isinstance(servers, dict):
            add('invalid-mcp-servers-map', prefix, 'error', 'mcpServers must be an object'); return
        for name, entry in sorted(servers.items()):
            declared[scope].add(name); loc = prefix + '.' + name
            if not isinstance(entry, dict): add('invalid-server-entry', loc, 'error', 'server entry must be an object'); continue
            typ = entry.get('type', 'stdio')
            if 'type' not in entry and 'url' in entry:
                add('url-without-type', loc, 'error', "server has 'url' without 'type'; Claude Code reads missing 'type' as 'stdio' and skips it"); continue
            if typ == 'sdk': add('sdk-type-in-config', loc + '.type', 'error', "type 'sdk' is always skipped in config files"); continue
            if not isinstance(typ, str) or typ not in REMOTE | {'stdio'}:
                add('invalid-server-type', loc + '.type', 'error', 'invalid server type'); continue
            valid = timeout(entry, loc)
            fields = [('url', isinstance(entry.get('url'), str) and bool(entry.get('url'))), ('headers', 'headers' not in entry or strmap(entry['headers']))] if typ in REMOTE else [('command', isinstance(entry.get('command'), str) and bool(entry.get('command'))), ('args', 'args' not in entry or isinstance(entry['args'], list) and all(isinstance(x, str) for x in entry['args'])), ('env', 'env' not in entry or strmap(entry['env']))]
            for field, ok in fields:
                if not ok: add('invalid-server-field', loc + '.' + field, 'error', 'invalid server field'); valid = False
            if valid:
                values = [entry['url']] + list(entry.get('headers', {}).values()) if typ in REMOTE else [entry['command']] + entry.get('args', [])
                scopes[scope].append({'name': name, 'scope': scope, 'type': 'http' if typ == 'streamable-http' else typ, 'raw': entry, 'uses': any('${' in v for v in values)})
    for key, scope in [('managedMcp', 'managed-mcp'), ('local', 'local'), ('project', 'project'), ('user', 'user')]:
        if key in bundle: standard(bundle[key], scope, key + '.mcpServers')
    if 'claudeJson' in bundle:
        cj = bundle['claudeJson']; standard(cj, 'user', 'claudeJson.mcpServers')
        projects = cj.get('projects', {})
        if not isinstance(projects, dict): add('invalid-claude-json-projects', 'claudeJson.projects', 'error', 'projects must be an object')
        elif 'projectPath' not in bundle and projects: add('claude-json-project-path-omitted', 'claudeJson.projects', 'note', 'projectPath omitted')
        elif 'projectPath' in bundle:
            path = bundle['projectPath']
            if path not in projects: add('claude-json-project-path-missing', 'claudeJson.projects', 'note', 'projectPath not found')
            elif not isinstance(projects[path], dict): add('invalid-claude-json-projects', 'claudeJson.projects', 'error', 'project must be an object')
            else: standard(projects[path], 'local', 'claudeJson.projects.' + path + '.mcpServers')
    for key in SETTINGS[1:]:
        for field in ADMIN:
            if field in bundle.get(key, {}): add('managed-key-in-unmanaged-scope', key + '.' + field, 'warning', 'managed setting ignored in unmanaged scope')
    managed = bundle.get('managedSettings', {})
    if 'managedMcpServers' in managed:
        entries = managed['managedMcpServers']; base = 'managedSettings.managedMcpServers'
        if not isinstance(entries, dict): add('managed-servers-array-form' if isinstance(entries, list) else 'invalid-managed-servers-shape', base, 'error', 'managedMcpServers must be an object')
        else:
            for name, entry in sorted(entries.items()):
                loc = base + '.' + name; before = error_count
                if any(unicodedata.category(c) in ('Cc', 'Cf') for c in name): add('managed-server-control-char', loc, 'error', 'managedMcpServers values must not contain Unicode control (Cc) or format (Cf) characters')
                if not NAME.fullmatch(name): add('invalid-managed-server-name', loc, 'error', 'managedMcpServers server name must match ^[A-Za-z0-9_-]+$')
                if not isinstance(entry, dict): add('invalid-server-entry', loc, 'error', 'server entry must be an object'); continue
                for field in ('command', 'args', 'env', 'headersHelper'):
                    if field in entry: add('managed-server-forbidden-field', loc + '.' + field, 'error', f"managedMcpServers forbids '{field}'")
                typ = entry.get('type')
                if not isinstance(typ, str) or typ not in {'http', 'sse', 'streamable-http'}: add('invalid-managed-server-type', loc + '.type', 'error', "managedMcpServers type must be 'http', 'sse', or 'streamable-http'")
                if not concrete_url(entry.get('url'), {'https'}): add('managed-server-non-https-url', loc + '.url', 'error', 'managedMcpServers url must be a valid https:// URL (http:// including localhost is rejected)')
                if 'headers' in entry and not strmap(entry['headers']): add('invalid-server-field', loc + '.headers', 'error', 'invalid server field')
                timeout(entry, loc)
                def walk(value: Any, at: str) -> None:
                    if isinstance(value, str):
                        if '${' in value: add('managed-server-env-reference', at, 'error', 'managedMcpServers values must not contain ${VAR} references')
                        if any(unicodedata.category(c) in ('Cc', 'Cf') for c in value): add('managed-server-control-char', at, 'error', 'managedMcpServers values must not contain Unicode control (Cc) or format (Cf) characters')
                    elif isinstance(value, dict):
                        for k, v in sorted(value.items()): walk(k, at + '.' + k); walk(v, at + '.' + k)
                    elif isinstance(value, list):
                        for i, v in enumerate(value): walk(v, at + f'[{i}]')
                walk(entry, loc)
                if error_count == before:
                    scopes['managed-settings'].append({'name': name, 'scope': 'managed-settings', 'type': 'http' if typ == 'streamable-http' else typ, 'raw': entry, 'uses': False})
    effective = []; winners = {}
    active = ('managed-mcp', 'managed-settings') if 'managedMcp' in bundle else ('managed-settings', 'local', 'project', 'user')
    if 'managedMcp' in bundle:
        for scope in ('local', 'project', 'user'):
            for name in sorted(declared[scope]): add('exclusive-control-suppressed', scope + '.' + name, 'note', 'suppressed by managed-mcp.json exclusive control')
    for scope in active:
        for srv in scopes[scope]:
            name = srv['name']; loc = scope + '.' + name
            if name in winners:
                winner = winners[name]; fields = ', '.join(sorted(set(srv['raw']) - set(winner['raw']))) or 'none'
                add('scope-shadowing', loc, 'warning', f"shadowed by {winner['scope']}.{name} without merging (fields only in shadowed entry: {fields})")
            else: winners[name] = srv; effective.append(srv)
    expand_servers(bundle, effective, add)
    evaluate_policy(bundle, effective, add)
    return effective, findings


def expand_servers(bundle: Dict[str, Any], effective: List[Server], add: AddFinding) -> None:
    env = bundle.get('env')
    def expand(value: str, loc: str, remote: bool = False) -> Tuple[str, bool]:
        out = ''; unexpanded = False; pos = 0
        while True:
            start = value.find('${', pos)
            if start < 0: return out + value[pos:], unexpanded
            out += value[pos:start]; end = value.find('}', start + 2)
            token = value[start:] if end < 0 else value[start:end + 1]; m = TOKEN.fullmatch(token)
            if not m or '{' in token[2:]:
                add('unsupported-env-syntax', loc, 'warning', 'unsupported environment variable syntax'); out += token; unexpanded = True
            else:
                var, default = m.groups()
                if remote and var in BLOCKED: add('blocked-credential-env-var', loc, 'error', f"credential variable '{var}' silently expands to empty in remote url/headers")
                elif env is None: out += token; unexpanded = True
                elif var not in env:
                    if default is None: add('unset-env-var', loc, 'warning', f"environment variable '{var}' is unset and has no default"); out += token; unexpanded = True
                    else: out += default
                else:
                    if env[var] == '' and default is not None: add('empty-env-defeats-default', loc, 'warning', f"environment variable '{var}' is empty string and defeats ':-' default")
                    out += env[var]
            if end < 0: return out, unexpanded
            pos = end + 1
    urls = {}
    for srv in effective:
        loc = srv['scope'] + '.' + srv['name']; raw = srv['raw']; typ = srv['type']
        if typ == 'stdio':
            srv['command'] = [expand(raw['command'], loc + '.command')[0]] + [expand(x, loc + f'.args[{i}]')[0] for i, x in enumerate(raw.get('args', []))]
            for key, value in raw.get('env', {}).items(): expand(value, loc + '.env.' + key)
        else:
            value, unexpanded = expand(raw['url'], loc + '.url', True)
            unexpanded = unexpanded or '${' in value
            for key, val in raw.get('headers', {}).items(): expand(val, loc + '.headers.' + key, True)
            parsed = concrete_url(value, {'ws', 'wss'} if typ == 'ws' else {'http', 'https'})
            if (not unexpanded or env is not None) and not parsed: add('invalid-expanded-url', loc + '.url', 'error', f"expanded url '{value}' is not a valid {typ} URL")
            srv['url'] = parsed if not unexpanded else None
            if srv['url']:
                p = srv['url']; key = (p['scheme'], p['userinfo'], p['host'], p['port'] if p['port'] != DEFAULT_PORTS[p['scheme']] else None, p['path'].removesuffix('/'), p['query'], p['has_query'], p['fragment'], p['has_fragment'])
                if key in urls: add('duplicate-endpoint-url', loc, 'warning', 'duplicate endpoint URL matches ' + urls[key])
                else: urls[key] = loc


def evaluate_policy(bundle: Dict[str, Any], effective: List[Server], add: AddFinding) -> None:
    managed = bundle.get('managedSettings', {})
    lists = {}; lock = managed.get('allowManagedMcpServersOnly', False)
    if not isinstance(lock, bool): add('invalid-policy-setting', 'managedSettings.allowManagedMcpServersOnly', 'error', 'allowManagedMcpServersOnly must be a boolean'); lock = False
    for scope in SETTINGS:
        settings = bundle.get(scope, {})
        for listname in ('allowedMcpServers', 'deniedMcpServers'):
            if listname not in settings: continue
            base = scope + '.' + listname; entries = settings[listname]; valid = []; lists[(scope, listname)] = valid
            if not isinstance(entries, list): add('invalid-policy-list', base, 'error', 'policy list must be an array'); continue
            for i, item in enumerate(entries):
                loc = base + f'[{i}]'
                if not isinstance(item, dict) or len(item) != 1 or next(iter(item)) not in {'serverName', 'serverCommand', 'serverUrl'}:
                    add('invalid-policy-entry', loc, 'error', 'policy entry must contain exactly one supported key'); continue
                kind, value = next(iter(item.items())); at = loc + '.' + kind
                if kind == 'serverName': ok = isinstance(value, str) and bool(value) and (bool(NAME.fullmatch(value)) if listname == 'allowedMcpServers' else value == value.strip())
                elif kind == 'serverCommand': ok = isinstance(value, list) and bool(value) and all(isinstance(x, str) and bool(x) for x in value)
                else: ok = pattern_url(value) is not None
                if not ok: add('invalid-policy-' + {'serverName': 'server-name', 'serverCommand': 'server-command', 'serverUrl': 'server-url'}[kind], at, 'error', 'invalid policy value'); continue
                valid.append({'kind': kind, 'value': value, 'pattern': pattern_url(value) if kind == 'serverUrl' else None, 'loc': at, 'base': loc})
    allowkey = 'allowedMcpServers'; denykey = 'deniedMcpServers'
    denied = [e for s in SETTINGS for e in lists.get((s, denykey), [])]
    if lock:
        if ('managedSettings', allowkey) not in lists: add('lock-without-managed-allowlist', 'managedSettings.allowManagedMcpServersOnly', 'warning', 'lock is enabled without a managed allowlist'); allow = None
        else: allow = lists[('managedSettings', allowkey)]
        for scope in SETTINGS[1:]:
            if (scope, allowkey) in lists: add('allowlist-ignored-by-lock', scope + '.' + allowkey, 'note', 'allowlist ignored by managed lock')
    else:
        if ('managedSettings', allowkey) in lists: add('unlocked-managed-allowlist', 'managedSettings.allowedMcpServers', 'warning', 'managedSettings.allowedMcpServers is set without allowManagedMcpServersOnly: true; lower scopes can widen it')
        allow = [e for s in SETTINGS for e in lists.get((s, allowkey), [])] if any((s, allowkey) in lists for s in SETTINGS) else None
    has_url = bool(allow and any(e['kind'] == 'serverUrl' for e in allow)); has_cmd = bool(allow and any(e['kind'] == 'serverCommand' for e in allow))
    for e in allow or []:
        if e['kind'] != 'serverName': continue
        if has_url and has_cmd: add('dead-allowlist-server-name', e['loc'], 'error', f"serverName '{e['value']}' never matches because allowedMcpServers has both serverUrl and serverCommand entries")
        elif has_url: add('dead-allowlist-server-name-remote', e['loc'], 'warning', f"serverName '{e['value']}' cannot match remote servers when serverUrl entries exist")
        elif has_cmd: add('dead-allowlist-server-name-stdio', e['loc'], 'warning', f"serverName '{e['value']}' cannot match stdio servers when serverCommand entries exist")
    def matches(e: Dict[str, Any], srv: Server) -> bool:
        if e['kind'] == 'serverName': return e['value'] == srv['name']
        if e['kind'] == 'serverCommand': return srv['type'] == 'stdio' and e['value'] == srv['command']
        return srv['type'] != 'stdio' and url_matches(e['pattern'], srv.get('url'))
    for e in denied:
        if e['kind'] == 'serverUrl' and e['pattern']['mode'] == 'default':
            for srv in effective:
                p = srv.get('url')
                if p and p['port'] != DEFAULT_PORTS[p['scheme']] and url_matches(e['pattern'], p, True): add('denylist-port-mismatch', e['loc'], 'warning', f"port-default denylist pattern '{e['value']}' misses {srv['scope']}.{srv['name']} on port {p['port']}")
    for srv in effective:
        match = next((e for e in denied if matches(e, srv)), None)
        if match: srv['verdict'], srv['reason'] = 'denied', f"matched {match['base']} {match['kind']}"
        elif srv['scope'] == 'managed-settings': srv['verdict'], srv['reason'] = 'allowed', 'skips allowlist: managedMcpServers'
        elif srv['scope'] == 'managed-mcp' and not srv['uses']: srv['verdict'], srv['reason'] = 'allowed', 'skips allowlist: managed-mcp without ${VAR} outside env'
        elif allow is None: srv['verdict'], srv['reason'] = 'allowed', 'no allowlist active'
        else:
            if srv['scope'] == 'managed-mcp' and srv['uses']: add('managed-mcp-var-triggers-allowlist', srv['scope'] + '.' + srv['name'], 'note', 'managed-mcp.json server uses ${...} outside env and is checked against allowedMcpServers')
            kind = ('serverCommand' if has_cmd else 'serverName') if srv['type'] == 'stdio' else ('serverUrl' if has_url else 'serverName')
            match = next((e for e in allow if e['kind'] == kind and matches(e, srv)), None)
            if match: srv['verdict'], srv['reason'] = 'allowed', f"matched {match['base']} {match['kind']}"
            else: srv['verdict'], srv['reason'] = 'blocked-allowlist', 'no matching allowedMcpServers entry'

def format_report(servers: List[Server], findings: List[Finding]) -> str:
    lines = ['servers:']
    lines += [f"  {s['name']} [{s['scope']}, {s['type']}]: {s['verdict']} ({s['reason']})" for s in servers] or ['  (none)']
    lines += [f'{check} {loc}: {severity}: {message}' for loc, check, severity, message in sorted(findings)]
    counts = Counter(f[2] for f in findings); ids = Counter(f[1] for f in findings)
    summary = f"findings: {counts['error']} errors, {counts['warning']} warnings, {counts['note']} notes"
    if ids: summary += ' (' + ', '.join(f'{k} {ids[k]}' for k in sorted(ids)) + ')'
    return '\n'.join(lines + [summary]) + '\n'
