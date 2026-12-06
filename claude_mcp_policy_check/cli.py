from __future__ import annotations

import sys
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from .parser import load_json
from .checker import evaluate_bundle, format_report

FLAGS: Dict[str, str] = {'--managed-mcp': 'managedMcp', '--managed-settings': 'managedSettings', '--user-settings': 'userSettings', '--project-settings': 'projectSettings', '--local-settings': 'localSettings', '--project': 'project', '--claude-json': 'claudeJson', '--project-path': 'projectPath', '--env-file': 'env'}
CONFIG: Set[str] = {'managedMcp', 'managedSettings', 'userSettings', 'projectSettings', 'localSettings', 'project', 'claudeJson', 'local', 'user'}


def validate(bundle: Dict[str, Any]) -> None:
    if set(bundle) - (CONFIG | {'projectPath', 'env'}) or any(v is None for v in bundle.values()):
        raise ValueError('invalid bundle')
    if not CONFIG.intersection(bundle) or any(not isinstance(bundle[k], dict) for k in CONFIG.intersection(bundle)):
        raise ValueError('invalid configuration')
    if 'claudeJson' in bundle and ('local' in bundle or 'user' in bundle):
        raise ValueError('conflicting configuration')
    if 'projectPath' in bundle and ('claudeJson' not in bundle or not isinstance(bundle['projectPath'], str) or not bundle['projectPath']):
        raise ValueError('invalid project path')
    if 'env' in bundle and (not isinstance(bundle['env'], dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in bundle['env'].items())):
        raise ValueError('invalid environment map')


def run_cli(argv: List[str], read_file: Optional[Callable[[str], bytes]] = None, stdin_bytes: Optional[bytes] = None) -> Tuple[int, str, str]:
    def read(path: str) -> bytes:
        if read_file is not None:
            return read_file(path)
        with open(path, 'rb') as f:
            return f.read(1000001)
    try:
        if not argv:
            raise ValueError('missing arguments')
        bundle: Dict[str, Any] = {}
        if len(argv) == 1 and (not argv[0].startswith('-') or argv[0] == '-'):
            data = (stdin_bytes if stdin_bytes is not None else sys.stdin.buffer.read(1000001)) if argv[0] == '-' else read(argv[0])
            bundle = load_json(data)
        else:
            i = 0
            while i < len(argv):
                flag = argv[i]
                if flag not in FLAGS or FLAGS[flag] in bundle or i + 1 >= len(argv):
                    raise ValueError('invalid arguments')
                value = argv[i + 1]
                if flag != '--project-path' and value == '-':
                    raise ValueError('invalid file path')
                bundle[FLAGS[flag]] = value if flag == '--project-path' else load_json(read(value))
                i += 2
        validate(bundle)
        servers, findings = evaluate_bundle(bundle)
        return (1 if any(f[2] == 'error' for f in findings) else 0, format_report(servers, findings), '')
    except (ValueError, OSError, UnicodeError, RecursionError, TypeError):
        return 2, '', 'error: invalid input or arguments\n'


def main(argv: Optional[List[str]] = None) -> int:
    code, out, err = run_cli(sys.argv[1:] if argv is None else argv)
    sys.stdout.write(out)
    sys.stderr.write(err)
    return code
