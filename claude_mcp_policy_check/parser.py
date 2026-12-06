from __future__ import annotations

import ipaddress
import json
import re
import unicodedata
from typing import Any, Collection, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

DEFAULT_PORTS: Dict[str, int] = {'http': 80, 'https': 443, 'ws': 80, 'wss': 443}
ParsedUrl = Dict[str, Any]
UrlPattern = Dict[str, Any]


def dirty(s: str) -> bool:
    return any(c.isspace() or unicodedata.category(c) in ('Cc', 'Cf') for c in s)


def _parse_port(port: str) -> Optional[int]:
    if not re.fullmatch(r'[0-9]+', port):
        return None
    digits = port.lstrip('0')
    if not digits or len(digits) > 5:
        return None
    number = int(digits)
    if number > 65535:
        return None
    return number


def load_json(data: bytes) -> Dict[str, Any]:
    if len(data) > 1000000 or data.startswith(b'\xef\xbb\xbf'):
        raise ValueError('invalid JSON input')

    def pairs(items: List[Tuple[str, Any]]) -> Dict[str, Any]:
        result: Dict[str, Any] = {}
        for k, v in items:
            if k in result:
                raise ValueError('duplicate key')
            result[k] = v
        return result

    def constant(value: str) -> Any:
        raise ValueError('invalid constant')

    obj = json.loads(data.decode('utf-8'), object_pairs_hook=pairs, parse_constant=constant)
    if not isinstance(obj, dict):
        raise ValueError('expected object')
    return obj


def concrete_url(value: Any, schemes: Collection[str]) -> Optional[ParsedUrl]:
    if not isinstance(value, str) or dirty(value) or '://' not in value:
        return None
    try:
        p = urlsplit(value)
        scheme = p.scheme.lower()
        if scheme not in schemes or not p.netloc:
            return None
        userinfo, sep, authority = p.netloc.rpartition('@')
        if not sep:
            authority, userinfo = p.netloc, ''
        if '@' in userinfo or '[' in userinfo or ']' in userinfo:
            return None
        if authority.startswith('['):
            end = authority.find(']')
            if end < 0:
                return None
            literal = authority[1:end]
            rest = authority[end + 1:]
            if not literal or '%' in literal or '[' in literal or ']' in literal:
                return None
            host = f'[{ipaddress.IPv6Address(literal).compressed}]'
            if rest == '':
                port_num = DEFAULT_PORTS[scheme]
            elif rest.startswith(':'):
                port_num = _parse_port(rest[1:])
                if port_num is None:
                    return None
            else:
                return None
        else:
            if '[' in authority or ']' in authority or authority.count(':') > 1:
                return None
            raw_host, colon, port = authority.partition(':')
            if not raw_host or raw_host == '.' or '..' in raw_host or raw_host.startswith('.') or not re.fullmatch(r'[A-Za-z0-9.-]+', raw_host):
                return None
            host = raw_host.lower()
            if colon:
                port_num = _parse_port(port)
                if port_num is None:
                    return None
            else:
                port_num = DEFAULT_PORTS[scheme]
        return {'scheme': scheme, 'userinfo': userinfo, 'host': host, 'port': port_num, 'path': p.path, 'query': p.query, 'fragment': p.fragment, 'has_query': '?' in value.split('#', 1)[0], 'has_fragment': '#' in value}
    except (ValueError, UnicodeError):
        return None


def pattern_url(value: Any) -> Optional[UrlPattern]:
    if not isinstance(value, str) or not value or dirty(value) or '://' not in value:
        return None
    scheme, rest = value.split('://', 1)
    if not re.fullmatch(r'(?:\*|[A-Za-z*][A-Za-z0-9+.*-]*)', scheme):
        return None
    slash_idx = rest.find('/')
    q_idx = rest.find('?')
    if slash_idx >= 0 and (q_idx < 0 or slash_idx < q_idx):
        authority = rest[:slash_idx]
        path: Optional[str] = rest[slash_idx:]
    elif q_idx >= 0:
        authority = rest[:q_idx]
        path = '/' + rest[q_idx:]
    else:
        authority = rest
        path = None
    if not authority or any(c in authority for c in '@[]') or authority.count(':') > 1:
        return None
    host, colon, port = authority.partition(':')
    if not re.fullmatch(r'[A-Za-z0-9.*_-]+', host) or '..' in host or host.startswith('.'):
        return None
    host = host.lower().removesuffix('.')
    if not host:
        return None
    if colon:
        if port == '*':
            mode, number = 'any', None
        else:
            number = _parse_port(port)
            if number is None:
                return None
            mode = 'exact'
    else:
        mode, number = ('any' if '*' in host else 'default'), None
    return {'scheme': scheme.lower(), 'host': host, 'mode': mode, 'port': number, 'path': path}


def wildcard(pattern: str, value: str) -> bool:
    # Find each literal segment with KMP, advancing through the value once.
    parts = pattern.split('*')
    if len(parts) == 1:
        return pattern == value
    if not value.startswith(parts[0]) or not value.endswith(parts[-1]):
        return False
    start = len(parts[0])
    limit = len(value) - len(parts[-1])
    if start > limit:
        return False
    for part in parts[1:-1]:
        if not part:
            continue
        failure = [0] * len(part)
        matched = 0
        for i in range(1, len(part)):
            while matched and part[i] != part[matched]:
                matched = failure[matched - 1]
            if part[i] == part[matched]:
                matched += 1
            failure[i] = matched
        matched = 0
        while start < limit and matched < len(part):
            while matched and value[start] != part[matched]:
                matched = failure[matched - 1]
            if value[start] == part[matched]:
                matched += 1
            start += 1
        if matched != len(part):
            return False
    return True


def url_matches(pattern: UrlPattern, url: Optional[ParsedUrl], ignore_port: bool = False) -> bool:
    if not url or not wildcard(pattern['scheme'], url['scheme']) or not wildcard(pattern['host'], url['host'].removesuffix('.')):
        return False
    if not ignore_port:
        if pattern['mode'] == 'exact' and pattern['port'] != url['port']:
            return False
        if pattern['mode'] == 'default' and url['port'] != DEFAULT_PORTS[url['scheme']]:
            return False
    path = (url['path'] or '/') + ('?' + url['query'] if url['has_query'] else '')
    return pattern['path'] is None or wildcard(pattern['path'], path)
