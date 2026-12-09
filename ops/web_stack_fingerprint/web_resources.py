"""Version evidence from explicitly linked, bounded public source maps."""
import json
import re
from urllib.parse import urljoin
from fingerprint import public_url, same_origin, valid_url

ALIASES = {'react': 'React', 'vue': 'Vue.js', 'jquery': 'jQuery', 'next': 'Next.js', '@angular/core': 'Angular', 'moment': 'Moment.js', 'jquery-validation': 'jquery-validation'}

def source_map_url(script):
    import base64
    content = base64.b64decode(script.get('body_b64', '')).decode('utf-8', errors='replace')
    matches = re.findall(r'(?m)[#@]\s*sourceMappingURL\s*=\s*([^\s*]+)', content[-16384:])
    value = script.get('source_map') or (matches[-1] if matches else None)
    if not isinstance(value, str): return None
    try:
        url = urljoin(script['url'], value)
        return url if valid_url(url, 4096) and same_origin(script['url'], url) else None
    except ValueError: return None

def source_map_versions(raw, map_url, script_url):
    if len(raw) > 2 * 1024 * 1024: return []
    try: data = json.loads(raw)
    except (ValueError, UnicodeError): return []
    if not isinstance(data, dict) or data.get('version') != 3: return []
    sources, contents = data.get('sources'), data.get('sourcesContent')
    if not isinstance(sources, list) or not isinstance(contents, list): return []
    found = []
    for path, content in list(zip(sources, contents))[:2000]:
        if not isinstance(path, str) or not path.endswith('/package.json') or not isinstance(content, str) or len(content) > 65536: continue
        try: package = json.loads(content)
        except ValueError: continue
        if not isinstance(package, dict): continue
        name, version = package.get('name'), package.get('version')
        if not isinstance(name, str) or not re.fullmatch(r'[@a-zA-Z0-9._/-]{1,120}', name): continue
        if not isinstance(version, str) or not re.fullmatch(r'[0-9][a-zA-Z0-9.+_-]{0,79}', version): continue
        found.append({'name': ALIASES.get(name, name), 'version': version, 'categories': ['JavaScript libraries'],
            'evidence': [{'source': 'source_map', 'kind': 'source_map', 'signal': 'embedded_package_json',
                         'resource': public_url(script_url), 'map': public_url(map_url), 'version': version}]})
        if len(found) >= 50: break
    return found
