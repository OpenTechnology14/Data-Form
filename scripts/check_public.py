#!/usr/bin/env python3
"""Fail closed on unexpected tracked files and common private export residue.
A bounded hygiene check, not a substitute for secret scanning or human review.
"""
from pathlib import Path
import json
import re
import subprocess

root = Path(__file__).resolve().parents[1]
allowed = set(json.loads((root / 'public-files.json').read_text()))
tracked = set(subprocess.check_output(['git', 'ls-files'], cwd=root, text=True).splitlines())
assert tracked, 'Stage the candidate before checking the public file set'
assert tracked == allowed, f'File allowlist drift: extra={tracked-allowed}, missing={allowed-tracked}'
patterns = [
    r'/(?:Users|home)/[^/\s]+/',
    r'(?i)AgentWorkflowsPrivate|Content_Creator_Private',
    r'(?i)SUPABASE_SERVICE_ROLE_KEY\s*[:=]\s*[\x22\x27]?[A-Za-z0-9_.-]{12,}',
    r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----',
    r'gh[pousr]_[A-Za-z0-9]{20,}',
]
for rel in sorted(tracked):
    path = root / rel
    assert not path.is_symlink(), f'Symlink rejected: {rel}'
    assert path.stat().st_size < 1_000_000, f'Oversized public file: {rel}'
    if rel == 'scripts/check_public.py':
        continue  # Scanner signatures intentionally name the forbidden residue.
    text = path.read_text()
    for pattern in patterns:
        assert not re.search(pattern, text), f'Private residue pattern in {rel}'
assert json.loads((root / 'package.json').read_text())['license'] == 'Apache-2.0'
assert (root / 'LICENSE').read_text().lstrip().startswith('Apache License')
print(f'PASS: {len(tracked)} allowlisted files; no bounded private residue detected')
