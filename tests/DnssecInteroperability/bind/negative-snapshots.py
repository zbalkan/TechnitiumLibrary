"""Create controlled signature snapshots from BIND-verified signed zones."""
import base64
import re
import sys
from pathlib import Path


def transform(source, owner, algorithm, remove, covered='A', key_tag=None):
    # dnssec-signzone's text output groups inherited owners and wraps signatures.
    lines = source.splitlines(keepends=True)
    starts = [i for i, line in enumerate(lines) if re.match(rf'^{re.escape(owner)}[ \t]', line)]
    if len(starts) != 1:
        raise ValueError(f'Expected exactly one explicit owner: {owner}')
    start = starts[0]
    end = next((i for i in range(start + 1, len(lines)) if lines[i][0] not in ' \t\r\n'), len(lines))
    block = ''.join(lines[start:end])
    pattern = rf'(?m)^[ \t]+\d+[ \t]+(?:IN[ \t]+)?RRSIG[ \t]+{covered}[ \t]+{algorithm}[ \t]+[^\n]*\([^)]*\)[^\n]*\n'
    matches = list(re.finditer(pattern, block))
    if not matches or (covered == 'A' and len(matches) != 1):
        raise ValueError(f'Unexpected algorithm {algorithm} {covered} signature count: {owner}')
    # For NEG03 retain only the DS-matched signature, independently of
    # BIND's signature order. The DNSKEY RRset itself stays unchanged.
    if key_tag is not None:
        tags = [int(m.group().splitlines()[1].split()[2]) for m in matches]
        if tags.count(key_tag) != 1:
            raise ValueError(f'Expected one DS-matched signature: {owner}, {key_tag}')
    for match in reversed(matches):
        signature = match.group()
        parts = signature.splitlines(keepends=True)
        encoded = ''.join(''.join(parts[2:]).split()).removesuffix(')')
        if len(base64.b64decode(encoded, validate=True)) != {18: 2420, 13: 64}[algorithm]:
            raise ValueError(f'Incorrect original signature length: {owner}')
        if remove or (key_tag is not None and int(parts[1].split()[2]) != key_tag):
            replacement = ''
        else:
            offset = len(parts[0]) + len(parts[1]) + len(parts[2]) - len(parts[2].lstrip())
            replacement = signature[:offset] + ('B' if signature[offset] == 'A' else 'A') + signature[offset + 1:]
        block = block[:match.start()] + replacement + block[match.end():]
    return ''.join(lines[:start]) + block + ''.join(lines[end:])


if __name__ == '__main__':
    source, output = map(Path, sys.argv[1:])
    output.mkdir(parents=True, exist_ok=True)
    ds = (source / 'nsec3.ds').read_text().split()
    if len(ds) != 7 or ds[:3] != ['nsec3.test.', 'IN', 'DS'] or ds[4:6] != ['18', '2']:
        raise ValueError('Expected a single ML-DSA SHA-256 DS for nsec3.test')
    key_tag = int(ds[3])
    for name, changes in {
        'nsec': [('www.nsec.test.', 18, False), ('missing.nsec.test.', 18, True)],
        'dual': [('www.dual.test.', 18, True), ('badclassical.dual.test.', 13, False),
                 ('mlonly.dual.test.', 13, True)],
        'nsec3': [('nsec3.test.', 18, False, 'DNSKEY', key_tag)],
        'keydual': [('keydual.test.', 18, True, 'DNSKEY')],
        'classicalds': [('www.classicalds.example.', 18, True)],
    }.items():
        snapshot = (source / f'{name}.zone').read_text()
        for change in changes:
            snapshot = transform(snapshot, *change)
        (output / f'{name}.zone').write_text(snapshot)
