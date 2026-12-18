"""Crew pool bounds shared by the queue, broker, model gateway and installer."""
import json
import os
from pathlib import Path
import re
import stat
import sys

ROOT = Path('/')
OWNER = 0
ACTIVE = Path('/etc/crew/crew-pool.active.json')
COUNT_KEYS = {'builders', 'reviewers'}
MAX = 99
ROLE = {'b': 'builders', 'r': 'reviewers', 's': 'reviewers'}
NUMBER = re.compile(r'[1-9][0-9]?')


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError('duplicate crew pool key')
    return obj


def parse(raw):
    counts = json.loads(raw, object_pairs_hook=unique)
    if (type(counts) is not dict or counts.keys() != COUNT_KEYS
            or any(type(n) is not int or not 1 <= n <= MAX for n in counts.values())):
        raise ValueError(f'crew pool needs integer builders and reviewers in 1..{MAX}')
    if counts['builders'] + 2 * counts['reviewers'] + 1 > 32:
        raise ValueError('builders + 2 x reviewers + 1 judge exceeds crew-model.socket capacity (32)')
    return counts

def read_counts(path, *, root=ROOT, owner=OWNER, missing=None):
    path = root / path.relative_to('/')
    parents = list(path.parents)
    for parent in reversed(parents[:parents.index(root) + 1]):
        st = parent.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != owner or st.st_mode & 0o022:
            raise ValueError(f'unsafe crew config directory: {parent}')
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        if missing is None:
            raise
        return missing.copy()
    with os.fdopen(fd, 'rb') as f:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != owner or st.st_mode & 0o022 or st.st_nlink != 1:
            raise ValueError(f'unsafe crew config: {path}')
        raw = f.read(1025)
    if len(raw) > 1024:
        raise ValueError(f'oversized crew config: {path}')
    return parse(raw)


def active():
    return read_counts(ACTIVE, root=ROOT, owner=OWNER)


def allows(counts, role, number):
    return NUMBER.fullmatch(number) is not None and int(number) <= counts[ROLE[role]]


def main(args):
    counts = active()
    if not args:
        print(counts['builders'], counts['reviewers'])
        return 0
    slot, = args
    if slot.startswith(('crew-b', 'crew-r')) and allows(counts, slot[5], slot[6:]):
        return 0
    raise ValueError(f'{slot} is not in the active Crew pool')


if __name__ == '__main__':
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, ValueError, RecursionError) as exc:
        sys.exit(f'crew pool: {exc}')
