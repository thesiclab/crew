"""Deterministic model replies for the offline tests; never installed."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def git(repo, *args):
    return subprocess.check_output(['/usr/bin/git', '-C', repo, *args])


def finding(category, claim):
    return (f'ID: F1\nWHERE: value.txt:1\nCLAIM: {claim}\n'
            'FAILS WHEN: The sample is displayed.\nSEVERITY: Important\nCONFIDENCE: high\n'
            f'CATEGORY: {category}\nCODE:\n> built\n')


def main(args):
    home = Path.home()
    if args == ['doctor']:
        print('{"unified":1,"named_v1":[],"other":0}')
        return 0
    if args[0] == 'ledger':
        return subprocess.call([sys.executable, '-I', __file__.replace('crew-request.py', 'bin/review-rounds'),
                                '--ledger', str(home / 'rounds.tsv'), *args[1:]])
    op, kind, _, model, _, sha, stage, partial, *patch = args
    assert op == 'job'
    admitted = json.loads(Path(__file__).with_name('crew-model-policy.json').read_bytes())[kind]
    catalog = json.loads(Path(__file__).with_name('fixture-catalog.json').read_bytes())
    if model not in admitted or model not in catalog:
        print('fixture broker: exact selected model not available', file=sys.stderr)
        return 69
    with (home / 'selected-models').open('a') as f:
        f.write(f'{kind} {model}\n')
    stage, partial = Path(stage), Path(partial)
    partial.touch()
    prompt = (stage / 'prompt.md').read_text()
    if kind == 'judge':
        with (home / 'judge-calls').open('a') as f:
            if 'Decide ONE thing' in prompt:
                f.write('in\n')
                print('DECISION: ESCALATE\nREASON: changes sample behavior\nPROVENANCE: CLEAR')
            elif 'round 2: ISSUE only' in prompt:
                f.write('out2\n')
                print('TRIAGE: S:F1 | ISSUE | security | Document the edge case')
            else:
                f.write('out1\n')
                print('TRIAGE: C:F1 | FIX | bug | Match the requested value')
                print('TRIAGE: S:F1 | ISSUE | security | Document the edge case')
        return 0
    with (home / 'model-calls').open('a') as f:
        f.write(f'{kind} {sha}\n')
    repo = stage / 'repo'
    assert git(repo, 'rev-parse', 'HEAD').decode().strip() == sha
    if kind == 'build':
        patch, diagnostics, result = map(Path, patch[:3])
        if (home / 'fail-build').exists():
            result.write_text('125')
            return 42
        diagnostics.touch()
        change = 'final\n' if 'Fix exactly the selected findings' in prompt else 'built\n'
        with tempfile.TemporaryDirectory() as tmp:
            git(repo, 'clone', '-q', '--no-hardlinks', '--', str(repo), tmp)
            (Path(tmp) / 'value.txt').write_text(change)
            patch.write_bytes(git(tmp, 'diff', '--binary', '--full-index', 'HEAD', '--'))
        result.write_text('0')
        print('Updated the sample.\n\n## Sources\n\nnone')
    else:
        (stage / '.review-complete').touch()
        if kind == 'codex-security' and (home / 'no-security-answer').exists():
            all_blank = '   \n'
            sys.stdout.write(all_blank)
            return 0
        first = (repo / 'value.txt').read_text() == 'built\n'
        is_security = kind == 'codex-security'
        if is_security:
            answer = finding('security', 'A future logging change could disclose the sample value')
        elif first:
            answer = finding('bug', 'The value does not match the specification')
        else:
            answer = 'NO FINDINGS\n'
        print(f'=== FINDINGS ===\n{answer}=== END FINDINGS ===\n\nSECURITY: {"yes" if is_security else "no"}')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
