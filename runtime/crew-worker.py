#!/usr/bin/python3 -I
"""Entry points run *inside* the unprivileged job root. Nothing here runs as root."""
import asyncio
import functools
import json
import os
from pathlib import Path
import resource
import shutil
import stat
import subprocess
import sys
import tempfile

LIB = Path('/usr/local/lib/crew-separated')
WORK = Path('/work')
MODEL_SOCKET = '/run/crew-model.sock'


async def relay(slot, reader, writer):
    """OMP speaks HTTP on its private loopback; the remote endpoint is fixed."""
    async def copy(src, dst):
        while chunk := await src.read(65536):
            dst.write(chunk)
            await dst.drain()
        dst.write_eof()

    try:
        # OMP discovers models and local services with concurrent GETs before its first
        # inference. Those are not model requests and must never claim the job's lease.
        async with asyncio.timeout(10):
            first = await reader.readline()
        if first != b'POST /v1/chat/completions HTTP/1.1\r\n':
            if first:
                writer.write(b'HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
                await writer.drain()
            return
        # OMP may issue concurrent inference requests. Queue only in the credentialless
        # worker; the gateway independently enforces its one-active-inference lease.
        async with slot:
            inbound, remote = await asyncio.open_unix_connection(MODEL_SOCKET)
            try:
                remote.write(first)
                async with asyncio.TaskGroup() as group:
                    upload = group.create_task(copy(reader, remote))
                    try:
                        await copy(inbound, writer)
                    finally:
                        upload.cancel()
            finally:
                remote.close()
                await remote.wait_closed()
    except* (OSError, ValueError, TimeoutError):
        pass
    finally:
        writer.close()


def import_checkout():
    # Extract only inside the unprivileged worker root, before granting the model socket.
    return subprocess.run(['/usr/bin/tar', '-xf', '-', '--no-same-owner', '--no-same-permissions'],
                          cwd=WORK).returncode


async def run_omp(kind, selected, duration):
    home = Path(tempfile.mkdtemp())
    agent = home / 'agent'
    agent.mkdir(mode=0o700)
    async with await asyncio.start_server(functools.partial(relay, asyncio.Lock()), '127.0.0.1', 0) as server:
        port = server.sockets[0].getsockname()[1]
        model_id = selected.split('/', 1)[1]
        # A public marker satisfies the client library; Unix peer identity is the credential.
        provider = {'api': 'openai-completions', 'baseUrl': f'http://127.0.0.1:{port}/v1',
                    'apiKey': 'crew-local-peer', 'compat': {'thinkingFormat': 'openai', 'supportsPromptCacheKey': False},
                    'models': [{'id': model_id, 'name': model_id, 'contextWindow': 196608, 'maxTokens': 32768,
                                'reasoning': True, 'thinking': {'mode': 'effort', 'efforts': ['low', 'medium', 'high']}}]}
        (agent / 'models.yml').write_text(json.dumps({'providers': {'crew': provider}}))
        env = {'HOME': str(home), 'PI_CODING_AGENT_DIR': str(agent), 'PATH': '/usr/bin:/bin',
               'TERM': 'dumb', 'CI': '1', 'NO_COLOR': '1', 'LC_ALL': 'C.UTF-8'}
        cwd = home if kind == 'judge' else WORK / 'repo'
        args = [str(LIB / 'omp'), '-p', '--model', 'crew/' + model_id, '--thinking', 'medium', '--offline', '--no-title']
        if kind == 'judge':
            args += ['--no-tools', '--no-session', '--no-skills', '--no-extensions']
        else:
            args += ['--approval-mode', 'yolo', '--session-dir', str(WORK / 'session')]
        if duration:
            args += ['--max-time', duration]
        proc = await asyncio.create_subprocess_exec(*args, '--cwd', str(cwd), '@' + str(WORK / 'prompt.md'),
                                                     cwd=cwd, env=env, stdin=subprocess.DEVNULL)
        try:
            return await proc.wait()
        finally:
            if proc.returncode is None:
                proc.kill()
                await proc.wait()


def partial(kind):
    name = 'summary.md' if kind == 'build' else 'answer.md'
    try:
        fd = os.open(WORK / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY)
    except FileNotFoundError:
        return 0
    with os.fdopen(fd, 'rb') as source:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1 or st.st_size > 4 << 20:
            raise ValueError('refused partial output')
        shutil.copyfileobj(source, sys.stdout.buffer, 65536)
    return 0


def patch(sha):
    # The model controlled .git. Any filter Git invokes stays in the no-egress collector.
    resource.setrlimit(resource.RLIMIT_FSIZE, (64 << 20, 64 << 20))
    git = ['/usr/bin/git', '-c', 'core.hooksPath=/dev/null', '-c', 'core.fsmonitor=',
           '-c', 'core.pager=cat', '-c', 'diff.external=', '-c', 'core.quotePath=false']
    env = {'PATH': '/usr/bin:/bin', 'HOME': '/nonexistent', 'LC_ALL': 'C', 'GIT_CONFIG_NOSYSTEM': '1',
           'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_TERMINAL_PROMPT': '0'}
    subprocess.run(git + ['add', '-A', '--', '.'], cwd=WORK / 'repo', env=env, stdout=subprocess.DEVNULL, check=True)
    # RLIMIT_FSIZE applies to regular files, not the pipe back to the caller. Publish only a complete diff.
    with tempfile.TemporaryFile(dir='/tmp') as output:
        rc = subprocess.run(git + ['diff', '--cached', '--binary', '--full-index', '--no-ext-diff', '--no-textconv',
                                   '--no-color', sha, '--'], cwd=WORK / 'repo', env=env, stdout=output).returncode
        if rc == 0:
            output.seek(0)
            shutil.copyfileobj(output, sys.stdout.buffer, 65536)
        return rc


if __name__ == '__main__':
    if os.geteuid() == 0:
        sys.exit('crew: worker cannot run as root')
    phase, *args = sys.argv[1:]
    if phase == 'partial':
        sys.exit(partial(*args))
    if phase == 'patch':
        sys.exit(patch(*args))
    if phase == 'import':
        sys.exit(import_checkout())
    if phase == 'model':
        sys.exit(asyncio.run(run_omp(*args)))
    sys.exit('crew: unknown worker phase')
