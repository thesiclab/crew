#!/usr/bin/python3 -I
"""One socket-activated, peer-authenticated inference connection. Never receives a checkout."""
import asyncio
import fcntl
import json
import os
from pathlib import Path
import pwd
import re
import select
import socket
import struct
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import crew_pool

LIB = Path('/usr/local/lib/crew-separated')
STATE = Path('/run/crew-separated/state')
BODY_LIMIT = 16 << 20
RESULT_LIMIT = 64 << 20
# The dedicated device enrollment, CONNECT allowlist and worker profile are one transport.
GATEWAY_PROVIDER = 'openai-codex'


class ModelUnavailable(PermissionError):
    pass


def route(uid, unit, state=STATE, policy=LIB / 'crew-model-policy.json'):
    account = pwd.getpwuid(uid).pw_name
    slot = account.removeprefix('crew-job-')
    if slot == account:
        raise PermissionError
    try:
        counts = crew_pool.active()
        admitted = slot == 'j1' or (slot[:1] in crew_pool.ROLE and crew_pool.allows(counts, slot[0], slot[1:]))
    except (OSError, ValueError, RecursionError):
        admitted = False
    if not admitted:
        raise PermissionError
    # The root-owned broker writes this assignment while holding the worker's slot lock.
    # Workers cannot write the lease, the policy or any ancestor of either file.
    assignment = json.loads((state / (account + '.json')).read_bytes())
    kind, model = assignment['kind'], assignment['model']
    if not re.fullmatch(r'crew-job-[0-9a-f]{32}\.service', unit) or assignment['unit'] != unit:
        raise PermissionError
    if kind != {'r': 'codex', 's': 'codex-security', 'b': 'build', 'j': 'judge'}[slot[0]]:
        raise PermissionError
    if model not in json.loads(policy.read_bytes())[kind]:
        raise PermissionError
    return model


def inference(body, model):
    # No passthrough for headers, upstream, auth, URLs, attachments, hosted tools or provider options.
    allowed = {'model', 'messages', 'tools', 'tool_choice', 'stream', 'stream_options', 'temperature',
               'max_tokens', 'max_completion_tokens', 'top_p', 'reasoning_effort', 'parallel_tool_calls',
               'frequency_penalty', 'presence_penalty', 'stop', 'store'}
    if not isinstance(body, dict) or body.keys() - allowed or body.get('model') != model.split('/', 1)[1]:
        raise ValueError
    if not isinstance(body.get('messages'), list) or not body['messages']:
        raise ValueError
    for msg in body['messages']:
        if not isinstance(msg, dict) or msg.get('role') not in ('user', 'developer', 'system', 'assistant', 'tool'):
            raise ValueError
        if msg.keys() - {'role', 'name', 'content', 'tool_calls', 'tool_call_id', 'reasoning_content'}:
            raise ValueError
        calls = msg.get('tool_calls', [])
        if not isinstance(calls, list) or any(not isinstance(call, dict)
                or call.keys() - {'id', 'type', 'function'} or call.get('type') != 'function'
                or not isinstance(call.get('function'), dict) or call['function'].keys() != {'name', 'arguments'}
                or not all(isinstance(x, str) for x in call['function'].values()) for call in calls):
            raise ValueError
        content = msg.get('content')
        if isinstance(content, list):
            for part in content:
                if not isinstance(part, dict):
                    raise ValueError
                if part.get('type') == 'text' and part.keys() == {'type', 'text'} and isinstance(part['text'], str):
                    continue
                if part.get('type') == 'image_url' and part.keys() == {'type', 'image_url'}:
                    image = part['image_url']
                    if isinstance(image, dict) and image.keys() <= {'url', 'detail'} and re.fullmatch(
                            r'data:image/(?:png|jpeg|webp|gif);base64,[A-Za-z0-9+/=]+', image.get('url', '')):
                        continue
                raise ValueError
        elif content is not None and not isinstance(content, str):
            raise ValueError
    if not isinstance(body.get('tools', []), list) or any(not isinstance(t, dict) or t.keys() != {'type', 'function'}
            or t['type'] != 'function' or not isinstance(t['function'], dict) for t in body.get('tools', [])):
        raise ValueError
    choice = body.get('tool_choice', 'auto')
    if choice not in ('auto', 'none', 'required') and not (
            isinstance(choice, dict) and choice.keys() == {'type', 'function'} and choice['type'] == 'function'
            and isinstance(choice['function'], dict) and choice['function'].keys() == {'name'}
            and isinstance(choice['function']['name'], str)):
        raise ValueError
    return {**body, 'model': model}


async def native(path, body=None):
    # OMP's auth-gateway resolves the provider and refreshes its own local OMP login.
    # The caller cannot select settings, an executable, environment, cwd, headers or CLI arguments.
    request = {'id': 1, 'path': path}
    if body is not None:
        request['body'] = body
    proc = await asyncio.create_subprocess_exec(str(LIB / 'omp'), 'auth-gateway', 'stdio', cwd='/',
             stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
             limit=RESULT_LIMIT)
    try:
        if not json.loads(await proc.stdout.readline()).get('ready'):
            raise RuntimeError
        proc.stdin.write(json.dumps(request, separators=(',', ':')).encode() + b'\n')
        await proc.stdin.drain()
        proc.stdin.close()
        reply = json.loads(await proc.stdout.readline())
        if reply.get('id') != 1 or type(reply.get('status')) is not int or not 100 <= reply['status'] <= 599:
            raise RuntimeError
        return reply['status'], reply['body']
    finally:
        if proc.returncode is None:
            proc.kill()
        await proc.wait()


async def catalog():
    status, payload = await native('/v1/models')
    if status != 200 or not isinstance(payload, dict) or not isinstance(payload.get('data'), list):
        raise RuntimeError('gateway catalog unavailable')
    return {row['id'] for row in payload['data'] if isinstance(row, dict) and isinstance(row.get('id'), str)}


async def infer_selected(body, current_model):
    # The shipped enrollment, proxy destinations and worker reasoning profile support this transport only.
    # A role grant or a similarly named model at another provider cannot add a transport.
    model = body['model']
    async with asyncio.timeout(30):
        if model.partition('/')[0] != GATEWAY_PROVIDER or model not in await catalog():
            raise ModelUnavailable('selected model unavailable through this gateway')
    if current_model() != model:  # Catalog lookup must not extend a revoked or replaced lease.
        raise PermissionError
    return await native('/v1/chat/completions', body)


def peer(conn):
    pid, uid, _ = struct.unpack('3i', conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    pidfd = conn.getsockopt(socket.SOL_SOCKET, getattr(socket, 'SO_PEERPIDFD', 77))
    try:
        cgroup = Path(f'/proc/{pid}/cgroup').read_text().splitlines()
        # A named v1 hierarchy can coexist with systemd's unified hierarchy.
        cgroup = [row for row in cgroup if not re.fullmatch(r'[1-9][0-9]*:name=[A-Za-z0-9_.-]+:/.*', row)]
        if len(cgroup) != 1 or not cgroup[0].startswith('0::/') or select.select([pidfd], [], [], 0)[0]:
            raise PermissionError
        return uid, Path(cgroup[0][3:]).name
    finally:
        os.close(pidfd)


def admit(conn):
    # One upstream connection per active job. Only root creates and unlinks leases.
    # The service already confines egress; hold the lease through native inference.
    uid, unit = peer(conn)
    route(uid, unit)
    lock = os.open(STATE / (pwd.getpwuid(uid).pw_name + '.json'), os.O_RDONLY | os.O_NOFOLLOW)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        route(uid, unit)
        asyncio.run(handle(socket.socket(fileno=os.dup(conn.fileno()))))
    finally:
        os.close(lock)


def stream_failed(payload):
    for line in payload.splitlines():
        field, sep, value = line.partition(':')
        if sep and field == 'event' and value.strip() == 'error':
            return True
        if sep and field == 'data' and '"error"' in value:
            try:
                frame = json.loads(value)
            except json.JSONDecodeError:
                continue
            if isinstance(frame, dict) and 'error' in frame:
                return True
    return False


async def handle(conn):
    identity = peer(conn)
    reader, writer = await asyncio.open_unix_connection(sock=conn, limit=16384)
    status, result, ctype = 403, b'{"error":"refused"}', 'application/json'
    try:
        uid, unit = identity
        model = route(uid, unit)
        async with asyncio.timeout(15):
            headers = (await reader.readuntil(b'\r\n\r\n')).decode('ascii').split('\r\n')
            if headers[0] != 'POST /v1/chat/completions HTTP/1.1':
                raise PermissionError
            lengths = []
            for line in headers[1:-2]:
                key, value = line.split(':', 1)
                if key.lower() == 'transfer-encoding' or not re.fullmatch(r'[\w-]+', key):
                    raise ValueError
                if key.lower() == 'content-length':
                    lengths.append(value.strip())
            if len(lengths) != 1 or not re.fullmatch(r'[0-9]{1,8}', lengths[0]) or not 0 < int(lengths[0]) <= BODY_LIMIT:
                raise ValueError
            body = inference(json.loads(await reader.readexactly(int(lengths[0]))), model)
        call = asyncio.create_task(infer_selected(body, lambda: route(uid, unit)))
        gone = asyncio.create_task(reader.read(1))
        try:
            done, _ = await asyncio.wait((call, gone), return_when=asyncio.FIRST_COMPLETED)
            if call not in done:
                return
            status, payload = call.result()
            if status == 200:
                if isinstance(payload, str) and body.get('stream') is True:
                    # Native stdio buffers SSE. A provider failure after headers can be a 200 with an error frame.
                    if stream_failed(payload):
                        raise RuntimeError
                    result, ctype = payload.encode(), 'text/event-stream'
                elif isinstance(payload, dict) and 'error' not in payload and isinstance(payload.get('choices'), list):
                    result = json.dumps(payload).encode()
                else:
                    raise RuntimeError
            else:
                result = b'{"error":"model provider refused request"}'
        finally:
            call.cancel()
            gone.cancel()
            await asyncio.gather(call, gone, return_exceptions=True)
    except ModelUnavailable:
        status, result = 403, b'{"error":"selected model unavailable on the enrolled gateway; no fallback"}'
    except (PermissionError, KeyError, FileNotFoundError):
        pass
    except (ValueError, TypeError, UnicodeError, RecursionError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, TimeoutError):
        status, result = 400, b'{"error":"invalid inference request"}'
    except (OSError, RuntimeError):
        status, result = 502, b'{"error":"model gateway unavailable"}'
    finally:
        if not writer.is_closing():
            writer.write(f'HTTP/1.1 {status} Response\r\nContent-Type: {ctype}\r\nContent-Length: {len(result)}\r\nConnection: close\r\n\r\n'.encode())
            writer.write(result)
            try:
                await writer.drain()
            except OSError:
                pass
            writer.close()


async def ready():
    # `usage accounts` reports provider and identity metadata, not tokens. Do not log identities.
    accounts = subprocess.run([LIB/'omp','usage','accounts','--json','--no-extensions'],
                              stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,check=True,timeout=30)
    if {a['provider'] for a in json.loads(accounts.stdout)['accounts']} != {GATEWAY_PROVIDER}:
        sys.exit('crew: the gateway needs its dedicated Codex enrollment and no other provider accounts')
    ids = await catalog()
    required = {model for models in json.loads((LIB / 'crew-model-policy.json').read_bytes()).values() for model in models}
    if not all(model.partition('/')[0] == GATEWAY_PROVIDER for model in required):
        sys.exit('crew: policy requires a provider unsupported by this gateway transport')
    if not required <= ids:
        sys.exit('crew: gateway catalog lacks a required model')
    print('crew Codex enrollment and model catalog ready (no upstream inference performed)')


if __name__ == '__main__':
    if os.getuid() != pwd.getpwnam('crew-model').pw_uid or os.getuid() == 0:
        sys.exit('crew: wrong gateway identity')
    if sys.argv[1:] == ['admit']:
        with socket.socket(fileno=os.dup(0)) as conn:
            try:
                admit(conn)
            except (OSError, KeyError, ValueError, RecursionError):
                try:
                    conn.sendall(b'HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
                except OSError:
                    pass  # the refused client already hung up; the refusal stands and the unit must not fail
        sys.exit(0)
    if sys.argv[1:] == ['ready']:
        asyncio.run(ready())
    else:
        sys.exit(2)
