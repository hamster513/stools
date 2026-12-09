"""Bounded stdio exchange: only the parent process can access external resources."""
import json
import os
import selectors
import signal
import sys
import time

MAX_REPLY = 8 * 1024 * 1024

def request_resource(request):
    print(json.dumps({'resource_request': request}), flush=True)
    raw = sys.stdin.buffer.readline(MAX_REPLY + 1)
    if len(raw) > MAX_REPLY or not raw.endswith(b'\n'): raise ValueError('broker_response_limit')
    result = json.loads(raw)
    if not isinstance(result, dict): raise ValueError('invalid_broker_response')
    return result

def exchange(process, request, fetch, timeout, max_output):
    deadline = time.monotonic() + timeout
    try:
        process.stdin.write(json.dumps(request).encode() + b'\n'); process.stdin.flush()
        pending = b''
        requests = 0
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while time.monotonic() < deadline:
                if not selector.select(min(1, max(0, deadline - time.monotonic()))): continue
                chunk = os.read(process.stdout.fileno(), 65536)
                if not chunk: raise ValueError('broker_closed_without_result')
                pending += chunk
                if len(pending) > max_output: raise ValueError('broker_output_limit')
                while b'\n' in pending:
                    line, pending = pending.split(b'\n', 1)
                    value = json.loads(line)
                    if not isinstance(value, dict): raise ValueError('invalid_broker_message')
                    if 'resource_request' not in value: return value
                    item = value['resource_request']
                    if len(line) > 16384 or not isinstance(item, dict): raise ValueError('invalid_resource_request')
                    requests += 1
                    if requests > 200: raise ValueError('browser_resource_limit')
                    response = fetch(item)
                    encoded = json.dumps(response).encode() + b'\n'
                    if len(encoded) > MAX_REPLY: encoded = b'{"error":"broker_response_limit"}\n'
                    process.stdin.write(encoded); process.stdin.flush()
        raise TimeoutError('browser_broker_timeout')
    finally:
        if process.poll() is None:
            try: os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError: pass
        process.wait(timeout=5)
        process.stdin.close()
        process.stdout.close()
