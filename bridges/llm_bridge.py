#!/usr/bin/env python3
"""A local bridge that makes a command-line model look like an OpenAI-compatible server.

    python bridges/llm_bridge.py --port 8765 -- claude -p --tools ""
    python bridges/llm_bridge.py --port 8766 -- codex exec -
    python bridges/llm_bridge.py --port 8767 -- gemini -p

PlaguardsV2 talks to models over HTTP and never starts a program itself. A model you reach through your own login (Claude
Code, Codex CLI, Gemini CLI, or any command that reads a prompt on standard input and writes an answer on standard output)
has no HTTP address, so this script gives it one on your own computer: the dashboard sends it a chat request, the script
writes the conversation to the command's standard input, and the command's output is the answer.

What it does and does not do:
- The command is fixed when the bridge starts (everything after `--`). A request can only supply text for the command's
  standard input: it never becomes part of the command line, and no shell is used.
- It listens on 127.0.0.1 only. Another address needs --token, and then every request must carry it (a Bearer token).
- A request with an Origin header (a web page in a browser) or a Host header that is not the address it listens on is
  refused, so a page you visit cannot drive it.
- One request runs at a time; a request is limited in size and in time; the command is stopped when the time is up.
- The text sent to the command is whatever the dashboard sends: the findings and the deobfuscated script of an analysis,
  which is the content of a file you are investigating. A command that is an agent can act on what it reads, so start it
  with its tools turned off (for Claude Code: --tools ""), and see the README before you use an account this way.

Add it in PlaguardsV2 under Settings, AI assistant, from the preset for the command, or as "Any OpenAI-compatible endpoint"
with the address http://127.0.0.1:<port>/v1 and any model name.
"""
from __future__ import annotations

import argparse
import hmac
import json
import re
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY = 4 * 1024 * 1024
MAX_PROMPT_CHARS = 400_000
MAX_OUTPUT_BYTES = 1024 * 1024
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def flatten(messages: list) -> str:
    """The conversation as one text for a command that takes a single prompt."""
    parts = []
    for message in messages:
        role = str(message.get("role", "user"))
        content = message.get("content", "")
        if isinstance(content, list):
            content = "".join(p.get("text", "") for p in content if isinstance(p, dict))
        label = {"system": "Instructions", "assistant": "Earlier answer"}.get(role, "Request")
        parts.append(f"{label}:\n{content}")
    return "\n\n".join(parts)


def run_command(argv: list[str], prompt: str, timeout: float) -> tuple[int, str, str]:
    """(exit code, output, error text). No shell; the prompt goes to standard input only."""
    try:
        done = subprocess.run(argv, input=prompt.encode("utf-8"), capture_output=True, timeout=timeout, check=False)
    except FileNotFoundError:
        return 127, "", f"command not found: {argv[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"the command did not finish within {int(timeout)} seconds"
    return (done.returncode, done.stdout[:MAX_OUTPUT_BYTES].decode("utf-8", "replace"),
            done.stderr[:2000].decode("utf-8", "replace"))


def make_handler(argv: list[str], token: str, host: str, timeout: float, name: str):
    lock = threading.Lock()
    allowed_hosts = {"localhost", "127.0.0.1", "[::1]", host.lower()}

    class Handler(BaseHTTPRequestHandler):
        server_version = "PlaguardsV2Bridge"
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):                  # the request line has no secret, but nothing is gained by logging it
            pass

        def _send(self, status: int, payload: dict) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _error(self, status: int, message: str) -> None:
            self._send(status, {"error": {"message": _CONTROL.sub(" ", message)[:300], "type": "bridge_error"}})

        def _allowed(self) -> bool:
            if self.headers.get("Origin"):
                self._error(403, "A request from a web page is refused.")
                return False
            if (self.headers.get("Host") or "").rsplit(":", 1)[0].lower() not in allowed_hosts:
                self._error(400, "Unknown host name.")
                return False
            if token and not hmac.compare_digest((self.headers.get("Authorization") or "").encode(), f"Bearer {token}".encode()):
                self._error(401, "The token is missing or wrong.")
                return False
            return True

        def do_GET(self):
            if self.path == "/health":
                return self._send(200, {"status": "ok"})
            if not self._allowed():
                return None
            if self.path.rstrip("/") == "/v1/models":
                return self._send(200, {"object": "list", "data": [{"id": name, "object": "model", "owned_by": "bridge"}]})
            return self._error(404, "Not found.")

        def do_POST(self):
            if not self._allowed():
                return None
            if self.path.rstrip("/") != "/v1/chat/completions":
                return self._error(404, "Not found.")
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                return self._error(411, "A length is needed.")
            if length > MAX_BODY:
                return self._error(413, "The request is too large.")
            try:
                data = json.loads(self.rfile.read(length).decode("utf-8"))
                messages = data["messages"]
                assert isinstance(messages, list) and messages
            except (ValueError, KeyError, AssertionError, UnicodeDecodeError):
                return self._error(400, "The request is not a chat request.")
            prompt = flatten([m for m in messages if isinstance(m, dict)])
            if len(prompt) > MAX_PROMPT_CHARS:
                return self._error(413, "The conversation is too long for the bridge.")
            started = time.time()
            if not lock.acquire(timeout=timeout):
                return self._error(503, "The bridge is busy.")
            try:
                code, output, error = run_command(argv, prompt, timeout)
            finally:
                lock.release()
            if code == 124:
                return self._error(504, error)
            if code != 0 or not output.strip():
                return self._error(502, f"The command failed (exit {code}). {error.strip()[:200]}")
            return self._send(200, {
                "id": f"bridge-{int(started * 1000)}", "object": "chat.completion", "created": int(started),
                "model": str(data.get("model") or name),
                "choices": [{"index": 0, "message": {"role": "assistant", "content": output.strip()}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}})

    return Handler


def make_server(argv: list[str], host: str = "127.0.0.1", port: int = 8765, token: str = "", timeout: float = 300.0):
    """The server, not yet serving. `port` 0 picks a free one (server.server_address says which)."""
    if host not in ("127.0.0.1", "localhost", "::1") and not token:
        raise SystemExit("An address other than this computer's needs --token.")
    name = re.sub(r"[^A-Za-z0-9._-]+", "-", argv[0].rsplit("/", 1)[-1].rsplit("\\", 1)[-1])[:40] or "command"
    return ThreadingHTTPServer((host, port), make_handler(argv, token, host, timeout, name))


def main(argv: list[str] | None = None) -> int:
    args_in = list(sys.argv[1:] if argv is None else argv)
    if "--" not in args_in:
        print("Usage: llm_bridge.py [--host H] [--port N] [--token T] [--timeout S] -- COMMAND [ARGS...]", file=sys.stderr)
        return 2
    split = args_in.index("--")
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--token", default="")
    parser.add_argument("--timeout", type=float, default=300.0)
    args = parser.parse_args(args_in[:split])
    command = args_in[split + 1:]
    if not command:
        print("No command after --", file=sys.stderr)
        return 2
    server = make_server(command, args.host, args.port, args.token, args.timeout)
    print(f"Bridge for `{' '.join(command)}` on http://{args.host}:{server.server_address[1]}/v1 (Ctrl+C stops it)", file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
