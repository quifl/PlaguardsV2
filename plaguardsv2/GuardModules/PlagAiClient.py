"""Asking a model (AI-2): one request, one answer, over the two protocols providers speak.

`chat` sends a list of messages to the model a profile names and returns its text. The OpenAI chat protocol
(`POST <base>/chat/completions`) is what most hosted providers and every local model server speak; the Anthropic
messages protocol (`POST <base>/v1/messages`) is Anthropic's own. Both come back as the same `Reply`, and every failure
as an `AiError` that says in words what to do about it.

What this never does: follow a redirect (a redirect would carry the key to a host the profile did not name), read more
than a few megabytes of answer, put a key in a message or a log, send anything but the messages it is given, or retry
what cannot succeed (a wrong key, a model that does not exist, a server that is not there). A busy provider (429) or
a failing one (5xx) is asked again twice, after a pause the provider's Retry-After may lengthen to fifteen seconds.
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass

import requests

from .. import __version__
from .PlagAiProfiles import Profile, destination

MAX_RESPONSE_BYTES = 4 * 1024 * 1024
RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})
RETRIES = 2
BACKOFF_SECONDS = (1.0, 3.0)
MAX_RETRY_AFTER = 15.0
CONNECT_TIMEOUT = 10
ANTHROPIC_VERSION = "2023-06-01"
USER_AGENT = f"PlaguardsV2-AI/{__version__}"
PING_PROMPT = "Reply with the single word: pong"
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class AiError(Exception):
    """A failed request. `kind` is one of: config, auth, quota, not_found, rate, server, network, timeout, bad_response,
    refused, too_large. `message` says what happened and what to do, and never holds a key."""

    def __init__(self, kind: str, message: str, status: int | None = None):
        super().__init__(message)
        self.kind, self.message, self.status = kind, message, status


@dataclass
class Reply:
    text: str
    model: str = ""
    finish: str = ""
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    seconds: float = 0.0


def _clean(text: str, limit: int = 300) -> str:
    flat = " ".join(_CONTROL_RE.sub(" ", str(text)).split())
    return flat if len(flat) <= limit else flat[:limit - 1] + "…"


def headers_for(profile: Profile, key: str | None) -> dict:
    """The headers of a request. The key goes where the profile says and nowhere else."""
    found = {"Content-Type": "application/json", "Accept": "application/json", "User-Agent": USER_AGENT}
    found.update({str(k): str(v) for k, v in (profile.headers or {}).items()})
    if profile.kind == "anthropic":
        found["anthropic-version"] = ANTHROPIC_VERSION
    if key:
        if any(c in key for c in "\r\n\x00"):
            raise AiError("config", "The key holds a line break or a control character: paste it again.")
        found[profile.auth_header or ("x-api-key" if profile.kind == "anthropic" else "Authorization")] = (
            key if profile.auth_header or profile.kind == "anthropic" else f"Bearer {key}")
    return found


def url_for(profile: Profile, path: str) -> str:
    base = profile.base_url.rstrip("/")
    if profile.kind == "anthropic":
        base = base.removesuffix("/v1")
        return f"{base}/v1{path}"
    return base + path


def _error_text(body: object) -> str:
    """The provider's own words for what went wrong, from the shapes providers use."""
    if isinstance(body, dict):
        error = body.get("error")
        if isinstance(error, dict):
            return _clean(error.get("message") or error.get("type") or "")
        if isinstance(error, str):
            return _clean(error)
        for name in ("message", "detail", "msg"):
            if isinstance(body.get(name), str):
                return _clean(body[name])
    return ""


def _fail(status: int, body: object, profile: Profile, retry_after: float | None = None) -> AiError:
    said = _error_text(body)
    suffix = f" The provider says: {said}" if said else ""
    where = destination(profile)
    if status in (401, 403):
        return AiError("auth", f"{where} did not accept the key (HTTP {status}). Check the key and that it may use this model.{suffix}", status)
    if status == 404:
        return AiError("not_found", f"{where} has no such address or model (HTTP 404). Check the address and the model name.{suffix}", status)
    if status == 402:
        return AiError("quota", f"{where} says the account has no credit or has reached a free limit (HTTP 402). Wait, add credit, or "
                                f"use another profile.{suffix}", status)
    if status == 413:
        return AiError("too_large", f"{where} refused the request as too large. Lower the amount of text to send.{suffix}", status)
    if status == 429:
        wait = f" Try again in about {int(retry_after)} seconds." if retry_after else " Try again in a minute."
        return AiError("rate", f"{where} is limiting requests (HTTP 429).{wait}{suffix}", status)
    if status in (408, 504):
        return AiError("timeout", f"{where} took too long to answer (HTTP {status}).{suffix}", status)
    if status >= 500:
        return AiError("server", f"{where} failed (HTTP {status}). It may be busy: try again later.{suffix}", status)
    return AiError("config", f"{where} refused the request (HTTP {status}).{suffix}", status)


def _retry_after(headers) -> float | None:
    try:
        return min(MAX_RETRY_AFTER, max(0.0, float(headers.get("Retry-After", ""))))
    except (TypeError, ValueError):
        return None


def _send(method: str, url: str, headers: dict, payload: dict | None, profile: Profile) -> tuple[int, object]:
    """One request, with the retries the module's header describes. Returns (status, parsed JSON or None)."""
    timeout = (min(CONNECT_TIMEOUT, profile.timeout), profile.timeout)
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    for attempt in range(RETRIES + 1):
        try:
            response = requests.request(method, url, data=body, headers=headers, timeout=timeout, allow_redirects=False, stream=True)
        except requests.exceptions.ConnectTimeout:
            raise AiError("timeout", f"Could not connect to {destination(profile)} within {CONNECT_TIMEOUT} seconds.") from None
        except requests.exceptions.ReadTimeout:
            raise AiError("timeout", f"{destination(profile)} did not answer within {profile.timeout} seconds. A slow model "
                                     "needs a longer time limit in the profile.") from None
        except requests.exceptions.SSLError:
            raise AiError("network", f"The certificate of {destination(profile)} was not accepted.") from None
        except requests.exceptions.ConnectionError:
            raise AiError("network", f"Could not reach {destination(profile)}. Is the server running, and is the address right?") from None
        except requests.RequestException as exc:
            raise AiError("network", f"The request to {destination(profile)} failed ({type(exc).__name__}).") from None
        try:
            if response.status_code in RETRY_STATUSES and attempt < RETRIES:
                pause = _retry_after(response.headers)
                time.sleep(pause if pause is not None else BACKOFF_SECONDS[attempt])
                continue
            if 300 <= response.status_code < 400:
                raise AiError("config", f"{destination(profile)} answered with a redirect, which is not followed (the key would "
                                        "go with it). Use the address it redirects to.", response.status_code)
            data = bytearray()
            for chunk in response.iter_content(65536):
                data += chunk
                if len(data) > MAX_RESPONSE_BYTES:
                    raise AiError("too_large", f"{destination(profile)} sent more than {MAX_RESPONSE_BYTES // 1024 // 1024} MB.")
            try:
                parsed = json.loads(bytes(data).decode("utf-8", "replace")) if data else None
            except ValueError:
                parsed = None
            if response.status_code >= 400:
                raise _fail(response.status_code, parsed, profile, _retry_after(response.headers))
            return response.status_code, parsed
        finally:
            response.close()
    raise AiError("server", f"{destination(profile)} kept failing.")                      # pragma: no cover


def _text_of(content: object) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(part.get("text", "") if isinstance(part, dict) else str(part) for part in content)
    return ""


def _tokens(usage: object, *names: str) -> int | None:
    if isinstance(usage, dict):
        for name in names:
            if isinstance(usage.get(name), int):
                return usage[name]
    return None


def _openai(profile: Profile, key: str | None, messages: list[dict], max_tokens: int) -> Reply:
    payload: dict = {"model": profile.model, "messages": messages, "temperature": profile.temperature, "max_tokens": max_tokens,
                     "stream": False}
    headers, url = headers_for(profile, key), url_for(profile, "/chat/completions")
    for _ in range(3):
        try:
            _status, body = _send("POST", url, headers, payload, profile)
            break
        except AiError as exc:
            # Newer models want another name for the reply length and take no temperature: say so, once each.
            if exc.kind == "config" and exc.status == 400:
                said = exc.message
                if "max_completion_tokens" in said and "max_tokens" in payload:
                    payload["max_completion_tokens"] = payload.pop("max_tokens")
                    continue
                if "temperature" in said and "temperature" in payload:
                    payload.pop("temperature")
                    continue
            raise
    else:                                                                                     # pragma: no cover
        raise AiError("config", f"{destination(profile)} refused the request.")
    if not isinstance(body, dict) or not isinstance(body.get("choices"), list) or not body["choices"]:
        raise AiError("bad_response", f"{destination(profile)} answered, but not in the OpenAI chat format.")
    choice = body["choices"][0] if isinstance(body["choices"][0], dict) else {}
    message = choice.get("message") if isinstance(choice.get("message"), dict) else {}
    text = _text_of(message.get("content")).strip()
    if not text:
        if message.get("refusal"):
            raise AiError("refused", f"The model declined: {_clean(message['refusal'])}")
        if choice.get("finish_reason") == "length":
            raise AiError("bad_response", "The model used its whole reply length before it answered. Raise the reply length "
                                          "in the profile.")
        raise AiError("bad_response", f"{destination(profile)} answered with no text.")
    usage = body.get("usage")
    return Reply(text, str(body.get("model") or profile.model), str(choice.get("finish_reason") or ""),
                 _tokens(usage, "prompt_tokens", "input_tokens"), _tokens(usage, "completion_tokens", "output_tokens"))


def _anthropic(profile: Profile, key: str | None, messages: list[dict], max_tokens: int) -> Reply:
    system = "\n\n".join(m["content"] for m in messages if m.get("role") == "system")
    turns = [{"role": m["role"], "content": m["content"]} for m in messages if m.get("role") in ("user", "assistant")]
    payload: dict = {"model": profile.model, "max_tokens": max_tokens, "temperature": min(profile.temperature, 1.0), "messages": turns}
    if system:
        payload["system"] = system
    _status, body = _send("POST", url_for(profile, "/messages"), headers_for(profile, key), payload, profile)
    if not isinstance(body, dict) or not isinstance(body.get("content"), list):
        raise AiError("bad_response", f"{destination(profile)} answered, but not in the Anthropic messages format.")
    text = "".join(block.get("text", "") for block in body["content"] if isinstance(block, dict) and block.get("type") == "text").strip()
    if not text:
        if body.get("stop_reason") == "refusal":
            raise AiError("refused", "The model declined to answer.")
        raise AiError("bad_response", f"{destination(profile)} answered with no text.")
    usage = body.get("usage")
    return Reply(text, str(body.get("model") or profile.model), str(body.get("stop_reason") or ""),
                 _tokens(usage, "input_tokens"), _tokens(usage, "output_tokens"))


def chat(profile: Profile, key: str | None, messages: list[dict], max_tokens: int | None = None) -> Reply:
    """The model's answer to `messages` (dicts with `role` and `content`). Raises AiError."""
    if not profile.base_url or not profile.model:
        raise AiError("config", "The profile has no address or no model yet.")
    started = time.monotonic()
    ask = _anthropic if profile.kind == "anthropic" else _openai
    reply = ask(profile, key, messages, int(max_tokens or profile.max_tokens))
    reply.seconds = round(time.monotonic() - started, 2)
    return reply


def ping(profile: Profile, key: str | None) -> Reply:
    """The smallest question there is, to see that an address, a key and a model work together. It says nothing about any
    analysis, and no script text is anywhere near it."""
    return chat(profile, key, [{"role": "system", "content": "You are a connection test."},
                               {"role": "user", "content": PING_PROMPT}], max_tokens=64)


def list_models(profile: Profile, key: str | None) -> list[str]:
    """The model names the endpoint offers, for the profile form. An endpoint that does not list them gives an AiError."""
    if not profile.base_url:
        raise AiError("config", "The profile has no address yet.")
    _status, body = _send("GET", url_for(profile, "/models"), headers_for(profile, key), None, profile)
    items = body.get("data") if isinstance(body, dict) else None
    if not isinstance(items, list):
        raise AiError("bad_response", f"{destination(profile)} did not list its models.")
    names = [str(item.get("id")) for item in items if isinstance(item, dict) and item.get("id")]
    return sorted(set(names))[:500]
