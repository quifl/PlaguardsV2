"""The AI profiles the dashboard and the command line can use (AI-1): where a model is, which one, and what it may see.

A profile names an endpoint that speaks one of two protocols (the OpenAI chat protocol, which most providers and every
local model server speak, or Anthropic's), the model to ask for, how the key is sent, and how much of an analysis the
model may be shown. Nothing here talks to a model: PlagAiClient does, PlagAiPrompt decides what is said.

Profiles are saved in the local database without their key. A key is read from the database (saved in Settings) or from
an environment variable, and never printed, logged or put in a message. A profile for a model on this computer or
network needs no key and is shown the analysis in full by default; a profile for a model on the internet is shown the
analysis with its indicators replaced by tokens, unless its owner says otherwise.

The presets are starting points: a provider can change its address or its model names, so every field stays editable.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import sqlite3
from dataclasses import asdict, dataclass, field
from urllib.parse import urlsplit

KINDS = {"openai": "OpenAI chat protocol", "anthropic": "Anthropic messages protocol"}
SHARES = {
    "summary": "A summary only: the behaviours, the techniques and the counts. No values and no script text.",
    "redacted": "The script and the findings with every indicator replaced by a token such as [URL-1].",
    "defanged": "The script and the findings with the indicators defanged (hxxp, [.]).",
    "full": "The script and the findings as the analysis holds them.",
}
CATEGORIES = (
    ("frontier", "Frontier models"),
    ("china", "Chinese providers"),
    ("open", "Open-source models, hosted"),
    ("local", "On this computer or network"),
    ("bridge", "Your own account, through a bridge"),
    ("custom", "Any endpoint"),
)
SETTING_KEY = "ai_profiles"
DEFAULT_KEY = "ai_default_profile"
KEY_PREFIX = "AI_KEY_"
MAX_PROFILES = 24

# Where a request must never go: the metadata services of the clouds, which hand out credentials to whoever asks.
BLOCKED_HOSTS = frozenset({"169.254.169.254", "169.254.170.2", "metadata.google.internal", "metadata.goog",
                           "100.100.100.200", "fd00:ec2::254"})
FORBIDDEN_HEADERS = frozenset({"authorization", "x-api-key", "host", "content-length", "content-type", "transfer-encoding",
                               "connection", "cookie", "proxy-authorization", "anthropic-version"})
_SLUG_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")
_HEADER_NAME_RE = re.compile(r"[A-Za-z0-9-]{1,60}")
_ENV_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
LOCAL_SUFFIXES = (".local", ".lan", ".home.arpa", ".internal", ".localhost")
# This computer and the private networks only: not every range the standard library calls private (documentation and
# benchmarking addresses, for one, are not a machine of yours).
_LOCAL_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fe80::/10", "fc00::/7",
    "100.64.0.0/10"))


@dataclass(frozen=True)
class Preset:
    id: str
    label: str
    category: str
    kind: str
    base_url: str
    model: str
    key_env: str = ""
    needs_key: bool = True
    note: str = ""
    docs_url: str = ""


def _p(*args, **kwargs) -> Preset:
    return Preset(*args, **kwargs)


PRESETS = (
    # frontier
    _p("openai", "OpenAI", "frontier", "openai", "https://api.openai.com/v1", "gpt-4o-mini", "OPENAI_API_KEY",
       docs_url="https://platform.openai.com/api-keys"),
    _p("anthropic", "Anthropic Claude", "frontier", "anthropic", "https://api.anthropic.com", "claude-sonnet-5-5",
       "ANTHROPIC_API_KEY", docs_url="https://console.anthropic.com/settings/keys"),
    _p("gemini", "Google Gemini", "frontier", "openai", "https://generativelanguage.googleapis.com/v1beta/openai",
       "gemini-2.0-flash", "GEMINI_API_KEY", note="Has a free tier.", docs_url="https://aistudio.google.com/apikey"),
    _p("xai", "xAI Grok", "frontier", "openai", "https://api.x.ai/v1", "grok-3-mini", "XAI_API_KEY",
       docs_url="https://console.x.ai/"),
    _p("mistral", "Mistral", "frontier", "openai", "https://api.mistral.ai/v1", "mistral-small-latest", "MISTRAL_API_KEY",
       docs_url="https://console.mistral.ai/api-keys"),
    # Chinese providers
    _p("deepseek", "DeepSeek", "china", "openai", "https://api.deepseek.com/v1", "deepseek-chat", "DEEPSEEK_API_KEY",
       docs_url="https://platform.deepseek.com/api_keys"),
    _p("qwen", "Alibaba Qwen (DashScope, international)", "china", "openai",
       "https://dashscope-intl.aliyuncs.com/compatible-mode/v1", "qwen-plus", "DASHSCOPE_API_KEY",
       note="Inside mainland China the address is https://dashscope.aliyuncs.com/compatible-mode/v1.",
       docs_url="https://bailian.console.aliyun.com/"),
    _p("moonshot", "Moonshot Kimi", "china", "openai", "https://api.moonshot.ai/v1", "moonshot-v1-8k", "MOONSHOT_API_KEY",
       note="Inside mainland China the address is https://api.moonshot.cn/v1.", docs_url="https://platform.moonshot.ai/"),
    _p("zhipu", "Zhipu GLM", "china", "openai", "https://open.bigmodel.cn/api/paas/v4", "glm-4-flash", "ZHIPUAI_API_KEY",
       note="glm-4-flash is free of charge.", docs_url="https://open.bigmodel.cn/usercenter/apikeys"),
    _p("baidu", "Baidu ERNIE (Qianfan)", "china", "openai", "https://qianfan.baidubce.com/v2", "ernie-4.0-turbo-8k",
       "QIANFAN_API_KEY", docs_url="https://console.bce.baidu.com/qianfan/"),
    _p("doubao", "ByteDance Doubao (Volcengine Ark)", "china", "openai", "https://ark.cn-beijing.volces.com/api/v3", "",
       "ARK_API_KEY", note="The model is the endpoint id from the Ark console.", docs_url="https://console.volcengine.com/ark"),
    _p("minimax", "MiniMax", "china", "openai", "https://api.minimax.io/v1", "MiniMax-Text-01", "MINIMAX_API_KEY",
       docs_url="https://www.minimax.io/platform"),
    _p("hunyuan", "Tencent Hunyuan", "china", "openai", "https://api.hunyuan.cloud.tencent.com/v1", "hunyuan-lite",
       "HUNYUAN_API_KEY", docs_url="https://console.cloud.tencent.com/hunyuan"),
    _p("siliconflow", "SiliconFlow", "china", "openai", "https://api.siliconflow.cn/v1", "Qwen/Qwen2.5-7B-Instruct",
       "SILICONFLOW_API_KEY", note="Hosts open-source models, some of them free.", docs_url="https://cloud.siliconflow.cn/"),
    # open-source models, hosted
    _p("groq", "Groq", "open", "openai", "https://api.groq.com/openai/v1", "llama-3.3-70b-versatile", "GROQ_API_KEY",
       note="Has a free tier.", docs_url="https://console.groq.com/keys"),
    _p("openrouter", "OpenRouter", "open", "openai", "https://openrouter.ai/api/v1",
       "meta-llama/llama-3.3-70b-instruct:free", "OPENROUTER_API_KEY", note="Many models, some of them free.",
       docs_url="https://openrouter.ai/keys"),
    _p("together", "Together AI", "open", "openai", "https://api.together.xyz/v1", "meta-llama/Llama-3.3-70B-Instruct-Turbo",
       "TOGETHER_API_KEY", docs_url="https://api.together.ai/settings/api-keys"),
    _p("fireworks", "Fireworks AI", "open", "openai", "https://api.fireworks.ai/inference/v1",
       "accounts/fireworks/models/llama-v3p3-70b-instruct", "FIREWORKS_API_KEY", docs_url="https://fireworks.ai/account/api-keys"),
    _p("huggingface", "Hugging Face", "open", "openai", "https://router.huggingface.co/v1", "meta-llama/Llama-3.3-70B-Instruct",
       "HF_TOKEN", note="Has a free tier.", docs_url="https://huggingface.co/settings/tokens"),
    _p("nvidia", "NVIDIA NIM", "open", "openai", "https://integrate.api.nvidia.com/v1", "meta/llama-3.3-70b-instruct",
       "NVIDIA_API_KEY", docs_url="https://build.nvidia.com/"),
    _p("cerebras", "Cerebras", "open", "openai", "https://api.cerebras.ai/v1", "llama3.3-70b", "CEREBRAS_API_KEY",
       docs_url="https://cloud.cerebras.ai/"),
    _p("github", "GitHub Models", "open", "openai", "https://models.github.ai/inference", "openai/gpt-4o-mini", "GITHUB_TOKEN",
       docs_url="https://github.com/marketplace/models"),
    _p("deepinfra", "DeepInfra", "open", "openai", "https://api.deepinfra.com/v1/openai", "meta-llama/Llama-3.3-70B-Instruct",
       "DEEPINFRA_API_KEY", docs_url="https://deepinfra.com/dash/api_keys"),
    # on this computer or network
    _p("ollama", "Ollama", "local", "openai", "http://localhost:11434/v1", "llama3.2", needs_key=False,
       note="Pull the model first (ollama pull llama3.2).", docs_url="https://ollama.com/"),
    _p("lmstudio", "LM Studio", "local", "openai", "http://localhost:1234/v1", "local-model", needs_key=False,
       note="Start the local server in LM Studio and use the id of the model it shows.", docs_url="https://lmstudio.ai/"),
    _p("llamacpp", "llama.cpp server", "local", "openai", "http://localhost:8080/v1", "local", needs_key=False,
       note="llama-server -m model.gguf", docs_url="https://github.com/ggml-org/llama.cpp"),
    _p("vllm", "vLLM", "local", "openai", "http://localhost:8000/v1", "", needs_key=False,
       note="vLLM listens on port 8000 like this dashboard: start it with --port 8001 and change the address.",
       docs_url="https://docs.vllm.ai/"),
    _p("jan", "Jan", "local", "openai", "http://localhost:1337/v1", "", needs_key=False, docs_url="https://jan.ai/"),
    # a command-line model that uses its own login, through bridges/llm_bridge.py
    _p("bridge-claude", "Claude Code account (bridge)", "bridge", "openai", "http://127.0.0.1:8765/v1", "claude-code",
       needs_key=False, note="python bridges/llm_bridge.py --port 8765 -- claude -p"),
    _p("bridge-codex", "Codex CLI account (bridge)", "bridge", "openai", "http://127.0.0.1:8766/v1", "codex",
       needs_key=False, note="python bridges/llm_bridge.py --port 8766 -- codex exec -"),
    _p("bridge-gemini", "Gemini CLI account (bridge)", "bridge", "openai", "http://127.0.0.1:8767/v1", "gemini-cli",
       needs_key=False, note="python bridges/llm_bridge.py --port 8767 -- gemini -p"),
    _p("bridge-command", "Any command-line model (bridge)", "bridge", "openai", "http://127.0.0.1:8768/v1", "command",
       needs_key=False, note="python bridges/llm_bridge.py --port 8768 -- <your command>"),
    # any endpoint
    _p("custom-openai", "Other (OpenAI chat protocol)", "custom", "openai", "", "", needs_key=False,
       note="Any server that speaks POST /chat/completions."),
    _p("custom-anthropic", "Other (Anthropic messages protocol)", "custom", "anthropic", "", "", needs_key=False,
       note="Any server that speaks POST /v1/messages."),
)
PRESET_BY_ID = {preset.id: preset for preset in PRESETS}


@dataclass
class Profile:
    id: str
    label: str
    kind: str
    base_url: str
    model: str
    preset: str = ""
    key_env: str = ""                 # the environment variable that holds the key, when it is not saved in Settings
    auth_header: str = ""             # "" sends `Authorization: Bearer <key>`; a name sends the key in that header
    share: str = "redacted"
    context_chars: int = 48_000
    max_tokens: int = 1_200
    temperature: float = 0.2
    timeout: int = 120
    headers: dict = field(default_factory=dict)
    instruction: str = ""             # the analyst's own words, added to the system prompt

    def public(self) -> dict:
        return asdict(self)


def normalize_url(url: str) -> str:
    return (url or "").strip().rstrip("/")


def host_of(url: str) -> str:
    return (urlsplit(normalize_url(url)).hostname or "").lower()


def is_local(url: str) -> bool:
    """Is the endpoint on this computer or on a private network? Decided from the address alone: nothing is resolved."""
    host = host_of(url)
    if not host:
        return False
    if host == "localhost" or host.endswith(LOCAL_SUFFIXES):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return "." not in host                      # a single-label name is a machine on the local network
    return any(address in network for network in _LOCAL_NETWORKS)


def slug(label: str, taken: set[str] | frozenset[str] = frozenset()) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", (label or "").lower()).strip("-")[:30] or "profile"
    if base not in taken:
        return base
    number = 2
    while f"{base}-{number}" in taken:
        number += 1
    return f"{base}-{number}"


def problems(profile: Profile) -> list[str]:
    """What is wrong with a profile, in words; empty when it can be used."""
    found: list[str] = []
    if not _SLUG_RE.fullmatch(profile.id or ""):
        found.append("The id must be lower-case letters, digits and hyphens.")
    if not (profile.label or "").strip() or len(profile.label) > 80:
        found.append("The name is empty or longer than 80 characters.")
    if profile.kind not in KINDS:
        found.append(f"The protocol must be one of: {', '.join(KINDS)}.")
    url = normalize_url(profile.base_url)
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        found.append("The address must start with http:// or https:// and name a host.")
    else:
        if parts.username or parts.password or parts.query or parts.fragment:
            found.append("The address must not hold a user name, a password, a query or a fragment.")
        if parts.hostname.lower() in BLOCKED_HOSTS:
            found.append("That address is a cloud metadata service, not a model.")
        if parts.scheme == "http" and not is_local(url):
            found.append("A model on the internet must be reached over https: a key would travel in the clear.")
        try:
            _ = parts.port                              # reading it is the check: an invalid port raises
        except ValueError:
            found.append("The port is not a number.")
    model = profile.model or ""
    if len(model) > 200 or any(ord(c) < 32 for c in model):
        found.append("The model name is too long or holds control characters.")
    if profile.share not in SHARES:
        found.append(f"What the model may see must be one of: {', '.join(SHARES)}.")
    if not 2_000 <= int(profile.context_chars or 0) <= 400_000:
        found.append("The amount of text to send must be between 2,000 and 400,000 characters.")
    if not 16 <= int(profile.max_tokens or 0) <= 32_000:
        found.append("The reply length must be between 16 and 32,000 tokens.")
    if not 0 <= float(profile.temperature) <= 2:
        found.append("The temperature must be between 0 and 2.")
    if not 5 <= int(profile.timeout or 0) <= 900:
        found.append("The time limit must be between 5 and 900 seconds.")
    if profile.key_env and not _ENV_NAME_RE.fullmatch(profile.key_env):
        found.append("The environment variable name is not valid.")
    if profile.auth_header and (not _HEADER_NAME_RE.fullmatch(profile.auth_header)
                                or profile.auth_header.lower() in FORBIDDEN_HEADERS - {"authorization", "x-api-key"}):
        found.append("The key header name is not valid.")
    if len(profile.headers or {}) > 8:
        found.append("At most eight extra headers.")
    for name, value in (profile.headers or {}).items():
        if (not _HEADER_NAME_RE.fullmatch(str(name)) or str(name).lower() in FORBIDDEN_HEADERS
                or any(c in str(value) for c in "\r\n\x00") or len(str(value)) > 400):
            found.append(f"The extra header {str(name)[:40]!r} is not allowed.")
    if len(profile.instruction or "") > 2_000:
        found.append("The instruction is longer than 2,000 characters.")
    return found


def from_preset(preset_id: str, taken: set[str] | frozenset[str] = frozenset()) -> Profile:
    preset = PRESET_BY_ID[preset_id]
    local = is_local(preset.base_url) if preset.base_url else False
    return Profile(id=slug(preset.id, taken), label=preset.label, kind=preset.kind, base_url=preset.base_url, model=preset.model,
                   preset=preset.id, key_env=preset.key_env, share="full" if local else "redacted",
                   context_chars=24_000 if local else 48_000)


def default_share(base_url: str) -> str:
    return "full" if is_local(base_url) else "redacted"


def from_dict(data: dict) -> Profile:
    """A profile from stored or submitted fields; unknown fields are dropped and numbers are read leniently."""
    known = {name for name in Profile.__dataclass_fields__}
    clean = {k: v for k, v in dict(data).items() if k in known}
    for name, kind in (("context_chars", int), ("max_tokens", int), ("timeout", int), ("temperature", float)):
        if name in clean:
            try:
                clean[name] = kind(clean[name])
            except (TypeError, ValueError):
                clean[name] = Profile.__dataclass_fields__[name].default
    headers = clean.get("headers")
    clean["headers"] = {str(k): str(v) for k, v in headers.items()} if isinstance(headers, dict) else {}
    for name in ("id", "label", "kind", "base_url", "model", "preset", "key_env", "auth_header", "share", "instruction"):
        if name in clean:
            clean[name] = str(clean[name] or "").strip()
    clean["base_url"] = normalize_url(clean.get("base_url", ""))
    return Profile(**{"id": "", "label": "", "kind": "openai", "base_url": "", "model": "", **clean})


# ---- storage -----------------------------------------------------------------------------------------

def load(conn: sqlite3.Connection | None) -> list[Profile]:
    from . import PlagStore

    if conn is None:
        return []
    try:
        stored = json.loads(PlagStore.get_setting(conn, SETTING_KEY) or "[]")
    except ValueError:
        return []
    return [from_dict(item) for item in stored if isinstance(item, dict)][:MAX_PROFILES]


def save(conn: sqlite3.Connection, profiles: list[Profile]) -> None:
    from . import PlagStore

    PlagStore.set_setting(conn, SETTING_KEY, json.dumps([p.public() for p in profiles[:MAX_PROFILES]]))


def get(conn: sqlite3.Connection | None, profile_id: str) -> Profile | None:
    return next((p for p in load(conn) if p.id == profile_id), None)


def upsert(conn: sqlite3.Connection, profile: Profile) -> list[str]:
    """Save a profile (a new one or a change to one that is there). Returns what is wrong; nothing is saved then."""
    found = problems(profile)
    if found:
        return found
    profiles = load(conn)
    if all(p.id != profile.id for p in profiles) and len(profiles) >= MAX_PROFILES:
        return [f"At most {MAX_PROFILES} profiles."]
    save(conn, [profile if p.id == profile.id else p for p in profiles] if any(p.id == profile.id for p in profiles)
         else [*profiles, profile])
    if default_id(conn) is None:
        set_default(conn, profile.id)
    return []


def remove(conn: sqlite3.Connection, profile_id: str) -> bool:
    profiles = load(conn)
    kept = [p for p in profiles if p.id != profile_id]
    if len(kept) == len(profiles):
        return False
    save(conn, kept)
    set_api_key(conn, profile_id, "")
    if default_id(conn) == profile_id:
        set_default(conn, kept[0].id if kept else "")
    return True


def default_id(conn: sqlite3.Connection | None) -> str | None:
    from . import PlagStore

    if conn is None:
        return None
    chosen = PlagStore.get_setting(conn, DEFAULT_KEY)
    profiles = load(conn)
    if chosen and any(p.id == chosen for p in profiles):
        return chosen
    return profiles[0].id if profiles else None


def set_default(conn: sqlite3.Connection, profile_id: str) -> None:
    from . import PlagStore

    PlagStore.set_setting(conn, DEFAULT_KEY, profile_id)


# ---- keys ------------------------------------------------------------------------------------------------

def _setting_name(profile_id: str) -> str:
    return KEY_PREFIX + re.sub(r"[^A-Za-z0-9]+", "_", profile_id).upper()


def _env_names(profile: Profile) -> list[str]:
    return [name for name in (profile.key_env, "PLAGUARDSV2_AI_KEY_" + re.sub(r"[^A-Za-z0-9]+", "_", profile.id).upper()) if name]


def api_key(conn: sqlite3.Connection | None, profile: Profile) -> str | None:
    """The key a profile uses: the one saved in Settings, else an environment variable; None when there is none."""
    from . import PlagStore

    if conn is not None:
        stored = PlagStore.get_setting(conn, _setting_name(profile.id))
        if stored:
            return stored
    for name in _env_names(profile):
        if os.environ.get(name):
            return os.environ[name]
    return None


def set_api_key(conn: sqlite3.Connection, profile_id: str, value: str) -> None:
    from . import PlagStore

    PlagStore.set_setting(conn, _setting_name(profile_id), (value or "").strip())


def key_source(conn: sqlite3.Connection | None, profile: Profile) -> str | None:
    """Where the key comes from: "settings", "env" or None. Never the key."""
    from . import PlagStore

    if conn is not None and PlagStore.get_setting(conn, _setting_name(profile.id)):
        return "settings"
    return "env" if any(os.environ.get(name) for name in _env_names(profile)) else None


def mask(key: str | None) -> str:
    """The end of a key, enough to tell two apart: `…a1b2`."""
    return f"…{key[-4:]}" if key and len(key) >= 12 else ("saved" if key else "")


def destination(profile: Profile) -> str:
    """Where a request goes, for the words that tell the user: `api.openai.com over https`, `localhost:11434`."""
    parts = urlsplit(normalize_url(profile.base_url))
    host = parts.hostname or "?"
    port = f":{parts.port}" if parts.port else ""
    return f"{host}{port} over {parts.scheme}" if not is_local(profile.base_url) else f"{host}{port}"
