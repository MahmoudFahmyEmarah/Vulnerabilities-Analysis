"""Model endpoints and the HTTP client that calls them, with failover.

Endpoints are kept, in priority order, in a local JSON file that admins manage on the Settings page
(config.yaml -> llm.endpoints_file, git-ignored). LLM_BASE_URL, when set, is added after them as a
read-only endpoint. Two request styles:

* "openai"  - POST <base>/v1/chat/completions. No "model" field is sent unless the endpoint names one
              (internal gateways pick the model per deployment). GPT-OSS sometimes answers in the
              reasoning fields with an empty content; those are read too.
* "command" - POST <base>/command/chat (Command A / TGI): one "message" and nested parameters.

Rules: the HTTP status is checked before the body is parsed; a timeout, a refused connection, 408,
429 or a 5xx fails over to the next endpoint (a connection error or 429/5xx is retried once first);
400/422 retries once without the optional parameters (response_format, reasoning_effort); an answer
cut off by the token budget is retried once with twice the budget. Internal hosts are called without
the inherited HTTP(S)_PROXY unless the endpoint says otherwise.

Certificates: an https endpoint is checked against the operating system's trusted certificates, the
bundled public ones, the endpoint's own CA bundle, and a CA bundle shared by every endpoint
(LLM_CA_BUNDLE, or llm.ca_bundle in config.yaml). An organisation's internal CA therefore works as
soon as it is trusted by the server the app runs on, or named in one of those two settings.
"""
from __future__ import annotations

import json
import os
import re
import ssl
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

import settings

OPENAI, COMMAND = "openai", "command"
STYLES = {OPENAI: "OpenAI-compatible (/v1/chat/completions)", COMMAND: "Command A / TGI (/command/chat)"}
SETTINGS_SOURCE, ENV_SOURCE = "settings", "environment"
PROBE = "Reply with exactly this text and nothing else: ENDPOINT_OK"


@dataclass
class Endpoint:
    name: str
    url: str
    style: str = OPENAI
    model: str = ""                 # sent only when set (openai style); blank = the deployment decides
    api_key: str = field(default="", repr=False)   # optional bearer token
    api_key_env: str = ""           # or the name of a variable (.env or environment) that holds the key
    enabled: bool = True
    verify_tls: bool = True
    ca_bundle: str = ""             # path to a corporate CA bundle; preferred over switching verification off
    use_proxy: bool = False         # False = ignore HTTP(S)_PROXY (internal hosts)
    system_role: bool = False       # False = the system prompt goes at the top of the user message
    max_tokens: int = 0             # answer budget; 0 = llm.max_tokens
    id: str = ""
    source: str = SETTINGS_SOURCE   # "environment" = LLM_BASE_URL, read-only

    def chat_url(self) -> str:
        url = self.url.strip().rstrip("/")
        if self.style == COMMAND:
            return url if url.endswith("/command/chat") else url + "/command/chat"
        if url.endswith("/chat/completions"):
            return url
        return url + "/chat/completions" if url.endswith("/v1") else url + "/v1/chat/completions"

    @property
    def label(self) -> str:
        return self.name + (f" ({self.model})" if self.model else "")

    def key(self) -> str:
        """The bearer token: the saved key, else the variable named in api_key_env, else none."""
        return self.api_key or (env_value(self.api_key_env) if self.api_key_env else "")


def env_value(name: str) -> str:
    """A variable from .env (re-read every time, like the other model settings), else the process environment."""
    from dotenv import dotenv_values

    saved = dotenv_values(settings.ENV_FILE) if settings.ENV_FILE.exists() else {}
    return (saved.get(name) or os.getenv(name) or "").strip()


class EndpointError(RuntimeError):
    """One endpoint failed. kind: timeout | infrastructure | protocol | length."""

    def __init__(self, message: str, kind: str, status: int | None = None):
        super().__init__(message)
        self.kind, self.status = kind, status


class GatewayError(RuntimeError):
    """No endpoint gave an answer."""


@dataclass
class Reply:
    text: str
    finish_reason: str
    input_tokens: int
    output_tokens: int
    endpoint: str


# --------------------------------------------------------------- the list ----
def endpoints_file() -> Path:
    return settings.resolve(str(settings.load_config().get("llm", {}).get("endpoints_file") or
                                "reference/llm_endpoints.json"))


def _from_dict(data: dict[str, Any]) -> Endpoint:
    known = {f.name for f in fields(Endpoint)}
    endpoint = Endpoint(**{key: value for key, value in data.items() if key in known})
    endpoint.style = endpoint.style if endpoint.style in STYLES else OPENAI
    endpoint.max_tokens = int(endpoint.max_tokens or 0)
    endpoint.id = endpoint.id or uuid.uuid4().hex[:8]
    return endpoint


def saved_endpoints() -> list[Endpoint]:
    path = endpoints_file()
    if not path.exists():
        return []
    with path.open(encoding="utf-8") as handle:
        return [_from_dict(item) for item in (json.load(handle) or {}).get("endpoints", [])]


def save_endpoints(endpoints: list[Endpoint]) -> None:
    path = endpoints_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = [{key: value for key, value in asdict(e).items() if key != "source"}
            for e in endpoints if e.source == SETTINGS_SOURCE]
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps({"endpoints": rows}, indent=2, ensure_ascii=False), encoding="utf-8")
    if os.name == "posix":
        os.chmod(temporary, 0o600)
    os.replace(temporary, path)


def environment_endpoint() -> Endpoint | None:
    """LLM_BASE_URL (from .env or the environment) as a read-only OpenAI-style endpoint."""
    from agents.base_agent import llm_settings   # late import: base_agent imports this module

    config = llm_settings()
    if not config.base_url:
        return None
    key = config.api_key if config.api_key not in ("", "not-needed") else ""
    verify = env_value("LLM_VERIFY_TLS").lower() not in ("false", "0", "no", "off")
    return Endpoint(name="LLM_BASE_URL", url=config.base_url, model=config.model, api_key=key, verify_tls=verify,
                    use_proxy=True, system_role=True, id="environment", source=ENV_SOURCE)


def all_endpoints() -> list[Endpoint]:
    endpoints = saved_endpoints()
    environment = environment_endpoint()
    return endpoints + ([environment] if environment else [])


def active_endpoints() -> list[Endpoint]:
    return [e for e in all_endpoints() if e.enabled and e.url.strip()]


# --------------------------------------------------------------- transport ----
def shared_ca_bundle() -> str:
    """A CA bundle file for every endpoint: LLM_CA_BUNDLE (.env or environment), else llm.ca_bundle."""
    return env_value("LLM_CA_BUNDLE") or str(settings.load_config().get("llm", {}).get("ca_bundle") or "").strip()


def _verify(endpoint: Endpoint) -> Any:
    """What httpx checks the server's certificate against (False = no check).

    With the check on: the operating system's trusted certificates (where an organisation's own CA is
    usually installed), the public ones bundled with Python, and any CA bundle given for the endpoint
    or shared by all of them. A named bundle that is missing is an error, not silently skipped.
    """
    own, shared = endpoint.ca_bundle.strip(), shared_ca_bundle()
    if not endpoint.verify_tls and not own:
        return False
    context = ssl.create_default_context()
    try:
        import certifi

        context.load_verify_locations(cafile=certifi.where())
    except Exception:  # noqa: BLE001 - the operating system's store is enough on its own
        pass
    for label, path in (("The endpoint's CA bundle", own), ("LLM_CA_BUNDLE / llm.ca_bundle", shared)):
        if not path:
            continue
        if not os.path.isfile(path):
            raise EndpointError(f"{label} names {path}, which does not exist where the app runs", "infrastructure")
        try:
            context.load_verify_locations(cafile=path)
        except (ssl.SSLError, OSError) as error:
            raise EndpointError(f"{label} ({path}) is not a readable PEM certificate file: {error}",
                                "infrastructure") from error
    return context


def _client(endpoint: Endpoint, timeout: float) -> httpx.Client:
    return httpx.Client(trust_env=endpoint.use_proxy, verify=_verify(endpoint),
                        timeout=httpx.Timeout(timeout, connect=min(15.0, timeout)))


def _openai_messages(endpoint: Endpoint, messages: list[dict[str, str]]) -> list[dict[str, str]]:
    if endpoint.system_role:
        return messages
    system = "\n\n".join(m["content"] for m in messages if m["role"] == "system")
    rest = [dict(m) for m in messages if m["role"] != "system"]
    if system and rest:
        rest[0]["content"] = system.strip() + "\n\n" + rest[0]["content"]
    return rest or [{"role": "user", "content": system}]


def _command_message(messages: list[dict[str, str]]) -> str:
    """Command A takes one message: the system prompt, then the turns."""
    parts = []
    for message in messages:
        if message["role"] == "assistant":
            parts.append("Your previous answer:\n" + message["content"])
        else:
            parts.append(message["content"].strip())
    return "\n\n".join(parts)


def _payload(endpoint: Endpoint, messages: list[dict[str, str]], max_tokens: int, temperature: float,
             json_mode: bool, reasoning_effort: str) -> dict[str, Any]:
    if endpoint.style == COMMAND:
        return {"message": _command_message(messages),
                "parameters": {"do_sample": False, "max_new_tokens": max_tokens, "temperature": 0.01,
                               "repetition_penalty": 1.03, "top_p": 0.95, "return_full_text": False,
                               "details": False}}
    payload: dict[str, Any] = {"messages": _openai_messages(endpoint, messages), "temperature": temperature,
                               "max_tokens": max_tokens}
    if endpoint.model:
        payload["model"] = endpoint.model
    if json_mode:
        payload["response_format"] = {"type": "json_object"}
    if reasoning_effort:
        payload["reasoning_effort"] = reasoning_effort
    return payload


def _extract(endpoint: Endpoint, data: Any) -> tuple[str, str, int, int]:
    """(text, finish_reason, input tokens, output tokens) from a 2xx body."""
    if endpoint.style == COMMAND:
        item = data[0] if isinstance(data, list) and data else data
        if isinstance(item, dict):
            for key in ("text", "generated_text"):
                if isinstance(item.get(key), str) and item[key].strip():
                    return item[key].strip(), "", 0, 0
        raise EndpointError("the answer has neither text nor generated_text", "protocol")
    try:
        choice = data["choices"][0]
        message = choice["message"]
    except (KeyError, IndexError, TypeError) as error:
        raise EndpointError("the answer has no choices[0].message", "protocol") from error
    usage = data.get("usage") or {}
    for key in ("content", "reasoning_content", "reasoning"):   # GPT-OSS may leave content empty
        value = message.get(key)
        if isinstance(value, str) and value.strip():
            return (value.strip(), str(choice.get("finish_reason") or ""), int(usage.get("prompt_tokens") or 0),
                    int(usage.get("completion_tokens") or 0))
    if choice.get("finish_reason") == "length":
        return "", "length", int(usage.get("prompt_tokens") or 0), int(usage.get("completion_tokens") or 0)
    raise EndpointError("HTTP 200 but the answer holds no text", "protocol")


def post(endpoint: Endpoint, messages: list[dict[str, str]], *, max_tokens: int, temperature: float = 0.2,
         json_mode: bool = False, reasoning_effort: str = "", timeout: float = 180) -> Reply:
    """One request to one endpoint. Raises EndpointError."""
    payload = _payload(endpoint, messages, max_tokens, temperature, json_mode, reasoning_effort)
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if endpoint.key():
        headers["Authorization"] = "Bearer " + endpoint.key()
    try:
        with _client(endpoint, timeout) as client:
            response = client.post(endpoint.chat_url(), json=payload, headers=headers)
    except httpx.TimeoutException as error:
        raise EndpointError(f"no answer within {int(timeout)} s", "timeout") from error
    except (httpx.TransportError, ssl.SSLError, OSError) as error:
        reason = str(error) or error.__class__.__name__
        raise EndpointError(f"could not connect: {reason}", "infrastructure") from error
    snippet = re.sub(r"\s+", " ", response.text[:200])
    if response.status_code in (408, 429) or response.status_code >= 500:
        raise EndpointError(f"HTTP {response.status_code}: {snippet}", "infrastructure", response.status_code)
    if response.status_code >= 300:
        raise EndpointError(f"HTTP {response.status_code}: {snippet}", "protocol", response.status_code)
    try:
        data = response.json()
    except ValueError as error:
        raise EndpointError(f"HTTP {response.status_code} but the body is not JSON: {snippet}", "protocol") from error
    text, finish, used_in, used_out = _extract(endpoint, data)
    return Reply(text, finish, used_in, used_out, endpoint.label)


def _one(endpoint: Endpoint, messages: list[dict[str, str]], *, max_tokens: int, temperature: float,
         json_mode: bool, reasoning_effort: str, timeout: float) -> Reply:
    """One endpoint with its retries: once on 429/5xx/connection, once without extras on 400/422, once with
    twice the budget when the answer was cut off."""
    budget = endpoint.max_tokens or max_tokens
    retried = False
    while True:
        try:
            reply = post(endpoint, messages, max_tokens=budget, temperature=temperature, json_mode=json_mode,
                         reasoning_effort=reasoning_effort, timeout=timeout)
        except EndpointError as error:
            if error.kind == "infrastructure" and not retried:
                retried = True
                time.sleep(0.5)
                continue
            if error.status in (400, 422) and endpoint.style == OPENAI and (json_mode or reasoning_effort):
                json_mode, reasoning_effort = False, ""   # some servers reject response_format / reasoning_effort
                continue
            raise
        if reply.finish_reason != "length":
            return reply
        if budget >= 2 * (endpoint.max_tokens or max_tokens):
            raise EndpointError(
                f"the answer was cut off at {budget:,} tokens. Raise the endpoint's max tokens on the Settings page "
                "(or llm.max_tokens in config.yaml), or set llm.reasoning_effort: low so a reasoning model such as "
                "gpt-oss spends fewer tokens thinking", "length")
        budget *= 2


def complete(messages: list[dict[str, str]], *, max_tokens: int, temperature: float = 0.2, json_mode: bool = False,
             reasoning_effort: str = "", timeout: float = 180, endpoints: list[Endpoint] | None = None) -> Reply:
    """Try the active endpoints in order until one answers. Raises GatewayError with every endpoint's reason."""
    endpoints = active_endpoints() if endpoints is None else endpoints
    if not endpoints:
        raise GatewayError("No model endpoint is configured. An admin can add one on the Settings page.")
    problems = []
    for endpoint in endpoints:
        try:
            return _one(endpoint, messages, max_tokens=max_tokens, temperature=temperature, json_mode=json_mode,
                        reasoning_effort=reasoning_effort, timeout=timeout)
        except EndpointError as error:
            if error.kind == "length":   # the endpoint works; a bigger budget is the fix, not another model
                raise GatewayError(f"{endpoint.label}: {error}") from error
            problems.append(f"{endpoint.label}: {error}")
    raise GatewayError("No model endpoint answered. " + " | ".join(problems))


# ------------------------------------------------------------------- checks ----
@dataclass
class Health:
    endpoint: str
    ok: bool
    seconds: float
    answer: str = ""
    error: str = ""      # the technical reason, as reported
    problem: str = ""    # what happened, in plain words
    fix: str = ""        # what to do about it


def certificate_issuer(url: str, timeout: float = 5) -> str:
    """Who issued the server's certificate ("CN=..., O=..."), read without checking it. "" if unknown."""
    try:
        from cryptography import x509

        parts = urlsplit(url)
        pem = ssl.get_server_certificate((parts.hostname, parts.port or 443), timeout=timeout)
        return x509.load_pem_x509_certificate(pem.encode()).issuer.rfc4514_string()
    except Exception:  # noqa: BLE001 - only a hint for the message
        return ""


def explain(error: str, endpoint: Endpoint, status: int | None = None) -> tuple[str, str]:
    """Turn a failed test into (what happened, what to do), for people who do not read stack traces."""
    text = error.lower()
    managed_here = endpoint.source == SETTINGS_SOURCE
    where = "this endpoint's settings below" if managed_here else "the LLM_BASE_URL / LLM_MODEL / LLM_API_KEY variables"
    if "does not exist where the app runs" in text or "not a readable pem" in text:
        return ("The CA bundle file named for this endpoint cannot be used.",
                "Upload the certificate file to the server the app runs on and correct the path.")
    if "certificate" in text and ("hostname" in text or "doesn't match" in text or "ip address mismatch" in text):
        return ("The server's certificate was issued for a different host name than the one in the URL.",
                f"Use the host name the certificate was issued for in the URL ({where}).")
    if "certificate" in text or "ssl" in text and "verify" in text:
        issuer = certificate_issuer(endpoint.chat_url())
        problem = ("The server's certificate is signed by a certificate authority that the machine running this "
                   "app does not trust" + (f" (issued by: {issuer})." if issuer else "."))
        fix = ("Get that authority's root certificate as a .pem or .crt file onto this machine, then name it in "
               + ("'CA bundle file' for this endpoint, or in " if managed_here else "")
               + "the LLM_CA_BUNDLE variable (or llm.ca_bundle in config.yaml), which covers every endpoint. "
               "Temporary workaround: " + ("switch off 'Check the TLS certificate' for this endpoint."
                                           if managed_here else "set the variable LLM_VERIFY_TLS=false."))
        return problem, fix
    if any(word in text for word in ("name or service not known", "getaddrinfo", "nodename nor servname",
                                     "name resolution", "no address associated")):
        return ("The host name in the URL could not be found (DNS) from the machine running this app.",
                f"Check the URL for typing mistakes in {where}, and that this machine can resolve internal names.")
    if "refused" in text or "10061" in text:
        return ("The server refused the connection: nothing is listening on that address and port.",
                "Check the port in the URL and that the model service is running.")
    if "proxy" in text:
        return ("The request went through a proxy that did not let it pass.",
                "Internal endpoints usually need 'Use the system proxy' off; external ones need it on.")
    if "no answer within" in text or "timed out" in text or "timeout" in text:
        return ("No answer arrived in time: the machine running this app cannot reach the server, or the model is "
                "still loading.", "Check the network path and firewall from this machine to the endpoint, then test again.")
    if status in (401, 403) or "http 401" in text or "http 403" in text:
        missing = endpoint.api_key_env and not endpoint.api_key and not env_value(endpoint.api_key_env)
        if missing:
            return (f"The server rejected the request, and the variable {endpoint.api_key_env} that should hold the "
                    "API key is not set where the app runs.",
                    f"Set {endpoint.api_key_env} in .env, or on CML in the application's environment variables, "
                    "and restart the application.")
        return ("The server rejected the API key (or wants one and got none).",
                f"Check the API key in {where}.")
    if status == 404 or "http 404" in text:
        return ("The server answered, but nothing exists at this URL path.",
                "Check the URL and the style: OpenAI style ends in /v1/chat/completions, Command A in /command/chat.")
    if (status in (400, 422) or "http 400" in text or "http 422" in text) and "model" in text:
        return ("The server does not know the model name that was sent.",
                f"Correct the model name in {where}; it must match a model the server lists.")
    if status == 429 or "http 429" in text:
        return ("The server is rate-limiting requests.", "Wait a moment and test again, or raise the limit for this key.")
    if (status or 0) >= 500 or "http 5" in text:
        return ("The server reported an internal error.", "Check the model service's own logs; the app's settings are fine.")
    if "not with endpoint_ok" in text:
        return ("The endpoint is reachable and answered, so the address and key work, but the model did not follow "
                "the simple test instruction.", "Check that the right model name is sent, then test again.")
    if "no text" in text or "choices" in text or "generated_text" in text or "not json" in text:
        return ("The server answered in a format this endpoint's style does not expect.",
                "Switch the style between OpenAI-compatible and Command A, or correct the URL path.")
    return ("The test request failed.", f"See the technical detail, then check {where}.")


def probe(endpoint: Endpoint, timeout: float = 60, max_tokens: int = 1024) -> Health:
    """Send a tiny prompt (no project data) and check the answer."""
    started = time.perf_counter()

    def failed(error: str, status: int | None = None) -> Health:
        problem, fix = explain(error, endpoint, status)
        return Health(endpoint.label, False, round(time.perf_counter() - started, 1), "", error, problem, fix)

    try:
        reply = post(endpoint, [{"role": "user", "content": PROBE}], max_tokens=max_tokens, temperature=0.0,
                     timeout=timeout)
    except EndpointError as error:
        return failed(str(error), error.status)
    if "ENDPOINT_OK" not in reply.text.upper():
        health = failed("it answered, but not with ENDPOINT_OK")
        health.answer = reply.text[:120]
        return health
    return Health(endpoint.label, True, round(time.perf_counter() - started, 1), reply.text[:120])


def probe_all(endpoints: list[Endpoint], timeout: float = 60) -> list[Health]:
    if not endpoints:
        return []
    with ThreadPoolExecutor(max_workers=min(8, len(endpoints))) as pool:
        return list(pool.map(lambda e: probe(e, timeout), endpoints))
