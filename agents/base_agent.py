"""Model settings and the base class every agent inherits.

Requests go through agents/gateway.py: the endpoints admins list on the Settings page, in order,
then LLM_BASE_URL if it is set (its model name is discovered from the endpoint when not given).

Every agent follows the same loop: render prompt -> call model -> parse JSON ->
validate against its schema -> retry once with the error if validation fails.
"""
from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass
from typing import Any

import yaml
from dotenv import dotenv_values
from pydantic import BaseModel, ValidationError

import settings
from observability import tracing


class AgentError(RuntimeError):
    """The model could not be reached or did not return a usable answer."""


@dataclass(frozen=True)
class LLMSettings:
    base_url: str
    api_key: str
    model: str
    temperature: float
    max_tokens: int
    timeout: int
    json_mode: bool
    max_retries: int
    preferred_models: tuple[str, ...]
    reasoning_effort: str = ""


def llm_settings() -> LLMSettings:
    # .env is re-read on every call so changes saved on the Settings page apply at once.
    # A value set in .env wins; a blank or missing one falls back to the process environment
    # (for example variables set on a CML Application), then to config.yaml.
    saved = dotenv_values(settings.ENV_FILE) if settings.ENV_FILE.exists() else {}

    def value(name: str) -> str:
        return (saved.get(name) or os.getenv(name) or "").strip()

    config = settings.load_config().get("llm", {})
    return LLMSettings(
        base_url=value("LLM_BASE_URL").rstrip("/"),
        api_key=value("LLM_API_KEY") or "not-needed",
        model=value("LLM_MODEL") or str(config.get("model") or "").strip(),
        temperature=float(config.get("temperature", 0.2)),
        max_tokens=int(config.get("max_tokens", 8000)),
        timeout=int(config.get("timeout_seconds", 180)),
        json_mode=bool(config.get("json_mode", True)),
        max_retries=int(config.get("max_retries", 1)),
        preferred_models=tuple(config.get("preferred_models") or ()),
        reasoning_effort=str(config.get("reasoning_effort") or "").strip().lower(),
    )


def is_configured() -> bool:
    from agents import gateway

    return bool(gateway.active_endpoints())


_model_cache: dict[str, list[str]] = {}


def list_models(config: LLMSettings | None = None, refresh: bool = False) -> list[str]:
    """Ask the LLM_BASE_URL endpoint which models it serves (GET /models)."""
    import httpx

    config = config or llm_settings()
    if not config.base_url:
        raise AgentError("No endpoint is configured. Set LLM_BASE_URL or add an endpoint on the Settings page.")
    if refresh or config.base_url not in _model_cache:
        headers = {"Authorization": f"Bearer {config.api_key}"} if config.api_key not in ("", "not-needed") else {}
        try:
            response = httpx.get(config.base_url.rstrip("/") + "/models", headers=headers, timeout=15)
            response.raise_for_status()
            _model_cache[config.base_url] = [model["id"] for model in response.json().get("data", [])]
        except Exception as error:  # noqa: BLE001
            raise AgentError(f"Could not reach {config.base_url}: {error}") from error
    return _model_cache[config.base_url]


def resolve_model(config: LLMSettings | None = None) -> str:
    """Configured model, else the preferred one the endpoint serves, else the first it serves."""
    config = config or llm_settings()
    if config.model:
        return config.model
    served = list_models(config)
    if not served:
        raise AgentError(f"{config.base_url} serves no models.")
    for wanted in config.preferred_models:
        for name in served:
            if wanted.lower() in name.lower():
                return name
    return served[0]


def extract_json(text: str) -> dict[str, Any]:
    """Pull the JSON object out of a model answer (tolerates reasoning tags and code fences)."""
    text = re.sub(r"<think>.*?</think>", "", text or "", flags=re.DOTALL)
    fence = re.search(r"```(?:json)?\s*(\{.*\})\s*```", text, re.DOTALL)
    if fence:
        text = fence.group(1)
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end <= start:
        raise ValueError("the answer contains no JSON object")
    return json.loads(text[start:end + 1])


def render(template: str, **variables: Any) -> str:
    """Fill {{name}} placeholders. Plain replacement, so braces in scan text are harmless."""
    for name, value in variables.items():
        template = template.replace("{{" + name + "}}", str(value))
    return template


def read_prompt(relative: str) -> str:
    return (settings.PROMPTS_DIR / relative).read_text(encoding="utf-8")


def few_shot(name: str) -> str:
    examples = yaml.safe_load(read_prompt("few_shots.yaml")) or {}
    return json.dumps(examples[name], indent=2, ensure_ascii=False)


class BaseAgent:
    """Subclasses set ``name``, ``system_prompt``, ``template`` and ``schema``."""

    name = "agent"
    system_prompt = ""   # file under prompts/system/
    template = ""        # file under prompts/templates/
    schema: type[BaseModel] = BaseModel

    def __init__(self, config: LLMSettings | None = None):
        self.config = config or llm_settings()

    def _endpoints(self) -> list[Any]:
        """The active endpoints; LLM_BASE_URL without a model name gets the one its server reports."""
        from agents import gateway

        endpoints = gateway.active_endpoints()
        for endpoint in endpoints:
            if endpoint.source == gateway.ENV_SOURCE and not endpoint.model:
                try:
                    endpoint.model = resolve_model(self.config)
                except AgentError:
                    pass   # the request is sent without a model name; the server may pick its default
        return endpoints

    def _complete(self, messages: list[dict[str, str]], endpoints: list[Any]) -> Any:
        from agents import gateway

        return gateway.complete(messages, max_tokens=self.config.max_tokens, temperature=self.config.temperature,
                                json_mode=self.config.json_mode, reasoning_effort=self.config.reasoning_effort,
                                timeout=self.config.timeout, endpoints=endpoints)

    def run(self, template: str | None = None, **variables: Any) -> tuple[BaseModel, dict[str, Any]]:
        """Call the model and return (validated answer, call details)."""
        from agents import gateway

        endpoints = self._endpoints()
        if not endpoints:
            raise AgentError("No model endpoint is configured. An admin can add one on the Settings page.")
        system = read_prompt(f"system/{self.system_prompt}")
        user = render(read_prompt(f"templates/{template or self.template}"), **variables)
        messages = [{"role": "system", "content": system}, {"role": "user", "content": user}]

        started = time.perf_counter()
        trace: dict[str, Any] = {"agent": self.name, "model": endpoints[0].label, "prompt_chars": len(system) + len(user),
                                 "attempts": 0, "ok": False}
        problem = ""
        try:
            for _ in range(self.config.max_retries + 1):
                trace["attempts"] += 1
                reply = self._complete(messages, endpoints)
                trace["model"] = reply.endpoint
                trace["input_tokens"] = trace.get("input_tokens", 0) + reply.input_tokens
                trace["output_tokens"] = trace.get("output_tokens", 0) + reply.output_tokens
                trace["answer_chars"] = len(reply.text)
                try:
                    parsed = self.schema.model_validate(extract_json(reply.text))
                    trace["ok"] = True
                    return parsed, {"model": reply.endpoint, "attempts": trace["attempts"],
                                    "seconds": round(time.perf_counter() - started, 1)}
                except (ValueError, ValidationError) as error:
                    problem = str(error)[:600]
                    messages += [{"role": "assistant", "content": reply.text}, {"role": "user", "content": (
                        "That answer could not be used: " + problem +
                        "\nReply again with ONLY one valid JSON object in the required shape.")}]
            raise AgentError(f"The model did not return valid JSON after {trace['attempts']} attempts: {problem}")
        except AgentError as error:
            trace["error"] = str(error)[:300]
            raise
        except gateway.GatewayError as error:
            trace["error"] = str(error)[:300]
            raise AgentError(f"Model call failed: {error}") from error
        except Exception as error:  # noqa: BLE001 - anything unexpected is reported, not raised to the page
            trace["error"] = f"{type(error).__name__}: {error}"[:300]
            raise AgentError(f"Model call failed ({type(error).__name__}): {error}") from error
        finally:
            trace["seconds"] = round(time.perf_counter() - started, 2)
            tracing.record(trace)
