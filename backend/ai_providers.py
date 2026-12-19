"""
Multi-provider AI client. Supports Ollama (local, free) and any
OpenAI/Anthropic-compatible endpoint. Designed so a non-coder can just
install Ollama and have a working local cybersecurity co-pilot with
zero API keys and zero cost.

Each provider implements a single chat_stream() generator yielding
{"delta": "..."} chunks and a final {"done": True} (or {"error": ...}).
"""

import json
import os
import urllib.request
import urllib.error
from typing import List, Dict, Optional, Generator


class AIError(Exception):
    pass


class BaseProvider:
    name = "base"

    def chat_stream(
        self, messages: List[Dict], model: str, options: Optional[Dict] = None
    ) -> Generator[Dict, None, None]:
        raise NotImplementedError

    def list_models(self) -> List[str]:
        return []


class OllamaProvider(BaseProvider):
    name = "ollama"

    def __init__(self, host: str):
        self.host = (host or "http://localhost:11434").rstrip("/")

    def _get(self, path: str, timeout: int = 10):
        req = urllib.request.Request(f"{self.host}{path}")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def list_models(self) -> List[str]:
        try:
            data = self._get("/api/tags")
            return [m["name"] for m in data.get("models", [])]
        except Exception:
            return []

    def chat_stream(self, messages, model, options=None):
        # Was hardcoded to num_predict=600 — enough for a short paragraph,
        # not for a real PoC/script/exploit-chain writeup, so answers could
        # look cut off or shallow. Now a generous default, and fully
        # overridable from Settings.
        opts = {"num_predict": 4096, "num_ctx": 4096, "temperature": 0.4}
        if options:
            opts.update({k: v for k, v in options.items() if v is not None})
        payload = {
            "model": model,
            "messages": messages,
            "stream": True,
            "keep_alive": -1,
            "options": opts,
        }
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            f"{self.host}/api/chat",
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            resp = urllib.request.urlopen(req, timeout=300)
        except urllib.error.URLError as e:
            yield {
                "ok": False,
                "error": f"Cannot reach Ollama at {self.host} ({e.reason}). Run `ollama serve` and `ollama pull {model}` first.",
            }
            return
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", errors="replace")
            yield {"ok": False, "error": f"Ollama returned HTTP {e.code}: {body[:300]}"}
            return

        try:
            for raw_line in resp:
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if obj.get("error"):
                    yield {"ok": False, "error": obj["error"]}
                    return
                content = obj.get("message", {}).get("content", "")
                if content:
                    yield {"ok": True, "delta": content}
                if obj.get("done"):
                    break
        except Exception as e:
            yield {"ok": False, "error": f"Stream interrupted: {e}"}
            return
        finally:
            try:
                resp.close()
            except Exception:
                pass

        yield {"ok": True, "done": True}

    def chat(self, messages, model, options=None):
        opts = {"num_predict": 4096, "num_ctx": 4096, "temperature": 0.4}
        if options:
            opts.update({k: v for k, v in options.items() if v is not None})
        payload = {
            "model": model,
            "messages": messages,
            "stream": False,
            "keep_alive": -1,
            "options": opts,
        }
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            f"{self.host}/api/chat",
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=300) as resp:
                obj = json.loads(resp.read().decode("utf-8"))
            content = obj.get("message", {}).get("content", "").strip()
            return {"ok": True, "reply": content or "(empty response)"}
        except urllib.error.URLError as e:
            return {"ok": False, "error": f"Cannot reach Ollama at {self.host} ({e.reason})"}
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", errors="replace")
            return {"ok": False, "error": f"Ollama HTTP {e.code}: {body[:300]}"}
        except Exception as e:
            return {"ok": False, "error": str(e)}


class OpenAICompatProvider(BaseProvider):
    """OpenAI-compatible endpoint (works with LM Studio, vLLM, OpenRouter, Together, etc.)"""

    name = "openai_compat"

    def __init__(self, base_url: str, api_key: str = ""):
        self.base_url = (base_url or "https://api.openai.com/v1").rstrip("/")
        self.api_key = api_key or os.environ.get("OPENAI_API_KEY", "")

    def list_models(self) -> List[str]:
        try:
            headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}
            req = urllib.request.Request(f"{self.base_url}/models", headers=headers)
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            return [m.get("id", "") for m in data.get("data", [])]
        except Exception:
            return []

    def chat_stream(self, messages, model, options=None):
        opts = {"max_tokens": 4096, "temperature": 0.4}
        if options:
            # ollama-style options use num_predict; map it if present
            if "num_predict" in options and options["num_predict"]:
                opts["max_tokens"] = options["num_predict"]
            if "temperature" in options and options["temperature"] is not None:
                opts["temperature"] = options["temperature"]
        payload = {
            "model": model,
            "messages": messages,
            "stream": True,
            "max_tokens": opts["max_tokens"],
            "temperature": opts["temperature"],
        }
        data = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        req = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=data,
            headers=headers,
            method="POST",
        )
        try:
            resp = urllib.request.urlopen(req, timeout=300)
        except urllib.error.URLError as e:
            yield {"ok": False, "error": f"Cannot reach {self.base_url} ({e.reason})"}
            return
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", errors="replace")
            yield {"ok": False, "error": f"Provider returned HTTP {e.code}: {body[:300]}"}
            return

        try:
            for raw_line in resp:
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line or not line.startswith("data:"):
                    continue
                line = line[5:].strip()
                if line == "[DONE]":
                    break
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                choices = obj.get("choices", [])
                if not choices:
                    continue
                delta = choices[0].get("delta", {}).get("content", "")
                if delta:
                    yield {"ok": True, "delta": delta}
        except Exception as e:
            yield {"ok": False, "error": f"Stream interrupted: {e}"}
            return
        finally:
            try:
                resp.close()
            except Exception:
                pass

        yield {"ok": True, "done": True}


class AnthropicProvider(BaseProvider):
    """Native Anthropic Claude Messages API (not OpenAI-compatible)."""

    name = "anthropic"

    def __init__(self, api_key: str = "", base_url: str = "https://api.anthropic.com/v1"):
        self.api_key = api_key or os.environ.get("ANTHROPIC_API_KEY", "")
        self.base_url = (base_url or "https://api.anthropic.com/v1").rstrip("/")

    def list_models(self):
        # Anthropic's /models needs auth and changes often; offer sensible
        # defaults the user can edit in the model box.
        return [
            "claude-3-5-sonnet-latest",
            "claude-3-5-haiku-latest",
            "claude-3-opus-latest",
        ]

    @staticmethod
    def _split_system(messages):
        system = []
        convo = []
        for m in messages:
            if m.get("role") == "system":
                system.append(m.get("content", ""))
            else:
                convo.append({"role": m.get("role", "user"),
                              "content": m.get("content", "")})
        return "\n\n".join(s for s in system if s), convo

    def chat_stream(self, messages, model, options=None):
        if not self.api_key:
            yield {"ok": False, "error": "No Anthropic API key set. Add 'anthropic_api_key' in Settings > Tokens & Secrets."}
            return
        opts = {"max_tokens": 4096, "temperature": 0.4}
        if options:
            if options.get("num_predict"):
                opts["max_tokens"] = options["num_predict"]
            if options.get("temperature") is not None:
                opts["temperature"] = options["temperature"]
        system, convo = self._split_system(messages)
        payload = {
            "model": model or "claude-3-5-sonnet-latest",
            "max_tokens": opts["max_tokens"],
            "temperature": opts["temperature"],
            "messages": convo,
            "stream": True,
        }
        if system:
            payload["system"] = system
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/messages",
            data=data,
            headers={
                "Content-Type": "application/json",
                "x-api-key": self.api_key,
                "anthropic-version": "2023-06-01",
            },
            method="POST",
        )
        try:
            resp = urllib.request.urlopen(req, timeout=300)
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", errors="replace")
            yield {"ok": False, "error": f"Anthropic HTTP {e.code}: {body[:300]}"}
            return
        except urllib.error.URLError as e:
            yield {"ok": False, "error": f"Cannot reach Anthropic ({e.reason})"}
            return
        try:
            for raw_line in resp:
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line.startswith("data:"):
                    continue
                line = line[5:].strip()
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if obj.get("type") == "content_block_delta":
                    text = obj.get("delta", {}).get("text", "")
                    if text:
                        yield {"ok": True, "delta": text}
                elif obj.get("type") == "message_stop":
                    break
                elif obj.get("type") == "error":
                    yield {"ok": False, "error": str(obj.get("error"))}
                    return
        except Exception as e:
            yield {"ok": False, "error": f"Stream interrupted: {e}"}
            return
        finally:
            try:
                resp.close()
            except Exception:
                pass
        yield {"ok": True, "done": True}


# Hosted-provider presets: name -> (base_url, secret key name). All but
# Anthropic speak the OpenAI chat-completions dialect, so one client
# serves OpenAI, Google Gemini and OpenRouter (which itself fronts
# GPT/Claude/Gemini) — the user just needs the matching token.
PROVIDER_PRESETS = {
    "openai": ("https://api.openai.com/v1", "openai_api_key"),
    "gemini": ("https://generativelanguage.googleapis.com/v1beta/openai", "gemini_api_key"),
    "openrouter": ("https://openrouter.ai/api/v1", "openrouter_api_key"),
    "groq": ("https://api.groq.com/openai/v1", "groq_api_key"),
}


def get_provider(provider_name: str, cfg: Dict):
    secrets = cfg.get("secrets") or {}

    if provider_name == "anthropic":
        return AnthropicProvider(
            secrets.get("anthropic_api_key", "") or cfg.get("anthropic_api_key", "")
        )

    if provider_name in PROVIDER_PRESETS:
        base, key_name = PROVIDER_PRESETS[provider_name]
        return OpenAICompatProvider(base, secrets.get(key_name, ""))

    if provider_name == "openai_compat":
        # Custom endpoint: use configured base URL + openai_api_key (top
        # level or secret).
        return OpenAICompatProvider(
            cfg.get("openai_base_url", "https://api.openai.com/v1"),
            secrets.get("openai_api_key", "") or cfg.get("openai_api_key", ""),
        )

    # Default — local Ollama, free, no key.
    return OllamaProvider(cfg.get("ollama_host", "http://localhost:11434"))
