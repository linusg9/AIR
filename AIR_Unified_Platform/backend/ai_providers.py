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
        opts = {"num_predict": 600, "temperature": 0.3}
        if options:
            opts.update(options)
        payload = {
            "model": model,
            "messages": messages,
            "stream": True,
            "keep_alive": "30m",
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
        opts = {"num_predict": 600, "temperature": 0.3}
        if options:
            opts.update(options)
        payload = {
            "model": model,
            "messages": messages,
            "stream": False,
            "keep_alive": "30m",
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
        opts = {"max_tokens": 800, "temperature": 0.3}
        if options:
            opts.update(options)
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


def get_provider(provider_name: str, cfg: Dict):
    if provider_name == "openai_compat":
        return OpenAICompatProvider(
            cfg.get("openai_base_url", "https://api.openai.com/v1"),
            cfg.get("openai_api_key", ""),
        )
    # Default
    return OllamaProvider(cfg.get("ollama_host", "http://localhost:11434"))
