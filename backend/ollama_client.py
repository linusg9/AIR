"""
Thin client for a local Ollama server, used to power the in-app AI
Assistant. No API key needed — Ollama runs locally (default
http://localhost:11434). If Ollama isn't running or the model isn't
pulled yet, callers get a clear error message instead of a stack trace.
"""

import json
import urllib.request
import urllib.error


class OllamaClient:
    def __init__(self, host="http://localhost:11434"):
        self.host = host.rstrip("/")

    def _post(self, path, payload, timeout=120):
        url = f"{self.host}{path}"
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def _get(self, path, timeout=10):
        url = f"{self.host}{path}"
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def list_models(self):
        try:
            data = self._get("/api/tags")
            return {"ok": True, "models": [m["name"] for m in data.get("models", [])]}
        except urllib.error.URLError as e:
            return {"ok": False, "error": f"Cannot reach Ollama at {self.host} ({e.reason}). Is `ollama serve` running?"}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    def chat(self, model, messages):
        """Non-streaming variant — kept for compatibility, but chat_stream()
        below is what the UI actually uses now since it's dramatically
        faster to first output."""
        try:
            data = self._post(
                "/api/chat",
                {
                    "model": model,
                    "messages": messages,
                    "stream": False,
                    "keep_alive": -1,
                    "options": {"num_predict": 500},
                },
            )
            content = data.get("message", {}).get("content", "").strip()
            return {"ok": True, "reply": content or "(empty response from model)"}
        except urllib.error.URLError as e:
            return {
                "ok": False,
                "error": f"Cannot reach Ollama at {self.host} ({e.reason}). Run `ollama serve` and `ollama pull {model}` first.",
            }
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", errors="replace")
            return {"ok": False, "error": f"Ollama returned HTTP {e.code}: {body[:300]}"}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    def chat_stream(self, model, messages):
        """
        Streams the reply token-by-token as it's generated instead of
        waiting for the whole response, so the first words show up almost
        immediately instead of the UI sitting on a blank "typing..." dot
        for the full generation time.

        `keep_alive: -1` also matters a lot in practice: by default
        Ollama unloads a model from memory ~5 min after the last request,
        so the *next* message pays a multi-second reload penalty. -1 tells
        Ollama to keep the model resident in RAM indefinitely (never
        auto-unload), so only the very first message after the Ollama
        service itself starts is ever slow — every message after that
        hits an already-warm model.

        `num_predict` caps the reply length so a rambling model can't
        drag a single response out — shorter answers finish faster and
        keep the conversation snappy.

        Yields dicts: {"ok": True, "delta": "..."} per chunk, then a
        final {"ok": True, "done": True}, or {"ok": False, "error": "..."}.
        """
        url = f"{self.host}/api/chat"
        payload = {
            "model": model,
            "messages": messages,
            "stream": True,
            "keep_alive": -1,
            "options": {"num_predict": 500},
        }
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")

        try:
            resp = urllib.request.urlopen(req, timeout=120)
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
