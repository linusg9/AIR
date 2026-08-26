# Contributing to AIR Unified Platform

Thanks for helping make AIR better. PRs are welcome.

## Development setup

```bash
git clone https://github.com/yourname/AIR_Unified_Platform.git
cd AIR_Unified_Platform
python3 -m venv myenv
source myenv/bin/activate
pip install -r requirements.txt
pip install pytest
cd backend
python3 app.py
```

## Running tests

```bash
pytest -q
```

## Coding conventions

- **Python**: 4-space indent, type hints where they help, no bare
  `except:`, prefer `pathlib.Path` for new code, keep routes thin
  (validation + delegation, not business logic).
- **Frontend**: keep the single-file SPA in `frontend/index.html`.
  Add new tabs by appending to `ALLOWED_TAB_IDS` in
  `backend/action_validator.py`.
- **No silent network calls.** Anything that talks to Ollama / OpenAI
  / a remote API must go through `backend/ai_providers.py`.

## Adding a new recon module

Edit `backend/tools.json` directly, or open the app, go to
**Modules → Register New Module**, or use the AI assistant: ask
*"add a Nikto module"*.

## Adding a new Jarvis action

1. Add the action shape to the whitelist in
   `backend/action_validator.py` (`validate_action`).
2. Document it in the system prompt in `backend/jarvis.py`.
3. Handle the action in the appropriate route in `backend/app.py`
   and add an apply branch in `backend/agent_actions.py`.
4. Render its preview card in `frontend/index.html`
   (`renderActionCard` and `actionDetailText`).
5. Add a test under `tests/`.

## Reporting a security issue

See [SECURITY.md](SECURITY.md). Please don't file public issues for
vulnerabilities.
