# Security Policy

## Supported versions

The latest commit on `main` is supported. Older commits are not.

## Reporting a vulnerability

Please open a GitHub issue with the `security` label, or contact the
maintainers directly. Include:

- A clear description of the issue
- Steps to reproduce
- Impact assessment

You should hear back within 72 hours. We aim to ship a fix within
14 days for confirmed issues.

## Threat model

AIR runs recon tools (Subfinder, Nuclei, etc.) against user-supplied
targets. The user is expected to have **authorization** to scan the
target. AIR is a tool — it does not itself exploit anything; it
aggregates, correlates, and reports on output from other tools.

The AI co-pilot (Ollama / OpenAI-compat) is gated to a whitelist of
safe, structured actions. Nothing it says can directly touch your
filesystem or shell — every proposed change is a preview card the
user must explicitly approve, with one-click revert.

Re-tool commands are checked for dangerous patterns (`rm -rf /`,
`curl|sh`, fork bombs, etc.) before they're accepted into the module
registry.
