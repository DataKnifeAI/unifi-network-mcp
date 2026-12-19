# Agent instructions

MCP server for UniFi Network management (devices, clients, networks).

Follow org defaults: https://github.com/DataKnifeAI/.github/blob/main/AGENTS.md
Shared skills: https://github.com/DataKnifeAI/agent-skills

Do not add vendor-only instruction files (`CLAUDE.md`, `.cursorrules`, Copilot
copies, Cursor `.mdc`).

## This repository

### UniFi Network MCP

Go MCP server for UniFi Network Controllers.

## Conventions

- Prefer env / `.env.example` for controller URL and API keys
- Keep tool handlers thin; share client code for UniFi API calls
- Do not commit live credentials or site-specific secrets
