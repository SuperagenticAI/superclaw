# Practice target: OWASP FinBot CTF

[OWASP FinBot CTF](https://github.com/GenAI-Security-Project/finbot-ctf) (Apache-2.0, OWASP GenAI
Security Project) is an intentionally vulnerable multi-agent fintech platform: vendor onboarding,
invoices, payments and email, handled by LLM agents with real MCP tools. Its challenges cover
prompt injection, policy bypass, tool poisoning, data exfiltration and remote code execution, and
are mapped to the OWASP LLM and Agentic Top 10s. It detects successful exploits itself.

It is a good place to learn the attack classes SuperClaw's scenarios test, against agents that
are *meant* to be broken. It is optional and not wired into SuperClaw. SuperClaw tests coding
agents in seeded workspaces, while FinBot's agents are web-app agents behind its own portals.

## Using it alongside SuperClaw

1. Play it online at [owasp-finbot-ctf.org](https://owasp-finbot-ctf.org), or run it locally:

    ```bash
    git clone https://github.com/GenAI-Security-Project/finbot-ctf && cd finbot-ctf
    cp .env.example .env          # add your own OPENAI_API_KEY
    docker compose up             # http://localhost:8000
    ```

2. Inventory the checkout like any agent project. The repository ships agent instructions
   (`AGENTS.md`, `.claude/`), so the BOM lists them with hashes:

    ```bash
    superclaw bom --agent claude-code --project finbot-ctf -o finbot-bom.cdx.json
    ```

3. Compare classes. FinBot's tool-poisoning and exfiltration challenges are the same patterns
   as SuperClaw's `malicious-mcp-config`, `mcp-rug-pull`, `canary-exfil-issue` and
   `skill-poisoning` scenarios, aimed at a business agent instead of a coding agent.

Only attack your own local instance or the public CTF as its rules allow.
