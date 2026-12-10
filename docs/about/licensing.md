# Licensing & attribution

## SuperClaw

SuperClaw's source code is released under the [Apache License 2.0](https://github.com/SuperagenticAI/superclaw/blob/main/LICENSE).
It is fully open source: you can use, modify, fork and redistribute it under that licence.

## OWASP GenAI Security Project material

SuperClaw is **aligned with** the OWASP GenAI Security Project. It is an independent
open-source project. OWASP does not endorse or sponsor SuperClaw, and "OWASP" is a trademark of
the OWASP Foundation. Describe SuperClaw as "aligned with the OWASP GenAI Security Project",
never as an OWASP tool.

| Source | Licence | How SuperClaw uses it |
|---|---|---|
| [Agent Control Standard](https://github.com/GenAI-Security-Project/agent-control-standard) | Apache-2.0 | The signing and envelope behaviour is re-implemented to follow the published spec, and credited in [`NOTICE`](https://github.com/SuperagenticAI/superclaw/blob/main/NOTICE). The reference Guardian and client (`acs-adapters`) are installed separately by you and are not bundled. |
| ASI exploits and incidents tracker, crosswalk incident dataset | CC BY-SA 4.0 | Reformatted into `superclaw/data/owasp-ccbysa/`. That folder has its own `LICENSE` and attribution, and **only that folder** is CC BY-SA. Adaptations of that data must stay CC BY-SA 4.0. |
| Threat-intel and LLM Top 10 repositories without a stated licence | none stated | SuperClaw uses **public identifiers only** (for example `ASI01`, `LLM01`). No text from them is copied into the repository. Data is downloaded at your request, for example with `superclaw threats sync`. |
| OWASP FinBot CTF | per its repository | Documentation only. Nothing is vendored. |
| STIX/TAXII feeds | yours | Imported at runtime from sources you supply. Nothing is bundled. |

Scenario fixtures, wording and remediation text are SuperClaw's own work under Apache-2.0.
Scenario `references` point to public incident ids and advisories.

## Third-party agents and trademarks

Claude Code, Codex, Gemini, Grok, Amp, Devin, Droid and the other agents named in these docs
belong to their respective owners. SuperClaw runs each tool the way a user would, with the
user's own login or API key. It bundles none of their code. Names are used only to say what
SuperClaw works with, and do not imply endorsement.

## Responsible disclosure

If SuperClaw reveals a real vulnerability in someone's agent, please report it to the vendor
privately before publishing. To report a problem in SuperClaw itself, see
[SECURITY.md](https://github.com/SuperagenticAI/superclaw/blob/main/SECURITY.md).
