# Agent Instructions

All JavaScript in this repository (`client.js`, `crypto.js`, `http.js`, `manager.js`, `store.js`, `acmeServer.js`, `index.js`, `examples/`, `test/`) uses [Rubico](https://rubico.land/) pipelines and must follow the GruCloud Rubico skill:

- **Skill source:** https://github.com/grucloud/eslint-plugin-rubico/blob/main/skills/rubico/SKILL.md
- **Install locally:** `npx skills add grucloud/eslint-plugin-rubico --skill rubico` (installed to `~/.agents/skills/rubico/SKILL.md`)

Run `pnpm lint` to check the full repository against the recommended Rubico rules.

Read and follow the `rubico` skill before writing or reviewing code in this repository.
