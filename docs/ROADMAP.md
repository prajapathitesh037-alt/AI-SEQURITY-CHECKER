# AegisLab Roadmap

## Completed in Initial Release (`0.1.0`)
- Deep repository audit and `docs/AEGISLAB_ARCHITECTURE.md`
- Core SQLite workbench store, PBKDF2 auth, HMAC session tokens, secret redaction, prompt shield
- Centralized Scope Guardian reusing `decepticon_core.types.roe`
- RepoGuard AI (Python AST + multi-language rules + SCA + SARIF 2.1.0 + optional Semgrep/Gitleaks)
- AI Vulnerability Explainer (Beginner/Intermediate/Advanced x English/Hinglish/Hindi)
- Smart Remediation Assistant with human-in-the-loop approval audit log
- Blue Team Intelligence (log import, correlation, timeline, Sigma YAML rules)
- Security Knowledge Graph (`decepticon_core.types.kg` + interactive UI explorer)
- CVE Intelligence (`decepticon.tools.research.cve` + project dependency matching)
- 10-track Security Learning Academy + quizzes + English/Hinglish/Hindi AI Tutor
- Executive & Technical Report Generator (PDF, HTML, JSON, SARIF)
- Security History & Assessment Comparison
- React 19 + TypeScript + Vite Enterprise Web UI (`clients/aegislab-web`)

## Next Planned Milestones
- Optional PostgreSQL backend adapter sharing the SQLite migration schema
- Live Neo4j bidirectional sync from AegisLab Knowledge Graph view
- Additional Academy interactive labs (CSRF, SSRF, JWT validation)
- Automated CI/CD GitHub Action action wrapper for `aegislab scan --format sarif`
