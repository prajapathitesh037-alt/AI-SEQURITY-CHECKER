# Security Policy & Defensive Governance

## Defensive & Educational Scope

AegisLab is designed exclusively for defensive code analysis, vulnerability intelligence, security monitoring, and cybersecurity education.

- **Default Mode**: Read-only and non-invasive.
- **No Auto-Mutation**: Remediation proposals require explicit human approval and never auto-commit, push, or modify production infrastructure.
- **External AI Consent**: Local repository source code is never sent to an external AI provider unless the user explicitly enables `allow_external_ai` and configures provider credentials via environment variables.
- **Secret Redaction**: Credentials, tokens, and private key blocks are redacted prior to persistence, AI prompt construction, audit logging, and report export.
- **Prompt Injection Defense**: Untrusted repository snippets and imported logs are wrapped in `<untrusted_data>` boundaries with special-token neutralization via `decepticon.middleware._injection_detector`.
- **Fail-Closed Scope Guardian**: External assessments require explicit owner authorization, approved scope, exclusions, rules of engagement, and future expiration.

## Reporting a Security Vulnerability

Please open a private security advisory or contact the repository maintainers before disclosing exploitable vulnerabilities publicly.
