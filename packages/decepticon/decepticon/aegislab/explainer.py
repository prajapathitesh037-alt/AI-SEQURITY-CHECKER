"""Module C: AI Vulnerability Explainer (Beginner / Intermediate / Advanced x English / Hinglish / Hindi).

Grounds every explanation in confirmed finding evidence, clearly separating
confirmed facts from theoretical possibilities, and optionally enriches with
Decepticon's LLMFactory only when ``allow_external_ai=True`` and configured.
"""

from __future__ import annotations

import json
import os
from typing import Any

from decepticon.aegislab.models import (
    ExplanationLanguage,
    ExplanationLevel,
    ExplanationOut,
    FindingOut,
)
from decepticon.aegislab.security import sanitize_untrusted_text

_PLAYBOOKS: dict[str, dict[str, Any]] = {
    "CWE-89": {
        "topic": "SQL Injection",
        "beginner": {
            "english": (
                "SQL injection happens when user input is glued directly into a database query string. "
                "Because the database cannot tell where the SQL command ends and user data begins, "
                "an attacker can type SQL syntax into a normal input box and change what the query does."
            ),
            "hinglish": (
                "SQL Injection tab hota hai jab user ka input bina safety check ke seedha SQL query string mein jod diya jata hai. "
                "Database yeh samajh nahi paata ki code ka command kahan khatam hua aur user ka data kahan se shuru hua, "
                "isliye attacker input field mein SQL command likhkar data chura ya badal sakta hai."
            ),
            "hindi": (
                "SQL इंजेक्शन तब होता है जब उपयोगकर्ता का इनपुट सीधे SQL क्वेरी स्ट्रिंग में जोड़ दिया जाता है। "
                "डेटाबेस यह अंतर नहीं कर पाता कि प्रोग्राम का कमांड कहाँ समाप्त हुआ और डेटा कहाँ शुरू हुआ, "
                "जिससे हमलावर क्वेरी का व्यवहार बदल सकता है।"
            ),
        },
        "intermediate": {
            "english": (
                "String interpolation (f-strings, `+`, `%`, or `.format()`) mixes SQL control grammar with untrusted runtime values. "
                "When the SQL parser compiles the resulting string, injected quotes or boolean clauses alter the AST of the query."
            ),
            "hinglish": (
                "f-strings, `+`, ya `.format()` se query banane par SQL grammar aur untrusted input mix ho jaate hain. "
                "Query compile hote waqt attacker ke quotes ya SQL keywords query ke AST structure ko badal dete hain."
            ),
            "hindi": (
                "स्ट्रिंग इंटरपोलेशन से SQL कमांड और अनट्रस्टेड डेटा आपस में मिल जाते हैं, जिससे पार्सर इनपुट को भी क्वेरी लॉजिक मान लेता है।"
            ),
        },
        "advanced": {
            "english": (
                "CWE-89 (OWASP A03:2021 Injection) breaks query-plan parameterization boundaries. "
                "Mitigation requires separating SQL command compilation from bound literal parameters at the driver/ORM protocol level, "
                "combined with least-privilege DB roles and strict allowlist validation for dynamic identifiers (table/column names)."
            ),
            "hinglish": (
                "CWE-89 (OWASP A03:2021) driver-level query plan parameterization boundary ko todta hai. "
                "Mitigation ke liye prepared statements use karein, DB user ko least-privilege permissions dein, aur dynamic column/table names par strict allowlist lagayein."
            ),
            "hindi": (
                "CWE-89 (OWASP A03:2021) में क्वेरी प्लान और डेटा बाइंडिंग की सीमा टूटती है। ड्राइवर-स्तरीय पैरामीटराइज्ड क्वेरी, न्यूनतम विशेषाधिकार डेटाबेस भूमिका और सख्त इनपुट अनुमति-सूची आवश्यक है।"
            ),
        },
        "practice": "Building SQL statements with string concatenation or f-strings instead of parameter placeholders.",
        "fix": "Parameterized queries send the SQL template separately from user values, so the database treats input strictly as data, never executable SQL syntax.",
        "verify": "Write a unit test passing `' OR '1'='1` as input and assert the query treats it as a literal string and returns 0 unauthorized rows.",
        "before": 'cursor.execute(f"SELECT id, email FROM users WHERE username = \'{username}\'")',
        "after": 'cursor.execute("SELECT id, email FROM users WHERE username = ?", (username,))',
    },
    "CWE-78": {
        "topic": "OS Command Injection",
        "beginner": {
            "english": "Command injection occurs when a program runs a terminal command built from unvalidated text, letting someone sneak in extra commands like `; rm` or `&& whoami`.",
            "hinglish": "Command Injection tab hota hai jab program user input ko seedha terminal/shell command mein jod kar chalata hai, jisse attacker `;` ya `&&` laga kar apne commands chala sakta hai.",
            "hindi": "कमांड इंजेक्शन तब होता है जब प्रोग्राम बिना जांच किए उपयोगकर्ता इनपुट को शेल कमांड में जोड़कर चलाता है।",
        },
        "intermediate": {
            "english": "Invoking a shell (`shell=True`, `os.system`, `child_process.exec`) spawns `/bin/sh` or `cmd.exe`, which interprets metacharacters (`;`, `|`, `&&`, backticks).",
            "hinglish": "`shell=True` ya `os.system` shell spawn karta hai jo `;`, `|`, aur `&&` jaise special characters ko command separator maan leta hai.",
            "hindi": "शेल को कॉल करने पर `;`, `|` और `&&` जैसे वर्ण अलग कमांड के रूप में निष्पादित हो जाते हैं।",
        },
        "advanced": {
            "english": "CWE-78 violates process-argument isolation. Replace shell strings with `execve`-style argv arrays (`shell=False`), validate arguments against strict character/domain allowlists, and drop unnecessary OS privileges.",
            "hinglish": "CWE-78 process-argument isolation todta hai. `shell=False` ke saath argument array pass karein aur strict allowlist validation enforce karein.",
            "hindi": "CWE-78 से बचने के लिए शेल के बिना आर्गुमेंट ऐरे (`shell=False`) का उपयोग करें और सख्त इनपुट वैलिडेशन लागू करें।",
        },
        "practice": "Passing formatted strings to a shell interpreter instead of using a non-shell argument array.",
        "fix": "Passing `['ping', '-c', '1', host]` with `shell=False` passes `host` directly to the binary's `argv` without shell parsing.",
        "verify": "Test with an input like `127.0.0.1; echo injected` and confirm either validation rejects it or no second command executes.",
        "before": 'subprocess.run(f"ping -c 1 {host}", shell=True)',
        "after": 'subprocess.run(["ping", "-c", "1", validated_host], shell=False, check=True)',
    },
    "CWE-79": {
        "topic": "Cross-Site Scripting (XSS)",
        "beginner": {
            "english": "XSS happens when untrusted text is inserted into a web page as raw HTML, allowing JavaScript inside `<script>` or `onerror=` attributes to run in another user's browser.",
            "hinglish": "XSS tab hota hai jab untrusted text ko web page mein seedha raw HTML ki tarah daal diya jata hai, jisse attacker ka JavaScript browser mein run ho sakta hai.",
            "hindi": "XSS तब होता है जब अविश्वसनीय टेक्स्ट को वेब पेज में कच्चे HTML के रूप में डाला जाता है, जिससे ब्राउज़र में स्क्रिप्ट चल सकती है।",
        },
        "intermediate": {
            "english": "Writing to `innerHTML` or `dangerouslySetInnerHTML` invokes the HTML parser rather than setting plain text nodes.",
            "hinglish": "`innerHTML` ya `dangerouslySetInnerHTML` use karne par browser string ko HTML/JS ke roop mein parse karta hai.",
            "hindi": "`innerHTML` सीधे HTML पार्सर को सक्रिय करता है, जिससे स्क्रिप्ट टैग या इवेंट हैंडलर निष्पादित हो सकते हैं।",
        },
        "advanced": {
            "english": "CWE-79 stems from missing context-aware output encoding or HTML sanitization at DOM sinks, compounded by absent Content-Security-Policy (CSP).",
            "hinglish": "CWE-79 context-aware output encoding aur strict CSP ki kami se hota hai. Plain text ke liye `textContent` aur rich HTML ke liye DOMPurify use karein.",
            "hindi": "CWE-79 संदर्भ-आधारित आउटपुट एन्कोडिंग और CSP की कमी के कारण होता है। टेक्स्ट के लिए `textContent` का उपयोग करें।",
        },
        "practice": "Assigning untrusted input to raw HTML DOM sinks instead of text nodes.",
        "fix": "Using `textContent` automatically treats special characters (`<`, `>`) as harmless text rather than executable markup.",
        "verify": "Render `<img src=x onerror=alert(1)>` in a DOM test and assert no child elements or script handlers are created.",
        "before": "element.innerHTML = userComment;",
        "after": "element.textContent = userComment;",
    },
    "CWE-798": {
        "topic": "Hardcoded Credentials / Secrets",
        "beginner": {
            "english": "Storing passwords or API keys directly in source code means anyone who can read the repository or commit history can steal those keys.",
            "hinglish": "Source code mein password ya API key seedha likhne se koi bhi developer ya repo reader us secret ko dekh aur misuse kar sakta hai.",
            "hindi": "सोर्स कोड में पासवर्ड या API कुंजी रखने से रिपॉजिटरी पढ़ने वाला कोई भी व्यक्ति उनका दुरुपयोग कर सकता है।",
        },
        "intermediate": {
            "english": "Secrets embedded in source files persist across git commits, build artifacts, and client bundles.",
            "hinglish": "Code mein hardcode kiye secrets git history aur build bundles mein hamesha reh jaate hain.",
            "hindi": "कोड में हार्डकोड की गई कुंजियाँ गिट इतिहास और बिल्ड आर्टिफैक्ट्स में बनी रहती हैं।",
        },
        "advanced": {
            "english": "CWE-798 violates secret-lifecycle separation. Rotate compromised credentials immediately, inject secrets at runtime via environment variables or a KMS/vault, and enforce pre-commit secret scanning.",
            "hinglish": "CWE-798 fix karne ke liye exposed key rotate karein, runtime par env vars ya secret manager use karein, aur pre-commit secret scan lagayein.",
            "hindi": "CWE-798 के समाधान के लिए उजागर कुंजी को तुरंत बदलें और रनटाइम पर एनवायरनमेंट वेरिएबल या सीक्रेट मैनेजर का उपयोग करें।",
        },
        "practice": "Embedding secret literals directly inside tracked source files.",
        "fix": "Loading credentials from `os.environ` or a secret manager keeps secrets out of version control and allows rotation without code changes.",
        "verify": "Confirm secrets are absent from git history and verify the application reads credentials from environment variables in tests.",
        "before": 'API_KEY = "sk-live-example-redacted"',
        "after": 'API_KEY = os.environ["APP_API_KEY"]',
    },
}


def _select_playbook(finding: FindingOut) -> dict[str, Any]:
    if finding.cwe and finding.cwe in _PLAYBOOKS:
        return _PLAYBOOKS[finding.cwe]
    cat = finding.category.lower()
    if "sql" in cat or "injection" in cat:
        return _PLAYBOOKS["CWE-89"]
    if "command" in cat:
        return _PLAYBOOKS["CWE-78"]
    if "xss" in cat or "script" in cat:
        return _PLAYBOOKS["CWE-79"]
    if "secret" in cat:
        return _PLAYBOOKS["CWE-798"]
    return {
        "topic": finding.category or "Security Weakness",
        "beginner": {
            "english": f"{finding.title}: {finding.explanation}",
            "hinglish": f"{finding.title}: Yeh issue code mein security weakness dikhata hai — {finding.explanation}",
            "hindi": f"{finding.title}: यह कोड में एक सुरक्षा कमजोरी दर्शाता है — {finding.explanation}",
        },
        "intermediate": {
            "english": f"{finding.explanation} Impact: {finding.potential_impact}",
            "hinglish": f"Technical detail: {finding.explanation} Potential risk: {finding.potential_impact}",
            "hindi": f"तकनीकी विवरण: {finding.explanation} संभावित प्रभाव: {finding.potential_impact}",
        },
        "advanced": {
            "english": f"[{finding.cwe or finding.category}] {finding.explanation} Mitigation: {finding.recommended_correction}",
            "hinglish": f"[{finding.cwe or finding.category}] {finding.explanation} Mitigation: {finding.recommended_correction}",
            "hindi": f"[{finding.cwe or finding.category}] {finding.explanation} समाधान: {finding.recommended_correction}",
        },
        "practice": finding.explanation,
        "fix": finding.recommended_correction,
        "verify": "Add an automated regression test covering both valid and adversarial inputs after applying the fix.",
        "before": finding.code_snippet or "# Insecure pattern observed",
        "after": f"# Recommended fix: {finding.recommended_correction}",
    }


def _try_llm_enrichment(
    finding: FindingOut,
    level: ExplanationLevel,
    language: ExplanationLanguage,
) -> dict[str, str] | None:
    """Optionally call Decepticon's LLMFactory only if configured and consented."""
    has_creds = any(
        os.environ.get(k, "").strip()
        for k in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "OPENROUTER_API_KEY")
    )
    if not has_creds:
        return None
    try:
        from decepticon.llm.factory import LLMFactory
        from decepticon_core.types.llm import ModelProfile

        factory = LLMFactory(profile=ModelProfile.ECO)
        model = factory.get_model("analyst")
        sanitized_snippet, _ = sanitize_untrusted_text(finding.code_snippet, max_chars=1200)
        prompt = (
            "You are AegisLab's defensive security educator. Explain the confirmed finding below "
            f"for level={level.value} in language={language.value}. Do NOT invent evidence outside the snippet.\n"
            f"Title: {finding.title}\nCWE: {finding.cwe or 'N/A'}\nFile: {finding.file_path}:{finding.line_start}\n"
            f"Snippet:\n{sanitized_snippet}\n"
            'Return strict JSON with keys: "what_it_means", "why_risky", "how_fix_works", "how_to_verify".'
        )
        resp = model.invoke(prompt)
        raw = str(getattr(resp, "content", "") or "").strip()
        if raw.startswith("```"):
            raw = raw.strip("`").removeprefix("json").strip()
        parsed = json.loads(raw)
        if isinstance(parsed, dict) and {"what_it_means", "why_risky", "how_fix_works", "how_to_verify"} <= set(parsed):
            return {k: str(parsed[k]) for k in ("what_it_means", "why_risky", "how_fix_works", "how_to_verify")}
    except Exception:
        return None
    return None


def explain_finding(
    finding: FindingOut,
    *,
    level: ExplanationLevel = ExplanationLevel.BEGINNER,
    language: ExplanationLanguage = ExplanationLanguage.ENGLISH,
    allow_external_ai: bool = False,
) -> ExplanationOut:
    """Produce a structured, evidence-grounded explanation for a finding."""
    playbook = _select_playbook(finding)
    what_it_means = playbook[level.value][language.value]

    why_map = {
        ExplanationLanguage.ENGLISH: finding.potential_impact,
        ExplanationLanguage.HINGLISH: f"Risk yeh hai: {finding.potential_impact}",
        ExplanationLanguage.HINDI: f"संभावित जोखिम: {finding.potential_impact}",
    }
    fix_map = {
        ExplanationLanguage.ENGLISH: playbook["fix"],
        ExplanationLanguage.HINGLISH: f"Solution kaise kaam karta hai: {playbook['fix']}",
        ExplanationLanguage.HINDI: f"सुधार कैसे काम करता है: {playbook['fix']}",
    }
    verify_map = {
        ExplanationLanguage.ENGLISH: playbook["verify"],
        ExplanationLanguage.HINGLISH: f"Verify karne ka tarika: {playbook['verify']}",
        ExplanationLanguage.HINDI: f"सत्यापन कैसे करें: {playbook['verify']}",
    }

    provider = "aegislab-local-pedagogical-engine"
    why_risky = why_map[language]
    how_fix_works = fix_map[language]
    how_to_verify = verify_map[language]

    if allow_external_ai:
        llm_out = _try_llm_enrichment(finding, level, language)
        if llm_out is not None:
            provider = "decepticon-litellm-factory"
            what_it_means = llm_out["what_it_means"]
            why_risky = llm_out["why_risky"]
            how_fix_works = llm_out["how_fix_works"]
            how_to_verify = llm_out["how_to_verify"]

    confirmed_evidence = [
        f"Static analyzer ({finding.scanner_source}, evidence={finding.evidence_type}) flagged `{finding.file_path}` at lines {finding.line_start}-{finding.line_end}.",
        f"Observed pattern snippet (secrets redacted): `{finding.code_snippet or 'N/A'}`.",
    ]
    theoretical = [
        "Actual exploitability depends on runtime reachability, input sanitization upstream, and deployment controls.",
        "Confirm whether untrusted external data can reach this code location before prioritizing emergency patching.",
    ]

    return ExplanationOut(
        finding_id=finding.id,
        level=level,
        language=language,
        summary=f"[{level.value.upper()} / {language.value.title()}] {playbook['topic']} in {finding.file_path}:{finding.line_start}",
        what_it_means=what_it_means,
        why_risky=why_risky,
        root_cause_practice=playbook["practice"],
        how_fix_works=how_fix_works,
        how_to_verify=how_to_verify,
        confirmed_evidence=confirmed_evidence,
        theoretical_considerations=theoretical,
        secure_code_example={"before": playbook["before"], "after": playbook["after"]},
        ai_provider_used=provider,
        confidence_note=f"Grounded in {finding.confidence.value}-confidence {finding.evidence_type} evidence.",
    )
