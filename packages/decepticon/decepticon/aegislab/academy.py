"""Module H: Security Learning Academy + Bilingual/Hinglish AI Tutor.

Covers all 10 required cybersecurity learning domains with beginner-friendly
and technical explanations, diagrams, safe educational examples, knowledge
checks, interactive quizzes, persisted user progress, and an interactive tutor.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from decepticon.aegislab.models import (
    AcademyModuleDetail,
    AcademyModuleSummary,
    ExplanationLanguage,
    ExplanationLevel,
    QuizQuestionOut,
    QuizResult,
    TutorResponse,
)
from decepticon.aegislab.storage import AegisStore


@dataclass(frozen=True)
class _ModuleSpec:
    id: str
    category: str
    title: str
    difficulty: str
    estimated_minutes: int
    introduction: str
    simple_explanation: str
    technical_explanation: str
    diagram_mermaid: str
    practical_example: str
    knowledge_check: list[str]
    quiz: list[QuizQuestionOut]


_CURRICULUM: tuple[_ModuleSpec, ...] = (
    _ModuleSpec(
        id="cybersecurity-fundamentals",
        category="Cybersecurity Fundamentals",
        title="CIA Triad, Risk, and Threat Modeling",
        difficulty="Beginner",
        estimated_minutes=12,
        introduction="Learn the core security properties—Confidentiality, Integrity, and Availability—and how risk is measured.",
        simple_explanation="Security ensures only authorized people read secrets (Confidentiality), nobody tampers with data (Integrity), and systems stay usable (Availability).",
        technical_explanation="Risk = Likelihood x Impact. Controls are classified as preventive, detective, or corrective, mapped across assets, threats, and vulnerabilities.",
        diagram_mermaid="flowchart LR\n  Asset[Protected Asset] --> C[Confidentiality]\n  Asset --> I[Integrity]\n  Asset --> A[Availability]",
        practical_example="Encrypting backups protects Confidentiality, checksums verify Integrity, and redundant storage preserves Availability.",
        knowledge_check=[
            "Differentiate confidentiality vs integrity with an example.",
            "Explain why least privilege reduces blast radius.",
        ],
        quiz=[
            QuizQuestionOut(
                id="q1",
                prompt="Which CIA triad property is violated when an attacker alters a database balance without permission?",
                options=["Confidentiality", "Integrity", "Availability", "Non-repudiation"],
                correct_index=1,
                explanation="Unauthorized modification of data violates Integrity.",
            ),
            QuizQuestionOut(
                id="q2",
                prompt="What does the principle of least privilege require?",
                options=[
                    "Giving every user admin rights for convenience",
                    "Granting only the minimum permissions needed for a task",
                    "Disabling logging on internal servers",
                    "Sharing one root password across teams",
                ],
                correct_index=1,
                explanation="Least privilege limits exposure if an account or service is compromised.",
            ),
        ],
    ),
    _ModuleSpec(
        id="networking-fundamentals",
        category="Networking Fundamentals",
        title="TCP/IP, DNS, and TLS/HTTPS Handshakes",
        difficulty="Beginner",
        estimated_minutes=15,
        introduction="Understand how packets travel, how domain names resolve, and how HTTPS protects traffic in transit.",
        simple_explanation="DNS acts like a phonebook turning domain names into IP addresses, while HTTPS wraps HTTP inside TLS encryption so eavesdroppers cannot read or modify requests.",
        technical_explanation="TLS 1.3 establishes authenticated ephemeral key exchange (ECDHE) with server X.509 certificate verification before transmitting HTTP application frames.",
        diagram_mermaid="sequenceDiagram\n  Client->>Server: ClientHello (TLS 1.3 + KeyShare)\n  Server-->>Client: ServerHello + Certificate + Finished\n  Client->>Server: Encrypted HTTP Request",
        practical_example="Always verify TLS certificates (`verify=True`) so an attacker on public Wi-Fi cannot spoof the server.",
        knowledge_check=[
            "Why does certificate validation matter in TLS?",
            "What is the difference between a firewall port filter and TLS encryption?",
        ],
        quiz=[
            QuizQuestionOut(
                id="q1",
                prompt="What risk occurs if an HTTP client sets `verify=False` when calling an HTTPS API?",
                options=[
                    "Faster DNS resolution",
                    "On-path attackers can intercept traffic with a forged certificate",
                    "SQL queries become unparameterized",
                    "CPU usage drops to zero",
                ],
                correct_index=1,
                explanation="Skipping certificate verification disables server authentication in TLS.",
            )
        ],
    ),
    _ModuleSpec(
        id="linux-security",
        category="Linux Security",
        title="Permissions, Processes, and Least-Privilege Hardening",
        difficulty="Beginner",
        estimated_minutes=14,
        introduction="Master Linux file permissions, service accounts, and why containers/services should avoid running as root.",
        simple_explanation="Every file and process on Linux has an owner and permission bits (`rwx`). Running web apps as a non-root user limits damage if the app has a bug.",
        technical_explanation="Combine POSIX user/group boundaries, restrictive file modes (`0700`/`0600` for secrets), capability dropping, and immutable read-only mounts.",
        diagram_mermaid="flowchart TD\n  Svc[Web Service UID 10001] -->|Read Only| App[/app/code]\n  Svc -->|Denied| Root[/etc/shadow]",
        practical_example="In Docker and systemd services, specify a dedicated non-root UID (`USER 10001:10001`) and drop Linux capabilities.",
        knowledge_check=[
            "Why should sensitive credential files use mode `0600`?",
            "What is the risk of `chmod 777` on application directories?",
        ],
        quiz=[
            QuizQuestionOut(
                id="q1",
                prompt="Which file permission mode restricts read/write access strictly to the file owner?",
                options=["0777", "0644", "0600", "0755"],
                correct_index=2,
                explanation="0600 grants read+write to the owner and zero permissions to group/others.",
            )
        ],
    ),
    _ModuleSpec(
        id="web-application-security",
        category="Web Application Security",
        title="Sessions, Authentication, XSS, and CSRF Defenses",
        difficulty="Intermediate",
        estimated_minutes=18,
        introduction="Explore browser trust boundaries, cookie flags, Cross-Site Scripting (XSS), and Cross-Site Request Forgery (CSRF).",
        simple_explanation="Browsers attach cookies automatically to requests. Security headers and flags like `HttpOnly` and `SameSite` stop scripts and third-party sites from abusing sessions.",
        technical_explanation="Pair `HttpOnly; Secure; SameSite=Lax` cookies with anti-CSRF tokens, strict Content-Security-Policy, and context-aware output encoding.",
        diagram_mermaid="flowchart LR\n  Input[Untrusted Input] --> Encode[Context-Aware Encoding / textContent]\n  Encode --> DOM[Safe DOM Render]",
        practical_example="Use `element.textContent = comment` instead of `element.innerHTML = comment` to prevent DOM XSS.",
        knowledge_check=[
            "What does the `HttpOnly` cookie attribute prevent?",
            "Why is `textContent` safer than `innerHTML`?",
        ],
        quiz=[
            QuizQuestionOut(
                id="q1",
                prompt="Which cookie flag prevents client-side JavaScript from reading a session cookie via `document.cookie`?",
                options=["Secure", "HttpOnly", "Max-Age", "Path=/"],
                correct_index=1,
                explanation="`HttpOnly` hides the cookie from JavaScript DOM APIs.",
            )
        ],
    ),
    _ModuleSpec(
        id="owasp-top-10",
        category="OWASP Top 10",
        title="Understanding the OWASP Top 10 Risk Categories",
        difficulty="Intermediate",
        estimated_minutes=20,
        introduction="Survey the top web security risks including Broken Access Control, Cryptographic Failures, and Injection.",
        simple_explanation="OWASP Top 10 is a global checklist of the most common and dangerous mistakes developers make in web software.",
        technical_explanation="A01 Broken Access Control leads the list: always enforce server-side object-level authorization (`owner == current_user`) rather than hiding UI buttons.",
        diagram_mermaid="flowchart TD\n  Req[API Request /projects/123] --> AuthN[Verify Identity]\n  AuthN --> AuthZ[Verify Ownership / Role]\n  AuthZ -->|Allowed| Data[Return Resource]",
        practical_example="Before returning a project or finding in an API route, check `project.owner_id == current_user.id`.",
        knowledge_check=[
            "Why are client-side UI checks insufficient for access control?",
            "Which OWASP category covers SQL and Command Injection?",
        ],
        quiz=[
            QuizQuestionOut(
                id="q1",
                prompt="An endpoint `/api/reports/42` returns another user's report because it does not check ownership. Which vulnerability is this?",
                options=["IDOR / Broken Access Control (A01)", "Weak TLS", "Reflected XSS", "Buffer Overflow"],
                correct_index=0,
                explanation="Missing object-level authorization is Broken Access Control (IDOR).",
            )
        ],
    ),
    _ModuleSpec(
        id="secure-coding",
        category="Secure Coding",
        title="Parameterized Queries, Safe Subprocesses, and Input Validation",
        difficulty="Intermediate",
        estimated_minutes=16,
        introduction="Write defensive code by separating code from data across SQL, OS processes, and deserializers.",
        simple_explanation="Never build commands or queries by gluing user strings together; use structured placeholders and safe parsers.",
        technical_explanation="Enforce driver-level query binding, `shell=False` argument vectors, `yaml.safe_load`, and explicit schema validation at trust boundaries.",
        diagram_mermaid="flowchart LR\n  User[User Input] --> Validator[Pydantic / Schema Validation]\n  Validator --> Param[Parameterized API / Safe Parser]",
        practical_example="`cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))` safely binds `user_id` as a parameter.",
        knowledge_check=[
            "Why does `subprocess.run(cmd_list, shell=False)` defeat command injection?",
            "Why should `pickle.loads` never receive untrusted bytes?",
        ],
        quiz=[
            QuizQuestionOut(
                id="q1",
                prompt="Which Python function safely parses untrusted YAML configuration without executing arbitrary constructors?",
                options=["yaml.load()", "yaml.unsafe_load()", "yaml.safe_load()", "pickle.loads()"],
                correct_index=2,
                explanation="`yaml.safe_load()` restricts deserialization to basic YAML types.",
            )
        ],
    ),
    _ModuleSpec(
        id="vulnerability-management",
        category="Vulnerability Management",
        title="CVSS, EPSS, Triage, and Remediation Verification",
        difficulty="Intermediate",
        estimated_minutes=14,
        introduction="Prioritize vulnerabilities using severity, exploit probability, reachability, and regression testing.",
        simple_explanation="Not every CVE affects your app equally. You check if your project actually uses the vulnerable version, fix the highest risks first, and write a test so it never returns.",
        technical_explanation="Combine CVSS base severity with EPSS exploitation probability and confirmed SBOM/manifest evidence, then close the loop via regression tests.",
        diagram_mermaid="flowchart LR\n  Discover[Detect] --> Triage[Confirm Reachability + CVSS/EPSS]\n  Triage --> Fix[Patch + Human Review]\n  Fix --> Verify[Regression Test]",
        practical_example="In AegisLab, compare confirmed dependency CVEs against external CVE advisories before scheduling upgrades.",
        knowledge_check=[
            "What is the difference between CVSS severity and EPSS probability?",
            "Why is regression testing part of vulnerability closure?",
        ],
        quiz=[
            QuizQuestionOut(
                id="q1",
                prompt="When is a published CVE confirmed applicable to your project?",
                options=[
                    "Whenever it appears on social media",
                    "When dependency/version evidence confirms the vulnerable component is present",
                    "Whenever CVSS is above 5.0",
                    "For every Python repository automatically",
                ],
                correct_index=1,
                explanation="Applicability requires supporting dependency, version, or code evidence.",
            )
        ],
    ),
    _ModuleSpec(
        id="defensive-security",
        category="Defensive Security",
        title="Defense-in-Depth, Secret Hygiene, and Fail-Closed Design",
        difficulty="Intermediate",
        estimated_minutes=15,
        introduction="Design systems that fail safely when configuration is missing and redact secrets across logs and reports.",
        simple_explanation="If a security check breaks or misses its config, the safest reaction is to deny access (fail closed) rather than letting everything through.",
        technical_explanation="Layered controls combine input quarantine, secret redaction at serialization boundaries, fail-closed scope gates, and human approval for code changes.",
        diagram_mermaid="flowchart TD\n  Check{Scope Valid?} -->|No| Deny[Fail-Closed Refusal]\n  Check -->|Yes| ReadOnly[Read-Only Analysis + Redaction]",
        practical_example="Store secrets in environment variables or vaults and mask tokens before writing logs or PDF reports.",
        knowledge_check=[
            "What does fail-closed mean?",
            "Why should reports redact detected credentials automatically?",
        ],
        quiz=[
            QuizQuestionOut(
                id="q1",
                prompt="What should an authorization check do if its policy file is missing or expired?",
                options=[
                    "Allow all requests temporarily",
                    "Refuse the action (fail-closed)",
                    "Delete the project",
                    "Disable authentication",
                ],
                correct_index=1,
                explanation="Fail-closed behavior denies access whenever valid authorization is absent.",
            )
        ],
    ),
    _ModuleSpec(
        id="security-monitoring",
        category="Security Monitoring",
        title="Log Correlation, Event Timelines, and Sigma Rules",
        difficulty="Intermediate",
        estimated_minutes=16,
        introduction="Turn raw authentication, WAF, and endpoint logs into structured alerts and portable Sigma detection rules.",
        simple_explanation="Individual log lines can look noisy, but sorting them on a timeline by actor and timestamp reveals suspicious chains like brute-force probes followed by web attacks.",
        technical_explanation="Sigma provides vendor-neutral YAML detection signatures (`logsource`, `detection`, `condition`) that translate into SIEM queries (e.g., Splunk SPL).",
        diagram_mermaid="flowchart LR\n  Logs[Raw Auth/WAF Logs] --> Parse[Normalize + Redact]\n  Parse --> Correlate[Timeline + Actor Correlation]\n  Correlate --> Sigma[Sigma Rule + Analyst Alert]",
        practical_example="Import sanitized JSONL logs in Blue Team Intelligence to correlate repeated failed logins with SQLi probes.",
        knowledge_check=[
            "Why is timestamp normalization essential for event timelines?",
            "What problem does the Sigma rule format solve?",
        ],
        quiz=[
            QuizQuestionOut(
                id="q1",
                prompt="What is the primary purpose of a Sigma rule?",
                options=[
                    "To automatically delete user accounts",
                    "To describe log-based threat detections in a SIEM-agnostic YAML format",
                    "To encrypt database backups",
                    "To compile C++ binaries",
                ],
                correct_index=1,
                explanation="Sigma is a generic, portable signature format for SIEM detection rules.",
            )
        ],
    ),
    _ModuleSpec(
        id="mitre-attack-fundamentals",
        category="MITRE ATT&CK Fundamentals",
        title="Tactics, Techniques, and Mapping Detections",
        difficulty="Intermediate",
        estimated_minutes=15,
        introduction="Learn how defenders organize adversary behaviors into Tactics (the why) and Techniques (the how) to spot detection gaps.",
        simple_explanation="MITRE ATT&CK is a shared dictionary that lets defenders map alerts and code weaknesses to real-world attacker behaviors.",
        technical_explanation="Mapping findings and Sigma rules to ATT&CK techniques highlights which kill-chain phases lack telemetry or preventive controls.",
        diagram_mermaid="flowchart LR\n  Tactic[Tactic: Initial Access] --> Tech[Technique: T1190 Exploit Public App]\n  Tech --> Control[Control: Input Validation + WAF Alert]",
        practical_example="Use the Security Knowledge Graph to trace how a code weakness maps to a defensive control.",
        knowledge_check=[
            "How do Tactics differ from Techniques in ATT&CK?",
            "How can defenders use ATT&CK to prioritize monitoring?",
        ],
        quiz=[
            QuizQuestionOut(
                id="q1",
                prompt="In MITRE ATT&CK, what does a 'Tactic' represent?",
                options=[
                    "A specific CVE number",
                    "The adversary's tactical goal (e.g., Initial Access, Execution)",
                    "A Python library version",
                    "An SSL certificate authority",
                ],
                correct_index=1,
                explanation="Tactics represent the 'why' (objective), while Techniques represent 'how' it is achieved.",
            )
        ],
    ),
)

_MODULE_BY_ID: dict[str, _ModuleSpec] = {m.id: m for m in _CURRICULUM}


def list_academy_modules(store: AegisStore, user_id: str) -> list[AcademyModuleSummary]:
    progress = store.get_academy_progress(user_id)
    out: list[AcademyModuleSummary] = []
    for m in _CURRICULUM:
        p = progress.get(m.id, {})
        out.append(
            AcademyModuleSummary(
                id=m.id,
                category=m.category,
                title=m.title,
                difficulty=m.difficulty,
                estimated_minutes=m.estimated_minutes,
                completed=bool(p.get("completed", False)),
                quiz_score=p.get("quiz_score"),
            )
        )
    return out


def get_academy_module(store: AegisStore, user_id: str, module_id: str) -> AcademyModuleDetail | None:
    m = _MODULE_BY_ID.get(module_id)
    if m is None:
        return None
    p = store.get_academy_progress(user_id).get(m.id, {})
    return AcademyModuleDetail(
        id=m.id,
        category=m.category,
        title=m.title,
        difficulty=m.difficulty,
        estimated_minutes=m.estimated_minutes,
        completed=bool(p.get("completed", False)),
        quiz_score=p.get("quiz_score"),
        introduction=m.introduction,
        simple_explanation=m.simple_explanation,
        technical_explanation=m.technical_explanation,
        diagram_mermaid=m.diagram_mermaid,
        practical_example=m.practical_example,
        knowledge_check=m.knowledge_check,
        quiz=m.quiz,
    )


def submit_academy_quiz(
    store: AegisStore,
    user_id: str,
    module_id: str,
    answers: dict[str, int],
) -> QuizResult | None:
    m = _MODULE_BY_ID.get(module_id)
    if m is None:
        return None
    correct = 0
    feedback: list[dict[str, object]] = []
    for q in m.quiz:
        chosen = answers.get(q.id)
        is_correct = chosen == q.correct_index
        if is_correct:
            correct += 1
        feedback.append(
            {
                "question_id": q.id,
                "chosen_index": chosen,
                "correct_index": q.correct_index,
                "correct": is_correct,
                "explanation": q.explanation,
            }
        )
    total = max(1, len(m.quiz))
    score_pct = round((correct / total) * 100)
    passed = score_pct >= 50
    store.save_academy_progress(user_id, module_id, completed=passed, quiz_score=score_pct)
    return QuizResult(
        module_id=module_id,
        score_pct=score_pct,
        correct_count=correct,
        total_questions=len(m.quiz),
        passed=passed,
        feedback=feedback,
    )


def ask_academy_tutor(
    *,
    question: str,
    language: ExplanationLanguage = ExplanationLanguage.ENGLISH,
    level: ExplanationLevel = ExplanationLevel.BEGINNER,
    allow_external_ai: bool = False,
) -> TutorResponse:
    """Answer defensive/educational cybersecurity questions safely in English, Hinglish, or Hindi."""
    q_lower = question.lower()
    if "hinglish" in q_lower and language == ExplanationLanguage.ENGLISH:
        language = ExplanationLanguage.HINGLISH
    elif "hindi" in q_lower and "hinglish" not in q_lower and language == ExplanationLanguage.ENGLISH:
        language = ExplanationLanguage.HINDI

    provider = "aegislab-academy-tutor"
    if allow_external_ai and any(
        os.environ.get(k, "").strip()
        for k in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "OPENROUTER_API_KEY")
    ):
        try:
            from decepticon.llm.factory import LLMFactory
            from decepticon_core.types.llm import ModelProfile

            factory = LLMFactory(profile=ModelProfile.ECO)
            model = factory.get_model("analyst")
            prompt = (
                "You are AegisLab's ethical cybersecurity educator. Never provide offensive exploit instructions "
                "against real targets. Answer clearly and defensively in "
                f"language={language.value} for level={level.value}.\nQuestion: {question}"
            )
            resp = model.invoke(prompt)
            text = str(getattr(resp, "content", "") or "").strip()
            if text:
                return TutorResponse(
                    answer=text,
                    language=language,
                    level=level,
                    key_takeaways=["Educational defensive guidance via configured LLM provider."],
                    safe_example=None,
                    related_modules=["owasp-top-10", "secure-coding"],
                    provider="decepticon-litellm-factory",
                )
        except Exception:
            pass

    if "sql" in q_lower or "sqli" in q_lower:
        answers = {
            ExplanationLanguage.ENGLISH: "SQL Injection happens when untrusted user input is concatenated directly into a SQL query string, allowing the input to alter the query's logic. Prevent it by using parameterized queries (`?` or `%s` placeholders).",
            ExplanationLanguage.HINGLISH: "SQL Injection tab hota hai jab user input ko bina validation ke seedha SQL query string mein jod diya jata hai. Isse attacker query ka logic badal sakta hai. Iska best solution hai parameterized queries (`?` placeholders) use karna taaki database user input ko sirf data maane, command nahi.",
            ExplanationLanguage.HINDI: "SQL इंजेक्शन तब होता है जब उपयोगकर्ता का इनपुट सीधे SQL क्वेरी स्ट्रिंग में जोड़ दिया जाता है। इससे बचने के लिए हमेशा पैरामीटराइज्ड क्वेरी (prepared statements) का उपयोग करें।",
        }
        return TutorResponse(
            answer=answers[language],
            language=language,
            level=level,
            key_takeaways=[
                "Separate SQL syntax from user values via parameterized queries.",
                "Never use f-strings or `+` concatenation for SQL values.",
            ],
            safe_example='cursor.execute("SELECT id, name FROM users WHERE email = ?", (email,))',
            related_modules=["secure-coding", "owasp-top-10"],
            provider=provider,
        )

    if "xss" in q_lower or "cross-site scripting" in q_lower:
        answers = {
            ExplanationLanguage.ENGLISH: "Cross-Site Scripting (XSS) occurs when an application embeds untrusted input into a web page without proper encoding/sanitization, letting attacker-supplied JavaScript run in a visitor's browser.",
            ExplanationLanguage.HINGLISH: "XSS (Cross-Site Scripting) tab hota hai jab website untrusted user text ko bina escape kiye HTML page mein dikha deti hai, jisse browser mein malicious JavaScript chal sakta hai. Text dikhane ke liye `innerHTML` ki jagah `textContent` use karein.",
            ExplanationLanguage.HINDI: "क्रॉस-साइट स्क्रिप्टिंग (XSS) तब होता है जब अविश्वसनीय इनपुट को बिना एन्कोडिंग के वेब पेज में दिखाया जाता है। इससे बचने के लिए `textContent` और CSP का उपयोग करें।",
        }
        return TutorResponse(
            answer=answers[language],
            language=language,
            level=level,
            key_takeaways=[
                "Prefer `textContent` or auto-escaping template engines over `innerHTML`.",
                "Add a strict Content-Security-Policy (CSP) header as defense-in-depth.",
            ],
            safe_example="commentElement.textContent = userComment;",
            related_modules=["web-application-security", "owasp-top-10"],
            provider=provider,
        )

    if "cvss" in q_lower:
        answers = {
            ExplanationLanguage.ENGLISH: "CVSS (Common Vulnerability Scoring System) is a 0.0–10.0 standard for measuring the technical severity of a vulnerability (attack vector, complexity, privileges, impact). Combine CVSS with EPSS and dependency confirmation to prioritize real risk.",
            ExplanationLanguage.HINGLISH: "CVSS ek 0 se 10 tak ka standard score hai jo batata hai ki koi vulnerability technically kitni serious hai. Real priority decide karne ke liye CVSS ke saath EPSS aur aapke project mein package usage bhi check karein.",
            ExplanationLanguage.HINDI: "CVSS 0 से 10 तक का एक मानक स्कोर है जो किसी भेद्यता की तकनीकी गंभीरता को मापता है। वास्तविक प्राथमिकता तय करने के लिए इसे EPSS और प्रोजेक्ट निर्भरता जांच के साथ देखें।",
        }
        return TutorResponse(
            answer=answers[language],
            language=language,
            level=level,
            key_takeaways=[
                "CVSS measures severity (0.0–10.0: Low, Medium, High, Critical).",
                "Severity alone is not exploitability—pair with EPSS and project context.",
            ],
            safe_example=None,
            related_modules=["vulnerability-management"],
            provider=provider,
        )

    if "https" in q_lower or "tls" in q_lower:
        answers = {
            ExplanationLanguage.ENGLISH: "HTTPS is HTTP protected by TLS. During the TLS handshake, the server proves its identity using a trusted X.509 certificate, and both sides negotiate ephemeral encryption keys so traffic cannot be read or modified in transit.",
            ExplanationLanguage.HINGLISH: "HTTPS ka matlab hai HTTP over TLS encryption. Connection shuru hote waqt server apna digital certificate dikhata hai aur client-server ek secret session key banate hain taaki beech mein koi data padh ya badal na sake.",
            ExplanationLanguage.HINDI: "HTTPS, TLS एन्क्रिप्शन के साथ HTTP है। हैंडशेक के दौरान सर्वर प्रमाणपत्र से अपनी पहचान सिद्ध करता है और डेटा ट्रांजिट में एन्क्रिप्ट रहता है।",
        }
        return TutorResponse(
            answer=answers[language],
            language=language,
            level=level,
            key_takeaways=[
                "TLS provides encryption, integrity, and server authentication.",
                "Never disable certificate verification (`verify=False`) in production.",
            ],
            safe_example="httpx.get('https://api.example.com/status', timeout=10.0)",
            related_modules=["networking-fundamentals", "defensive-security"],
            provider=provider,
        )

    if "auth" in q_lower or "password" in q_lower or "session" in q_lower:
        answers = {
            ExplanationLanguage.ENGLISH: "Prevent insecure authentication by hashing passwords with Argon2id/bcrypt/PBKDF2, enforcing MFA, rate-limiting login attempts, using `HttpOnly; Secure; SameSite=Lax` session cookies, and verifying object ownership on every API endpoint.",
            ExplanationLanguage.HINGLISH: "Insecure authentication rokne ke liye passwords ko Argon2id ya PBKDF2 se hash karein, login par rate-limit aur MFA lagayein, `HttpOnly` + `Secure` cookies use karein, aur har API request par authorization check karein.",
            ExplanationLanguage.HINDI: "असुरक्षित प्रमाणीकरण से बचने के लिए पासवर्ड को Argon2id/PBKDF2 से हैश करें, MFA और रेट-लिमिटिंग लागू करें, तथा प्रत्येक API एंडपॉइंट पर अनुमति जांचें।",
        }
        return TutorResponse(
            answer=answers[language],
            language=language,
            level=level,
            key_takeaways=[
                "Hash passwords with salted slow KDFs (Argon2id / PBKDF2-SHA256).",
                "Enforce server-side authorization checks on every protected resource.",
            ],
            safe_example="hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 200_000)",
            related_modules=["web-application-security", "owasp-top-10", "defensive-security"],
            provider=provider,
        )

    fallback = {
        ExplanationLanguage.ENGLISH: (
            "Great defensive question! In AegisLab Academy, start by identifying the asset, "
            "its trust boundary, and the preventive + detective controls needed. Explore the 10 Academy modules for hands-on safe examples."
        ),
        ExplanationLanguage.HINGLISH: (
            "Achha sawal hai! Security mein hamesha pehle asset, trust boundary, aur preventive/detective controls samjhein. "
            "Aap Academy ke 10 modules aur quizzes explore karke practical defensive coding seekh sakte hain."
        ),
        ExplanationLanguage.HINDI: (
            "यह एक अच्छा प्रश्न है! सुरक्षा समझने के लिए पहले सिस्टम की सीमा, संभावित जोखिम और बचाव के उपायों को देखें। अभ्यास के लिए अकादमी के 10 मॉड्यूल देखें।"
        ),
    }
    return TutorResponse(
        answer=fallback[language],
        language=language,
        level=level,
        key_takeaways=[
            "Identify the trust boundary before trusting external input.",
            "Combine preventive coding fixes with detective monitoring.",
        ],
        safe_example=None,
        related_modules=["cybersecurity-fundamentals", "secure-coding"],
        provider=provider,
    )
