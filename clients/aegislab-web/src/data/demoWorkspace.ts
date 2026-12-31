export interface DemoFinding {
  id: string;
  title: string;
  category: string;
  cwe: string;
  file: string;
  line: number;
  severity: "critical" | "high" | "medium" | "low";
  confidence: "high" | "medium";
  status: "unresolved" | "resolved";
  scanner: string;
  snippet: string;
  description: string;
  rootCause: string;
  impact: string;
  explanations: {
    beginner: { english: string; hinglish: string; hindi: string };
    intermediate: { english: string; hinglish: string; hindi: string };
    advanced: { english: string; hinglish: string; hindi: string };
  };
  remediation: {
    before: string;
    after: string;
    explanation: string;
    regressionTest: string;
  };
  references: string[];
}

export const DEMO_FINDINGS: DemoFinding[] = [
  {
    id: "AGL-DEMO-01",
    title: "SQL Injection via Dynamic Query Formatting",
    category: "Injection",
    cwe: "CWE-89",
    file: "services/ledger/queries.py",
    line: 42,
    severity: "critical",
    confidence: "high",
    status: "unresolved",
    scanner: "repoguard-python-ast",
    snippet: 'cursor.execute(f"SELECT id, balance FROM accounts WHERE owner = \'{username}\'")',
    description: "Database execute() receives an f-string interpolated with runtime user input.",
    rootCause: "Constructing SQL statements via Python f-strings instead of driver-level parameter placeholders.",
    impact: "Attackers can manipulate query predicates to extract unauthorized account rows or bypass lookups.",
    explanations: {
      beginner: {
        english:
          "User input is glued directly into the SQL command string. Because the database cannot tell where your command stops and user text starts, special characters like quotes can alter the query.",
        hinglish:
          "User ka input seedha SQL query string mein joda gaya hai. Database yeh alag nahi kar paata ki code ka command kahan khatam hua aur user data kahan se shuru hua, isliye quotes daal kar query badli ja sakti hai.",
        hindi:
          "उपयोगकर्ता का इनपुट सीधे SQL क्वेरी स्ट्रिंग में जोड़ा गया है। डेटाबेस कमांड और डेटा में अंतर नहीं कर पाता, जिससे क्वेरी का व्यवहार बदला जा सकता है।",
      },
      intermediate: {
        english:
          "Interpolating `username` via f-string merges SQL control tokens with untrusted data before query compilation, breaking the parser boundary at `sqlite3.Cursor.execute`.",
        hinglish:
          "f-string se `username` jodne par SQL parser boundary toot jati hai aur untrusted string query ke AST ko modify kar sakti hai.",
        hindi:
          "f-स्ट्रिंग इंटरपोलेशन से SQL पार्सर की सीमा टूटती है और अविश्वसनीय इनपुट क्वेरी की संरचना बदल सकता है।",
      },
      advanced: {
        english:
          "CWE-89 breaks protocol-level query parameterization. Bind scalar values via `(username,)` placeholders, enforce least-privilege DB roles, and validate dynamic identifiers via static allowlists.",
        hinglish:
          "CWE-89 driver-level parameterization boundary todta hai. Scalar values ko `(username,)` placeholder se bind karein aur DB role ko least-privilege rakhein.",
        hindi:
          "CWE-89 ड्राइवर-स्तरीय पैरामीटराइजेशन सीमा को तोड़ता है। स्केलर मानों को प्लेसहोल्डर से बाइंड करें और न्यूनतम डेटाबेस विशेषाधिकार लागू करें।",
      },
    },
    remediation: {
      before: 'query = f"SELECT id, balance FROM accounts WHERE owner = \'{username}\'"\nreturn cursor.execute(query).fetchall()',
      after: 'query = "SELECT id, balance FROM accounts WHERE owner = ?"\nreturn cursor.execute(query, (username,)).fetchall()',
      explanation: "Parameterized queries transmit the SQL structure separately from bound values so input is never parsed as SQL syntax.",
      regressionTest: "def test_sqli_payload_blocked(conn):\n    assert fetch_account(conn, \"' OR '1'='1\") == []",
    },
    references: [
      "https://cwe.mitre.org/data/definitions/89.html",
      "https://owasp.org/Top10/A03_2021-Injection/",
    ],
  },
  {
    id: "AGL-DEMO-02",
    title: "OS Command Execution with shell=True",
    category: "Command Injection",
    cwe: "CWE-78",
    file: "services/diagnostics/netcheck.py",
    line: 19,
    severity: "critical",
    confidence: "high",
    status: "unresolved",
    scanner: "repoguard-python-ast",
    snippet: 'subprocess.run(f"ping -c 1 {target_host}", shell=True, check=False)',
    description: "Shell-enabled subprocess invocation passes unvalidated host string to /bin/sh.",
    rootCause: "Setting `shell=True` with formatted strings lets shell metacharacters chain extra commands.",
    impact: "Unvalidated host input can execute arbitrary OS commands under the service account.",
    explanations: {
      beginner: {
        english: "Running a terminal command with `shell=True` lets extra operators like `;` or `&&` run unintended commands.",
        hinglish: "`shell=True` ke saath command chalane par `;` ya `&&` jaise symbols extra terminal commands chala sakte hain.",
        hindi: "`shell=True` के साथ कमांड चलाने पर `;` या `&&` अतिरिक्त शेल कमांड चला सकते हैं।",
      },
      intermediate: {
        english: "`subprocess.run(..., shell=True)` invokes `/bin/sh -c`, interpreting separators and subshell syntax.",
        hinglish: "`shell=True` `/bin/sh -c` invoke karta hai jo metacharacters ko command separator maanta hai.",
        hindi: "`shell=True` `/bin/sh -c` को कॉल करता है जो विशेष वर्णों को कमांड विभाजक मानता है।",
      },
      advanced: {
        english: "Enforce `shell=False` with an explicit argv array and validate `target_host` with `ipaddress.ip_address()` or strict hostname allowlisting.",
        hinglish: "`shell=False` ke saath argv array use karein aur `ipaddress.ip_address()` se strict validation lagayein.",
        hindi: "`shell=False` के साथ argv ऐरे उपयोग करें और सख्त इनपुट अनुमति-सूची लागू करें।",
      },
    },
    remediation: {
      before: 'subprocess.run(f"ping -c 1 {target_host}", shell=True, check=False)',
      after: 'validated = str(ipaddress.ip_address(target_host))\nsubprocess.run(["ping", "-c", "1", validated], shell=False, check=True)',
      explanation: "Passing an argument vector with `shell=False` bypasses shell parsing and validates the IP address first.",
      regressionTest: "def test_rejects_shell_metacharacters():\n    with pytest.raises(ValueError):\n        check_host(\"127.0.0.1; id\")",
    },
    references: ["https://cwe.mitre.org/data/definitions/78.html"],
  },
  {
    id: "AGL-DEMO-03",
    title: "DOM Cross-Site Scripting Sink (innerHTML)",
    category: "Cross-Site Scripting",
    cwe: "CWE-79",
    file: "web/components/CommentCard.tsx",
    line: 28,
    severity: "high",
    confidence: "medium",
    status: "unresolved",
    scanner: "repoguard-multilang-rules",
    snippet: "containerRef.current.innerHTML = comment.renderedBody;",
    description: "Assigns unescaped comment content directly into DOM `innerHTML`.",
    rootCause: "Writing raw strings to an HTML-parsing DOM property instead of a text node.",
    impact: "Malicious markup or event handlers can execute JavaScript inside authenticated sessions.",
    explanations: {
      beginner: {
        english: "`innerHTML` tells the browser to run tags and scripts inside a comment rather than displaying plain text.",
        hinglish: "`innerHTML` browser ko bolta hai ki text ko HTML code ki tarah parse kare, jisse script tag run ho sakta hai.",
        hindi: "`innerHTML` ब्राउज़र को स्ट्रिंग को HTML के रूप में पार्स करने देता है, जिससे स्क्रिप्ट चल सकती है।",
      },
      intermediate: {
        english: "DOM XSS occurs when untrusted data reaches `innerHTML` without HTML sanitization or text-node escaping.",
        hinglish: "Untrusted data bina sanitization ke `innerHTML` tak pahunchne par DOM XSS hota hai.",
        hindi: "बिना सैनिटाइजेशन के अविश्वसनीय डेटा `innerHTML` में जाने पर DOM XSS होता है।",
      },
      advanced: {
        english: "Replace `innerHTML` with `textContent` or JSX interpolation, and deploy a restrictive Content-Security-Policy.",
        hinglish: "`innerHTML` ki jagah `textContent` use karein aur strict Content-Security-Policy configure karein.",
        hindi: "`innerHTML` के स्थान पर `textContent` उपयोग करें और सख्त Content-Security-Policy लागू करें।",
      },
    },
    remediation: {
      before: "containerRef.current.innerHTML = comment.renderedBody;",
      after: "containerRef.current.textContent = comment.renderedBody;",
      explanation: "`textContent` inserts characters literally without invoking the HTML parser.",
      regressionTest: "expect(container.querySelector('img')).toBeNull();",
    },
    references: ["https://cwe.mitre.org/data/definitions/79.html"],
  },
  {
    id: "AGL-DEMO-04",
    title: "Vulnerable Dependency: PyYAML 5.3.1",
    category: "Vulnerable Component",
    cwe: "CWE-502",
    file: "requirements.txt",
    line: 4,
    severity: "high",
    confidence: "medium",
    status: "unresolved",
    scanner: "repoguard-sca",
    snippet: "PyYAML==5.3.1",
    description: "Pinned dependency matches offline advisory baseline for CVE-2020-14343.",
    rootCause: "Outdated PyYAML version prior to 5.4.",
    impact: "Unsafe `yaml.load()` calls on untrusted input can lead to arbitrary code execution.",
    explanations: {
      beginner: {
        english: "An older third-party library version in `requirements.txt` has a known security flaw.",
        hinglish: "`requirements.txt` mein purana library version hai jisme known security bug report hua hai.",
        hindi: "`requirements.txt` में पुरानी लाइब्रेरी का संस्करण है जिसमें ज्ञात सुरक्षा दोष है।",
      },
      intermediate: {
        english: "PyYAML <5.4 permits arbitrary code execution via `FullLoader` when parsing untrusted YAML.",
        hinglish: "PyYAML <5.4 mein `FullLoader` untrusted YAML parse karte waqt code execution allow kar sakta hai.",
        hindi: "PyYAML <5.4 अविश्वसनीय YAML पार्स करते समय कोड निष्पादन की अनुमति दे सकता है।",
      },
      advanced: {
        english: "Upgrade PyYAML to >=5.4 (or 6.x) and audit all call sites to ensure `yaml.safe_load()` is used.",
        hinglish: "PyYAML ko >=5.4 par upgrade karein aur har jagah `yaml.safe_load()` enforce karein.",
        hindi: "PyYAML को >=5.4 पर अपग्रेड करें और सभी कॉल साइट पर `yaml.safe_load()` सुनिश्चित करें।",
      },
    },
    remediation: {
      before: "PyYAML==5.3.1",
      after: "PyYAML>=6.0.2",
      explanation: "Upgrading clears CVE-2020-14343; pair with `yaml.safe_load()` in Python code.",
      regressionTest: "assert yaml.safe_load('key: value') == {'key': 'value'}",
    },
    references: ["https://nvd.nist.gov/vuln/detail/CVE-2020-14343"],
  },
  {
    id: "AGL-DEMO-05",
    title: "Weak Digest Algorithm (MD5) for Integrity Token",
    category: "Cryptography",
    cwe: "CWE-328",
    file: "services/auth/tokens.py",
    line: 14,
    severity: "medium",
    confidence: "high",
    status: "resolved",
    scanner: "repoguard-python-ast",
    snippet: "digest = hashlib.md5(token.encode('utf-8')).hexdigest()",
    description: "Replaced MD5 digest with SHA-256 in the verified remediation baseline.",
    rootCause: "Use of collision-prone legacy hash function `hashlib.md5`.",
    impact: "Weak digests undermine collision resistance and token integrity verification.",
    explanations: {
      beginner: {
        english: "MD5 is an old hashing formula that modern computers can break with collisions.",
        hinglish: "MD5 ek purana hash function hai jise modern systems collide kar sakte hain; SHA-256 use karein.",
        hindi: "MD5 एक पुराना हैश फ़ंक्शन है जो टकराव के प्रति संवेदनशील है; SHA-256 का उपयोग करें।",
      },
      intermediate: {
        english: "`hashlib.md5` lacks collision resistance; switch integrity checks to `hashlib.sha256`.",
        hinglish: "`hashlib.md5` collision-resistant nahi hai; integrity ke liye `hashlib.sha256` use karein.",
        hindi: "`hashlib.md5` टकराव-रोधी नहीं है; अखंडता जांच के लिए `hashlib.sha256` अपनाएं।",
      },
      advanced: {
        english: "Use SHA-256/SHA-3 for digests, HMAC-SHA256 for message authentication, and Argon2id for passwords.",
        hinglish: "Digests ke liye SHA-256 aur password hashing ke liye Argon2id ya PBKDF2-SHA256 use karein.",
        hindi: "डाइजेस्ट के लिए SHA-256 और पासवर्ड हैशिंग के लिए Argon2id या PBKDF2-SHA256 उपयोग करें।",
      },
    },
    remediation: {
      before: "digest = hashlib.md5(token.encode('utf-8')).hexdigest()",
      after: "digest = hashlib.sha256(token.encode('utf-8')).hexdigest()",
      explanation: "SHA-256 provides 256-bit collision-resistant digest output.",
      regressionTest: "assert len(hash_token('sample')) == 64",
    },
    references: ["https://cwe.mitre.org/data/definitions/328.html"],
  },
  {
    id: "AGL-DEMO-06",
    title: "Unbounded Buffer Copy (strcpy)",
    category: "Memory Safety",
    cwe: "CWE-120",
    file: "native/parser/frame.c",
    line: 88,
    severity: "low",
    confidence: "medium",
    status: "unresolved",
    scanner: "repoguard-multilang-rules",
    snippet: "strcpy(header_buf, raw_frame_label);",
    description: "Unbounded string copy into fixed stack buffer.",
    rootCause: "Using `strcpy` without destination buffer length checking.",
    impact: "Oversized input strings can overflow `header_buf`.",
    explanations: {
      beginner: {
        english: "`strcpy` copies text until it sees a zero byte, even if the destination box is too small.",
        hinglish: "`strcpy` destination buffer ka size check kiye bina copy karta hai, jisse overflow ho sakta hai.",
        hindi: "`strcpy` गंतव्य बफर का आकार जांचे बिना कॉपी करता है, जिससे बफर ओवरफ्लो हो सकता है।",
      },
      intermediate: {
        english: "Replace `strcpy` with `snprintf` to bound writes to `sizeof(header_buf)`.",
        hinglish: "`strcpy` ki jagah `snprintf` use karein taaki buffer size bound rahe.",
        hindi: "बफर आकार की सीमा बनाए रखने के लिए `strcpy` के स्थान पर `snprintf` उपयोग करें।",
      },
      advanced: {
        english: "Use `snprintf(header_buf, sizeof(header_buf), \"%s\", raw_frame_label)` and validate return truncation.",
        hinglish: "`snprintf` ke saath truncation check aur compiler stack-protector flags enable karein.",
        hindi: "`snprintf` के साथ ट्रंकेशन जांच और कंपाइलर स्टैक सुरक्षा लागू करें।",
      },
    },
    remediation: {
      before: "strcpy(header_buf, raw_frame_label);",
      after: 'snprintf(header_buf, sizeof(header_buf), "%s", raw_frame_label);',
      explanation: "`snprintf` guarantees null-termination within the exact destination buffer size.",
      regressionTest: "assert(strlen(out_buf) < sizeof(out_buf));",
    },
    references: ["https://cwe.mitre.org/data/definitions/120.html"],
  },
];

export const TOUR_STEPS = [
  {
    step: "01",
    title: "Define Scope",
    heading: "Fail-closed authorization before analysis begins",
    summary:
      "Register asset ownership, approved targets, exclusions, operating mode, and expiration. Read-only local mode is enforced by default.",
    previewTitle: "Scope Guardian Policy · AUTH-2026-LAB",
    lines: [
      "operating_mode : read_only (default)",
      "approved_scope : ./acme-ledger-api",
      "excluded_assets: prod-billing-db.internal",
      "expires_at     : 2027-01-30T00:00:00Z",
      "status         : VERIFIED · NON-INVASIVE",
    ],
  },
  {
    step: "02",
    title: "Analyze Your Project",
    heading: "Deterministic static, secret, and dependency inspection",
    summary:
      "RepoGuard AI walks validated local directories read-only across Python, JS/TS, Java, C/C++, PHP, and Go, consolidating duplicates and redacting secrets.",
    previewTitle: "RepoGuard Static & SCA Pipeline",
    lines: [
      "[ast]    services/ledger/queries.py ............ 1 critical",
      "[ast]    services/diagnostics/netcheck.py ...... 1 critical",
      "[rules]  web/components/CommentCard.tsx ........ 1 high",
      "[sca]    requirements.txt (PyYAML==5.3.1) ...... 1 high",
      "[dedupe] 6 raw hits consolidated -> 6 unique findings",
    ],
  },
  {
    step: "03",
    title: "Identify Security Findings",
    heading: "Prioritized findings anchored to real file locations",
    summary:
      "Every finding links to exact line numbers, redacted snippets, CWE classifications, confidence levels, and verification status.",
    previewTitle: "Consolidated Finding Queue",
    lines: [
      "CRITICAL  CWE-89   services/ledger/queries.py:42      [unresolved]",
      "CRITICAL  CWE-78   services/diagnostics/netcheck.py:19 [unresolved]",
      "HIGH      CWE-79   web/components/CommentCard.tsx:28   [unresolved]",
      "MEDIUM    CWE-328  services/auth/tokens.py:14          [resolved]",
    ],
  },
  {
    step: "04",
    title: "Understand Vulnerabilities",
    heading: "Adaptive explanations in English, Hinglish, and Hindi",
    summary:
      "Switch between Beginner, Intermediate, and Advanced explanations grounded strictly in confirmed code evidence.",
    previewTitle: "AI Vulnerability Explainer · Beginner / Hinglish",
    lines: [
      "Confirmed Evidence : f-string passed to cursor.execute() at line 42",
      "Root Cause Practice: Concatenating user input into SQL template",
      "Hinglish Summary   : Database SQL command aur user data alag nahi",
      "                     kar paata; parameterized placeholders use karein.",
    ],
  },
  {
    step: "05",
    title: "Generate Secure Fixes",
    heading: "Human-reviewed patches with regression tests",
    summary:
      "Inspect side-by-side before/after code diffs and verification tests. AegisLab never auto-commits or pushes changes without explicit human approval.",
    previewTitle: "Remediation Proposal · Human Approval Gate",
    lines: [
      "- cursor.execute(f\"SELECT ... WHERE owner = '{username}'\")",
      "+ cursor.execute(\"SELECT ... WHERE owner = ?\", (username,))",
      "Regression Test: assert fetch_account(conn, \"' OR '1'='1\") == []",
      "Decision Gate  : PENDING -> requires explicit reviewer sign-off",
    ],
  },
  {
    step: "06",
    title: "Verify Improvements",
    heading: "Compare audit baselines and monitor defensive signals",
    summary:
      "Track newly detected, resolved, and recurring issues across audits while correlating Blue Team logs and Sigma rules.",
    previewTitle: "History Delta & Blue Team Correlation",
    lines: [
      "Baseline vs Current : -1 medium resolved (CWE-328)",
      "Scope Compatibility : MATCH (repoguard-static-v1 / read_only)",
      "Blue Team Telemetry : 2 alerts correlated -> Sigma YAML exported",
    ],
  },
  {
    step: "07",
    title: "Generate Reports",
    heading: "Sanitized Executive and Technical deliverables",
    summary:
      "Export redacted PDF, HTML, JSON, or OASIS SARIF 2.1.0 reports tailored for engineering teams or leadership.",
    previewTitle: "Report Export Pipeline",
    lines: [
      "Formats : PDF 1.4 | HTML | JSON | SARIF 2.1.0",
      "Styles  : Executive Summary | Technical Evidence",
      "Guard   : Automatic secret redaction applied prior to export",
    ],
  },
];

export const FAQ_ITEMS = [
  {
    q: "What is AegisLab?",
    a: "AegisLab is an open-source, defensive-first cybersecurity workbench built on top of BitterSecurity/Decepticon (Apache-2.0). It combines read-only static and dependency analysis, multi-level AI explanations, human-approved remediation workflows, Blue Team log analysis, CVE intelligence, and interactive cybersecurity education.",
  },
  {
    q: "How does RepoGuard AI work?",
    a: "RepoGuard AI inspects local repository directories in read-only mode using Python AST analysis, multi-language static rules, secret pattern detection (with immediate redaction), dependency manifest parsing, and optional host-installed Semgrep or Gitleaks runs. Duplicate detections are consolidated by deterministic fingerprints.",
  },
  {
    q: "Does AegisLab support multiple programming languages?",
    a: "Yes. RepoGuard AI analyzes Python, JavaScript, TypeScript, Java, C, C++, PHP, and Go source files, along with PyPI, npm, Go, and Composer dependency manifests.",
  },
  {
    q: "Can beginners use AegisLab?",
    a: "Yes. AegisLab is built for students and developers as well as security analysts. Every finding includes a Beginner explanation mode and an interactive 10-track Learning Academy with diagrams, quizzes, and an AI tutor.",
  },
  {
    q: "How does AI vulnerability explanation work?",
    a: "The AI Explainer translates confirmed finding evidence into Beginner, Intermediate, or Advanced guidance across English, Hinglish, and Hindi. It clearly separates observed file/line evidence from theoretical runtime considerations.",
  },
  {
    q: "Can I use local AI models?",
    a: "Yes. By default, AegisLab runs 100% locally without external AI calls. When you opt in to external AI enrichment, AegisLab reuses Decepticon's LiteLLM model factory, which supports local Ollama endpoints as well as configured cloud providers.",
  },
  {
    q: "How is source-code privacy handled?",
    a: "Repository source code is never uploaded to external AI providers unless you explicitly enable consent. Detected secrets and credentials are automatically redacted before persistence, prompt wrapping, audit logging, and report generation.",
  },
  {
    q: "Does AegisLab perform automatic remediation?",
    a: "No. Remediation proposals are strictly human-in-the-loop. AegisLab generates before/after code diffs, regression tests, and checklists, and records explicit Accept or Reject reviewer decisions without auto-committing or modifying production systems.",
  },
  {
    q: "How are external security assessments authorized?",
    a: "The centralized Scope Guardian enforces fail-closed rules built on Decepticon's MachineEnforcement evaluator. Non-local assessments require explicit owner authorization, approved scope targets, exclusions, rules of engagement, and a future expiration timestamp.",
  },
  {
    q: "Is AegisLab open source?",
    a: "Yes. AegisLab is licensed under the Apache License 2.0, preserving all upstream BitterSecurity/Decepticon copyright notices and third-party license attributions.",
  },
];
