"""
Unsafe code pattern detector — finds SQL injection, eval(), shell injection,
unsafe deserialization, and other dangerous code patterns via regex + AST.
"""
import re
import ast
import logging
from pathlib import Path

from Analyzer.security.models import SecurityFinding

log = logging.getLogger(__name__)

# ── Regex-based rules ────────────────────────────────────────────────────────
# (rule_id, severity, pattern, description)
# UNIVERSAL rules fire on all scannable files
_UNIVERSAL_RULES: list[tuple[str, str, re.Pattern, str]] = [
    # SQL Injection — string formatting into SQL (language agnostic)
    ("SQL_INJECTION",       "HIGH",
     re.compile(r'(?:execute|query|cursor\.execute)\s*\(\s*[f"\'].*?(?:%s|{|}|\+)', re.I),
     "Possible SQL injection: user data concatenated into query string"),
    ("SQL_INJECTION_FMT",   "HIGH",
     re.compile(r'(?:SELECT|INSERT|UPDATE|DELETE|DROP)\s+.*?\s*(?:%\s*\(|\.format\s*\(|f["\'])', re.I),
     "Possible SQL injection via string formatting in SQL statement"),
    # Hardcoded IPs
    ("HARDCODED_IP",        "LOW",
     re.compile(r'["\'](?!0\.0\.0\.0|127\.0\.0\.1|localhost)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})["\']'),
     "Hardcoded IP address — consider using configuration"),
]

# Python-specific rules
_PYTHON_RULES: list[tuple[str, str, re.Pattern, str]] = [
    ("UNSAFE_EVAL",         "CRITICAL", re.compile(r'\beval\s*\('),
     "eval() can execute arbitrary code"),
    ("UNSAFE_EXEC",         "HIGH",     re.compile(r'\bexec\s*\((?!\s*open)'),
     "exec() can execute arbitrary code"),
    ("SHELL_INJECTION",     "HIGH",
     re.compile(r'(?:os\.system|subprocess\.call|subprocess\.run|popen)\s*\([^)]*(?:f["\']|\+|format\s*\()', re.I),
     "Shell command built with dynamic string — possible injection"),
    ("SHELL_INJECTION_STR", "MEDIUM",
     re.compile(r'(?:os\.system|subprocess\.call|subprocess\.run|popen)\s*\(\s*["\'].*?["\']', re.I),
     "Shell command with hardcoded string — verify no injection risk"),
    ("UNSAFE_PICKLE",       "HIGH",     re.compile(r'\bpickle\.loads?\s*\('),
     "pickle.load() on untrusted data can execute arbitrary code"),
    ("UNSAFE_YAML_LOAD",    "MEDIUM",   re.compile(r'\byaml\.load\s*\([^,)]+\)'),
     "yaml.load() without Loader= is unsafe; use yaml.safe_load()"),
    ("UNSAFE_MARSHAL",      "HIGH",     re.compile(r'\bmarshal\.loads?\s*\('),
     "marshal.load() can execute arbitrary code from untrusted input"),
    ("PATH_TRAVERSAL",      "MEDIUM",
     re.compile(r'open\s*\([^)]*(?:request|user|input|param|arg)', re.I),
     "File open with user-controlled path — possible path traversal"),
    ("DEBUG_ENABLED",       "LOW",
     re.compile(r'(?:DEBUG|debug)\s*=\s*True'),
     "Debug mode enabled in source — do not deploy to production"),
]

# JavaScript / TypeScript rules
_JS_RULES: list[tuple[str, str, re.Pattern, str]] = [
    ("JS_EVAL",             "CRITICAL", re.compile(r'\beval\s*\('),
     "eval() can execute arbitrary JavaScript"),
    ("JS_INNER_HTML",       "MEDIUM",   re.compile(r'\.innerHTML\s*='),
     "innerHTML assignment can lead to XSS"),
    ("JS_DOCUMENT_WRITE",   "MEDIUM",   re.compile(r'document\.write\s*\('),
     "document.write() can lead to XSS"),
    ("JS_CHILD_PROCESS",    "HIGH",
     re.compile(r'(?:exec|execSync|spawn|spawnSync)\s*\([^)]*(?:\+|`|\$\{)', re.I),
     "child_process with dynamic string — possible shell injection"),
    ("JS_PROTO_POLLUTION",  "HIGH",
     re.compile(r'__proto__\s*[\[=]|prototype\s*\['),
     "Prototype pollution vulnerability pattern"),
    ("JS_DANGEROUSLY_SET",  "HIGH",
     re.compile(r'dangerouslySetInnerHTML'),
     "dangerouslySetInnerHTML bypasses React XSS protection"),
]

# Java / Kotlin rules
_JAVA_RULES: list[tuple[str, str, re.Pattern, str]] = [
    ("JAVA_RUNTIME_EXEC",   "HIGH",
     re.compile(r'Runtime\.getRuntime\(\)\.exec\s*\(|ProcessBuilder\s*\('),
     "Runtime.exec() / ProcessBuilder can lead to shell injection"),
    ("JAVA_SQL_INJECTION",  "HIGH",
     re.compile(r'(?:createStatement|prepareStatement).*?\+|Statement\.execute\s*\([^?]', re.I),
     "JDBC string concatenation into SQL — use PreparedStatement with placeholders"),
    ("JAVA_REFLECTION",     "MEDIUM",
     re.compile(r'Class\.forName\s*\(|getMethod\s*\(|getDeclaredMethod'),
     "Reflection can bypass access control — ensure input is validated"),
    ("JAVA_UNSAFE_DESER",   "HIGH",
     re.compile(r'\.readObject\s*\(|ObjectInputStream'),
     "Java deserialization of untrusted data can execute arbitrary code"),
    ("JAVA_XML_INJECTION",  "HIGH",
     re.compile(r'DocumentBuilderFactory|SAXParserFactory|XMLInputFactory', re.I),
     "XML parser without XXE protection — disable external entity processing"),
    ("JAVA_WEAK_CRYPTO",    "MEDIUM",
     re.compile(r'getInstance\s*\(["\'](?:MD5|SHA-1|DES|RC4)["\']', re.I),
     "Weak cryptographic algorithm in use"),
]

# Go rules
_GO_RULES: list[tuple[str, str, re.Pattern, str]] = [
    ("GO_SHELL_INJECTION",  "HIGH",
     re.compile(r'exec\.Command\s*\([^)]*(?:\+|fmt\.Sprintf|fmt\.Sprint)', re.I),
     "exec.Command with dynamic string — possible shell injection"),
    ("GO_SQL_INJECTION",    "HIGH",
     re.compile(r'db\.(?:Exec|Query|QueryRow)\s*\([^)]*(?:\+|fmt\.Sprintf|fmt\.Sprint)', re.I),
     "database/sql query with string concatenation — use parameterized queries"),
    ("GO_INSECURE_TLS",     "MEDIUM",
     re.compile(r'InsecureSkipVerify\s*:\s*true'),
     "TLS certificate verification disabled"),
    ("GO_WEAK_RAND",        "MEDIUM",
     re.compile(r'math/rand|rand\.Intn\s*\(|rand\.Int\s*\('),
     "math/rand is not cryptographically secure; use crypto/rand for secrets"),
]

# Rust rules
_RUST_RULES: list[tuple[str, str, re.Pattern, str]] = [
    ("RUST_UNSAFE_BLOCK",   "HIGH",
     re.compile(r'\bunsafe\s*\{'),
     "unsafe block bypasses Rust memory safety guarantees — review carefully"),
    ("RUST_FROM_UTF8_UNCHECKED", "HIGH",
     re.compile(r'from_utf8_unchecked'),
     "from_utf8_unchecked can cause undefined behavior on invalid UTF-8"),
    ("RUST_COMMAND_INJECT", "HIGH",
     re.compile(r'Command::new\s*\([^)]*(?:format!|concat!|\+)'),
     "std::process::Command with dynamic string — possible injection"),
]

# Ruby rules
_RUBY_RULES: list[tuple[str, str, re.Pattern, str]] = [
    ("RUBY_EVAL",           "CRITICAL", re.compile(r'\beval\s*[({]|\beval\s+["\']'),
     "eval() can execute arbitrary Ruby code"),
    ("RUBY_BACKTICK_EXEC",  "HIGH",     re.compile(r'`[^`]{3,}`|%x\{'),
     "Backtick execution can lead to shell injection"),
    ("RUBY_SEND_INJECT",    "HIGH",     re.compile(r'\.send\s*\(.*?(?:params|request|input)', re.I),
     "Object#send with user input can lead to method injection"),
    ("RUBY_SQL_INJECTION",  "HIGH",
     re.compile(r'where\s*\(["\'].*?#\{|execute\s*\(["\'].*?#\{', re.I),
     "Rails/ActiveRecord SQL injection via string interpolation"),
    ("RUBY_YAML_LOAD",      "HIGH",
     re.compile(r'YAML\.load\s*\((?!.*safe)', re.I),
     "YAML.load() can deserialize arbitrary Ruby objects; use YAML.safe_load()"),
]

# C / C++ rules
_C_RULES: list[tuple[str, str, re.Pattern, str]] = [
    ("C_UNSAFE_STRCPY",     "HIGH",
     re.compile(r'\bstrcpy\s*\(|\bstrcat\s*\(|\bsprintf\s*\(|\bgets\s*\('),
     "Unsafe C string function — use strncpy/strncat/snprintf/fgets instead"),
    ("C_SYSTEM_CALL",       "HIGH",
     re.compile(r'\bsystem\s*\('),
     "system() can lead to shell injection — use exec family instead"),
    ("C_FORMAT_STRING",     "HIGH",
     re.compile(r'printf\s*\([^"\']|fprintf\s*\(\w+,\s*[^"\']'),
     "printf with non-literal format string — possible format string attack"),
    ("C_INTEGER_OVERFLOW",  "MEDIUM",
     re.compile(r'\(int\)\s*(?:strlen|sizeof)|malloc\s*\([^)]*\*'),
     "Possible integer overflow in size calculation"),
]

# C# rules
_CSHARP_RULES: list[tuple[str, str, re.Pattern, str]] = [
    ("CS_PROCESS_INJECTION","HIGH",
     re.compile(r'Process\.Start\s*\(|ProcessStartInfo', re.I),
     "Process.Start() can lead to shell injection — validate all arguments"),
    ("CS_SQL_INJECTION",    "HIGH",
     re.compile(r'(?:SqlCommand|OleDbCommand|NpgsqlCommand)\s*\([^)]*\+', re.I),
     "ADO.NET SQL command with string concatenation — use parameterized queries"),
    ("CS_XML_INJECTION",    "MEDIUM",
     re.compile(r'XmlDocument|XmlReader\.Create', re.I),
     "XML parsing — ensure DTD processing and external entities are disabled"),
    ("CS_WEAK_CRYPTO",      "MEDIUM",
     re.compile(r'MD5\.Create\(|SHA1\.Create\(|DES\.Create\(', re.I),
     "Weak cryptographic algorithm in use"),
    ("CS_REFLECTION",       "MEDIUM",
     re.compile(r'Assembly\.Load|Type\.GetType\s*\([^)]*(?:\+|string)', re.I),
     "Dynamic assembly loading — validate type names against an allow list"),
]

# Shell rules
_SHELL_RULES: list[tuple[str, str, re.Pattern, str]] = [
    ("SHELL_EVAL",          "CRITICAL", re.compile(r'\beval\s+'),
     "eval in shell script can execute arbitrary code"),
    ("SHELL_CURL_PIPE",     "HIGH",
     re.compile(r'curl.*?\|.*?(?:bash|sh|zsh)|wget.*?-O-.*?\|.*?(?:bash|sh)', re.I),
     "Piping curl/wget to shell is a common supply chain attack vector"),
    ("SHELL_UNQUOTED_VAR",  "MEDIUM",
     re.compile(r'(?:rm|cp|mv|chmod|chown)\s+.*?\$(?!\{)[A-Za-z_]'),
     "Unquoted variable in shell command — possible word splitting / globbing attack"),
]

# PHP rules
_PHP_RULES: list[tuple[str, str, re.Pattern, str]] = [
    ("PHP_CODE_INJECTION",  "CRITICAL",
     re.compile(r'\beval\s*\(|\bpreg_replace\s*\([^,]*e[^,]*,'),
     "eval() or preg_replace with /e modifier can execute arbitrary PHP code"),
    ("PHP_COMMAND_INJECTION","HIGH",
     re.compile(r'\b(?:system|exec|shell_exec|passthru|popen)\s*\(', re.I),
     "PHP shell execution function — validate all input before use"),
    ("PHP_FILE_INCLUSION",  "HIGH",
     re.compile(r'\b(?:include|require|include_once|require_once)\s*\(\s*\$', re.I),
     "File inclusion with variable — possible remote/local file inclusion (RFI/LFI)"),
    ("PHP_SQL_INJECTION",   "HIGH",
     re.compile(r'(?:mysqli_query|mysql_query|pg_query)\s*\([^)]*\.\s*\$', re.I),
     "SQL query with string concatenation — use prepared statements"),
    ("PHP_XSS",             "MEDIUM",
     re.compile(r'echo\s+\$_(?:GET|POST|REQUEST|COOKIE|SERVER)', re.I),
     "Echoing user input without sanitization — possible XSS"),
    ("PHP_SUPERGLOBAL_EXEC","HIGH",
     re.compile(r'\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]]+\]\s*\)', re.I),
     "User-controlled superglobal used in sensitive function"),
    ("PHP_OPEN_REDIRECT",   "MEDIUM",
     re.compile(r'header\s*\(\s*["\']Location:\s*\'\s*\.\s*\$', re.I),
     "Redirect with user-supplied URL — possible open redirect"),
    ("PHP_WEAK_CRYPTO",     "MEDIUM",
     re.compile(r'\bmd5\s*\(|\bsha1\s*\(', re.I),
     "Weak hash function — use password_hash() for passwords, SHA-256+ for data"),
    ("PHP_UNSERIALIZE",     "HIGH",
     re.compile(r'\bunserialize\s*\(\s*\$'),
     "unserialize() on user input can lead to object injection attacks"),
]

# Swift rules
_SWIFT_RULES: list[tuple[str, str, re.Pattern, str]] = [
    ("SWIFT_FORCE_UNWRAP",  "MEDIUM",
     re.compile(r'[^\w!]!\s*(?:\.|$|\[|\()'),
     "Force-unwrap (!) can crash the app if value is nil — use guard/if let"),
    ("SWIFT_UNSAFE_POINTER","HIGH",
     re.compile(r'\bUnsafe(?:Mutable)?(?:Raw)?(?:Buffer)?Pointer\b'),
     "Unsafe pointer type bypasses Swift memory safety — review carefully"),
    ("SWIFT_KEYCHAIN_CLEAR","HIGH",
     re.compile(r'kSecAttrAccessible.*?kSecAttrAccessibleAlways', re.I),
     "Keychain item accessible always (even when locked) — use kSecAttrAccessibleWhenUnlocked"),
    ("SWIFT_INSECURE_RANDOM","MEDIUM",
     re.compile(r'\barc4random\b|\brand\(\)'),
     "arc4random/rand() is not cryptographically secure — use SecRandomCopyBytes"),
    ("SWIFT_URL_NO_HTTPS",  "MEDIUM",
     re.compile(r'URL\s*\(\s*string:\s*["\']http://'),
     "Hardcoded HTTP URL — use HTTPS or configure ATS exceptions explicitly"),
    ("SWIFT_LOGGING_SENSITIVE","LOW",
     re.compile(r'\bprint\s*\(.*?(?:password|token|secret|key|auth)', re.I),
     "Possible sensitive data in print() — remove before production"),
    ("SWIFT_WEAK_CRYPTO",   "MEDIUM",
     re.compile(r'CCAlgorithm.*?kCCAlgorithm(?:DES|RC4|RC2)\b'),
     "Weak cipher algorithm — use AES-GCM instead"),
]

# ── Language → rule set mapping ───────────────────────────────────────────────
_EXT_RULES: dict[str, list] = {
    ".py":   _UNIVERSAL_RULES + _PYTHON_RULES,
    ".js":   _UNIVERSAL_RULES + _JS_RULES,
    ".mjs":  _UNIVERSAL_RULES + _JS_RULES,
    ".cjs":  _UNIVERSAL_RULES + _JS_RULES,
    ".jsx":  _UNIVERSAL_RULES + _JS_RULES,
    ".ts":   _UNIVERSAL_RULES + _JS_RULES,
    ".tsx":  _UNIVERSAL_RULES + _JS_RULES,
    ".java": _UNIVERSAL_RULES + _JAVA_RULES,
    ".kt":   _UNIVERSAL_RULES + _JAVA_RULES,
    ".kts":  _UNIVERSAL_RULES + _JAVA_RULES,
    ".go":   _UNIVERSAL_RULES + _GO_RULES,
    ".rs":   _UNIVERSAL_RULES + _RUST_RULES,
    ".rb":   _UNIVERSAL_RULES + _RUBY_RULES,
    ".c":    _UNIVERSAL_RULES + _C_RULES,
    ".h":    _UNIVERSAL_RULES + _C_RULES,
    ".cpp":  _UNIVERSAL_RULES + _C_RULES,
    ".hpp":  _UNIVERSAL_RULES + _C_RULES,
    ".cc":   _UNIVERSAL_RULES + _C_RULES,
    ".cxx":  _UNIVERSAL_RULES + _C_RULES,
    ".cs":   _UNIVERSAL_RULES + _CSHARP_RULES,
    ".sh":   _UNIVERSAL_RULES + _SHELL_RULES,
    ".bash": _UNIVERSAL_RULES + _SHELL_RULES,
    ".zsh":  _UNIVERSAL_RULES + _SHELL_RULES,
    ".php":  _UNIVERSAL_RULES + _PHP_RULES,
    ".swift":_UNIVERSAL_RULES + _SWIFT_RULES,
}


def detect_code_patterns(path: str, source: str) -> list[SecurityFinding]:
    """Scan a file for unsafe code patterns using language-aware rules."""
    findings: list[SecurityFinding] = []
    ext = Path(path).suffix.lower()
    rules = _EXT_RULES.get(ext, _UNIVERSAL_RULES)
    lines = source.splitlines()

    for lineno, line in enumerate(lines, start=1):
        stripped = line.strip()
        # Skip comment lines
        if stripped.startswith(("#", "//", "*", "<!--", "--", ";")):
            continue

        for rule_id, severity, pattern, detail in rules:
            if pattern.search(line):
                evidence = stripped[:120]
                findings.append(SecurityFinding(
                    path=path,
                    line_number=lineno,
                    rule_id=rule_id,
                    severity=severity,
                    detail=detail,
                    evidence=evidence,
                ))
                break  # one finding per line per pass (avoid noisy duplicates)

    # Python AST-based checks (deeper, more accurate)
    if ext == ".py":
        findings.extend(_ast_checks(path, source))

    return findings


def _ast_checks(path: str, source: str) -> list[SecurityFinding]:
    """Additional AST-based checks for Python files."""
    findings: list[SecurityFinding] = []
    try:
        tree = ast.parse(source, filename=path)
    except SyntaxError:
        return findings

    for node in ast.walk(tree):
        # assert statements used for security checks (bypassable with -O)
        if isinstance(node, ast.Assert):
            findings.append(SecurityFinding(
                path=path,
                line_number=node.lineno,
                rule_id="ASSERT_SECURITY_CHECK",
                severity="LOW",
                detail="assert statement used for security; disabled with python -O",
                evidence=ast.unparse(node) if hasattr(ast, "unparse") else "assert ...",
            ))
        # __import__ dynamic import
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id == "__import__":
                findings.append(SecurityFinding(
                    path=path,
                    line_number=node.lineno,
                    rule_id="DYNAMIC_IMPORT",
                    severity="MEDIUM",
                    detail="__import__() used for dynamic module loading",
                    evidence=f"line {node.lineno}",
                ))

    return findings
