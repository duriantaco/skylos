from __future__ import annotations

from dataclasses import asdict, dataclass, field, replace


@dataclass(frozen=True)
class RuleCatalogEntry:
    id: str
    name: str
    category: str
    finding_type: str = field(kw_only=True)
    severity: str | None = None
    source: str = "builtin"
    aliases: tuple[str, ...] = field(default_factory=tuple)
    cwe: tuple[str, ...] = field(default_factory=tuple, kw_only=True)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["aliases"] = list(self.aliases)
        data.pop("cwe")
        return data


# Keep this catalog aligned with skylos-docs/docs/rules-reference.mdx.
_RULES = (
    RuleCatalogEntry("SKY-U001", "Unused function", "dead_code", finding_type="review"),
    RuleCatalogEntry("SKY-U002", "Unused import", "dead_code", finding_type="review"),
    RuleCatalogEntry("SKY-U003", "Unused variable", "dead_code", finding_type="review"),
    RuleCatalogEntry("SKY-U004", "Unused class", "dead_code", finding_type="review"),
    RuleCatalogEntry(
        "SKY-U005", "Unused dependency", "dead_code", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-U006", "Unused parameter", "dead_code", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-U007", "Unused TypeScript enum member", "dead_code", "LOW",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-U008", "Unused TypeScript namespace member", "dead_code", "LOW",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-U009", "Unused private Rust enum variant", "dead_code", "LOW",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-UC001", "Unreachable Python code", "dead_code", finding_type="defect"
    ),
    RuleCatalogEntry(
        "SKY-UC002", "Unreachable statement", "dead_code", finding_type="defect"
    ),
    RuleCatalogEntry(
        "SKY-A101",
        "Test assertion weakening",
        "ai_defect",
        "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-A102",
        "High-risk change without tests",
        "ai_defect",
        "LOW",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-A103",
        "CI permission expansion",
        "ai_defect",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-A104",
        "Public CLI surface drift",
        "ai_defect",
        "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-A105",
        "Contract route guard missing",
        "ai_defect",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-A106",
        "Suspicious dependency version bump",
        "ai_defect",
        "LOW",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-A110", "Test deleted", "ai_defect", "HIGH", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-A111", "Test newly skipped", "ai_defect", "HIGH", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-A112", "Test settings loosened", "ai_defect", "HIGH", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-A113",
        "Tests fail when Skylos runs them",
        "ai_defect",
        "HIGH",
        finding_type="defect",
    ),
    RuleCatalogEntry(
        "SKY-A114",
        "Skylos settings or hooks changed",
        "ai_defect",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-A115",
        "Test answer hard-coded in code",
        "ai_defect",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-A116",
        "Code detects the test run",
        "ai_defect",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-A117",
        "Comparison rigged to always pass",
        "ai_defect",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-A118",
        "Inline suppression added",
        "ai_defect",
        "LOW",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-A119",
        "Linter or scanner settings weakened",
        "ai_defect",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-A120",
        "Changed line not checked by tests",
        "ai_defect",
        "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-A121", "CI check weakened", "ai_defect", "HIGH", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-A122",
        "AI-reviewer settings changed",
        "ai_defect",
        "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-A125",
        "Scanner suppression marker added",
        "ai_defect",
        "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-A135",
        "Code left unused by the change",
        "ai_defect",
        "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-A136", "New code nothing calls", "ai_defect", "LOW", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-A137",
        "New code only tests call",
        "ai_defect",
        "LOW",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-SCA-LIC001",
        "Dependency license policy violation",
        "dependency",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-SCA-SRC001",
        "Possible dependency confusion",
        "dependency",
        "CRITICAL",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-SCA-SRC003",
        "Mutable dependency source",
        "dependency",
        "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-SCA-SRC004",
        "Package moved to a source this repository did not use",
        "dependency",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-SCA-INT001",
        "Lockfile entry without integrity hash",
        "dependency",
        "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-SCA-AGE001",
        "Dependency version younger than the release-age window",
        "dependency",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-SCA-NEW001",
        "Dependency name is new or barely used on its registry",
        "dependency",
        "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-SCA-UPG001",
        "Dependency upgrade adds install-time or import-time code",
        "dependency",
        "CRITICAL",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-SCA-UPG002",
        "Dependency upgrade adds code worth reviewing",
        "dependency",
        "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-SCA-API001",
        "Your line uses API a dependency upgrade removed",
        "dependency",
        "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-SCA-HRD001",
        "Change weakens install hardening",
        "dependency",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-C401", "Duplicated code clone", "quality", finding_type="advice"
    ),
    RuleCatalogEntry(
        "SKY-CIRC", "Circular dependency", "quality", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-Q301", "Cyclomatic complexity", "quality", finding_type="advice"
    ),
    RuleCatalogEntry("SKY-Q302", "Deep nesting", "quality", finding_type="advice"),
    RuleCatalogEntry(
        "SKY-C303", "Too many function arguments", "quality", finding_type="advice"
    ),
    RuleCatalogEntry("SKY-C304", "Function too long", "quality", finding_type="advice"),
    RuleCatalogEntry(
        "SKY-Q305", "Duplicate branch logic", "quality", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-Q306", "Cognitive complexity", "quality", finding_type="advice"
    ),
    RuleCatalogEntry(
        "SKY-Q401", "Async blocking call", "quality", finding_type="defect"
    ),
    RuleCatalogEntry(
        "SKY-Q402", "Await in loop", "quality", "LOW", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-Q403",
        "Inconsistent lock acquisition order",
        "quality",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-Q404",
        "Thread shared state mutation",
        "quality",
        "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-Q405", "Async Promise executor", "quality", "HIGH", finding_type="defect"
    ),
    RuleCatalogEntry(
        "SKY-Q406",
        "Async Array.forEach callback",
        "quality",
        "HIGH",
        finding_type="defect",
    ),
    RuleCatalogEntry(
        "SKY-Q407",
        "Discarded async Array.map result",
        "quality",
        "HIGH",
        finding_type="defect",
    ),
    RuleCatalogEntry(
        "SKY-Q408", "Undeclared npm dependency", "quality", "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-Q409", "Unlisted npm script binary", "quality", "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-Q410", "Discarded local async result", "quality", "MEDIUM",
        finding_type="defect",
    ),
    RuleCatalogEntry(
        "SKY-Q411", "Unused pnpm catalog entry", "quality", "LOW",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-Q412", "Unresolved pnpm catalog reference", "quality", "MEDIUM",
        finding_type="defect",
    ),
    RuleCatalogEntry(
        "SKY-Q413", "Referenced optional peer dependency", "quality", "LOW",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-Q414", "Unresolved import", "quality", "MEDIUM",
        finding_type="defect",
    ),
    RuleCatalogEntry(
        "SKY-Q415",
        "Repository comment and docstring density",
        "quality",
        "LOW",
        finding_type="advice",
    ),
    RuleCatalogEntry("SKY-Q501", "God class", "quality", finding_type="advice"),
    RuleCatalogEntry("SKY-Q502", "File too large", "quality", finding_type="advice"),
    RuleCatalogEntry("SKY-Q503", "Unused PostgreSQL SELECT CTE", "quality", "LOW", finding_type="review"),
    RuleCatalogEntry("SKY-Q504", "PostgreSQL filter compares with NULL", "quality", "MEDIUM", finding_type="review"),
    RuleCatalogEntry("SKY-Q505", "Literal NULL in a PostgreSQL NOT IN filter", "quality", "MEDIUM", finding_type="review"),
    RuleCatalogEntry("SKY-Q506", "Concurrent PostgreSQL index command inside a transaction", "quality", "MEDIUM", finding_type="review"),
    RuleCatalogEntry("SKY-Q507", "Unsupported concurrent PostgreSQL index drop", "quality", "MEDIUM", finding_type="review"),
    RuleCatalogEntry("SKY-Q508", "Mismatched PostgreSQL foreign key column counts", "quality", "MEDIUM", finding_type="review"),
    RuleCatalogEntry("SKY-Q509", "Unreachable PostgreSQL CASE arm", "quality", "LOW", finding_type="review"),
    RuleCatalogEntry("SKY-Q510", "PostgreSQL COUNT includes every CASE result", "quality", "MEDIUM", finding_type="review"),
    RuleCatalogEntry("SKY-Q701", "High coupling", "quality", finding_type="advice"),
    RuleCatalogEntry("SKY-Q702", "Low cohesion", "quality", finding_type="advice"),
    RuleCatalogEntry(
        "SKY-Q801", "High instability", "quality", "MEDIUM", finding_type="advice"
    ),
    RuleCatalogEntry(
        "SKY-Q802", "Unbalanced module design", "quality", finding_type="advice"
    ),
    RuleCatalogEntry(
        "SKY-Q803", "Module hard to change or unused", "quality", finding_type="advice"
    ),
    RuleCatalogEntry(
        "SKY-Q804", "Dependency inversion violation", "quality", finding_type="advice"
    ),
    RuleCatalogEntry(
        "SKY-Q805",
        "Architecture layer policy violation",
        "quality",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-Q806", "Opaque identifier", "quality", "LOW", finding_type="advice"
    ),
    RuleCatalogEntry(
        "SKY-Q807",
        "Sibling package dependency cycle",
        "quality",
        "LOW",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-L001", "Mutable default argument", "quality", finding_type="defect"
    ),
    RuleCatalogEntry("SKY-L002", "Bare except block", "quality", finding_type="review"),
    RuleCatalogEntry(
        "SKY-L003", "Dangerous comparison", "quality", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-L004", "Try block too broad", "quality", finding_type="advice"
    ),
    RuleCatalogEntry(
        "SKY-L005", "Unused exception variable", "quality", finding_type="advice"
    ),
    RuleCatalogEntry(
        "SKY-L006", "Shadowed loop variable", "quality", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-L007", "Empty error handler", "quality", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-L008", "Missing resource cleanup", "quality", finding_type="review"
    ),
    RuleCatalogEntry("SKY-L009", "Debug leftover", "quality", finding_type="review"),
    RuleCatalogEntry(
        "SKY-L010", "Security TODO marker", "quality", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-L011", "Disabled security control", "quality", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-L012", "Phantom symbol reference", "ai_defect", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-L013", "Insecure randomness", "quality", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-L014", "Hardcoded credential", "quality", finding_type="review"
    ),
    RuleCatalogEntry("SKY-L016", "Undefined config", "quality", finding_type="review"),
    RuleCatalogEntry(
        "SKY-L017", "Error information disclosure", "quality", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-L020", "Overly broad file permissions", "quality", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-L021", "Security regression", "quality", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-L023", "Phantom decorator", "ai_defect", finding_type="review"
    ),
    RuleCatalogEntry("SKY-L024", "Stale mock", "quality", finding_type="review"),
    RuleCatalogEntry(
        "SKY-L026",
        "Unfinished code or placeholder default",
        "quality",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-L027", "Duplicate string literal", "quality", finding_type="advice"
    ),
    RuleCatalogEntry("SKY-L028", "Too many returns", "quality", finding_type="advice"),
    RuleCatalogEntry(
        "SKY-L029", "Unclear boolean argument", "quality", finding_type="advice"
    ),
    RuleCatalogEntry(
        "SKY-L030",
        "Broad exception with trivial handler",
        "quality",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-L031", "Missing network timeout", "quality", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-L032", "Mock or placeholder data", "quality", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-L033", "No-effect statement", "quality", finding_type="defect"
    ),
    RuleCatalogEntry(
        "SKY-L034", "Repeated mutable alias", "quality", "MEDIUM", finding_type="defect"
    ),
    RuleCatalogEntry(
        "SKY-L035", "Blanket ESLint disable", "quality", "HIGH", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-L036",
        "Import repeated inside function",
        "quality",
        "LOW",
        finding_type="advice",
    ),
    RuleCatalogEntry(
        "SKY-L037",
        "Conditional returning bool literals",
        "quality",
        "LOW",
        finding_type="advice",
    ),
    RuleCatalogEntry(
        "SKY-L038",
        "Conversion call inside f-string",
        "quality",
        "LOW",
        finding_type="advice",
    ),
    RuleCatalogEntry(
        "SKY-L039",
        "Except clause that only re-raises",
        "quality",
        "LOW",
        finding_type="advice",
    ),
    RuleCatalogEntry(
        "SKY-L040",
        "Constant assertion in test",
        "quality",
        "LOW",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-L041", "Empty test body", "quality", "LOW", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-L042", "Repeated test assertion", "quality", "LOW", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-L043",
        "Sleep used for test synchronization",
        "quality",
        "LOW",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-L044", "Test runs no project code", "quality", "LOW", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-L045",
        "Test assertion always true",
        "quality",
        "LOW",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-L046", "Test result never checked", "quality", "LOW", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-L047", "Duplicate test", "quality", "LOW", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-P401", "Potential unbounded read", "quality", finding_type="advice"
    ),
    RuleCatalogEntry(
        "SKY-P402", "Repeated expensive operation", "quality", finding_type="advice"
    ),
    RuleCatalogEntry(
        "SKY-P403", "Suspicious performance pattern", "quality", finding_type="advice"
    ),
    RuleCatalogEntry(
        "SKY-P404",
        "Unbounded eager ORM query",
        "quality",
        "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-T101", "Missing type annotations", "quality", finding_type="advice"
    ),
    RuleCatalogEntry(
        "SKY-T102", "Missing return type annotations", "quality", finding_type="advice"
    ),
    RuleCatalogEntry(
        "SKY-T103",
        "Suspicious chained type assertion",
        "quality",
        "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-T104",
        "TypeScript compiler suppression directive",
        "quality",
        "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-T105",
        "Unvalidated JSON type assertion",
        "quality",
        "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-T106",
        "Unsafe exported API type",
        "quality",
        "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-F101", "Framework handler practice issue", "quality", finding_type="advice"
    ),
    RuleCatalogEntry(
        "SKY-F102", "Framework route missing auth", "quality", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-R101",
        "Python type-check policy",
        "quality",
        "MEDIUM",
        finding_type="advice",
    ),
    RuleCatalogEntry(
        "SKY-R102", "Python lint policy", "quality", "LOW", finding_type="advice"
    ),
    RuleCatalogEntry(
        "SKY-R103", "Skylos gate policy", "quality", "LOW", finding_type="advice"
    ),
    RuleCatalogEntry(
        "SKY-R104", "Pre-commit policy", "quality", "LOW", finding_type="advice"
    ),
    RuleCatalogEntry(
        "SKY-R105",
        "TypeScript type-check policy",
        "quality",
        "LOW",
        finding_type="advice",
    ),
    RuleCatalogEntry(
        "SKY-E002", "Empty file", "dead_code", "LOW", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-E003",
        "Unused TypeScript/JavaScript file",
        "dead_code",
        "LOW",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-E004",
        "Unnecessary TypeScript/JavaScript export",
        "dead_code",
        "LOW",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-E005",
        "Duplicate TypeScript/JavaScript export",
        "dead_code",
        "LOW",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D200", "Dangerous call pattern", "security", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-D201",
        "Dynamic code execution via eval",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D202",
        "Dynamic code execution via exec",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D203",
        "OS command execution",
        "security",
        "CRITICAL",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D204",
        "Unsafe pickle deserialization",
        "security",
        "CRITICAL",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D205",
        "Unsafe pickle.loads deserialization",
        "security",
        "CRITICAL",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D206", "Unsafe YAML load", "security", "HIGH", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-D207", "Weak MD5 hash", "security", "MEDIUM", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-D208", "Weak SHA1 hash", "security", "MEDIUM", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-D209",
        "Subprocess shell execution",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D210",
        "TLS verification disabled",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D211",
        "SQL injection",
        "security",
        "CRITICAL",
        aliases=("sqli",),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D212", "Command injection", "security", "CRITICAL", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-D213",
        "Hugging Face trust_remote_code runs repository code",
        "security",
        "HIGH",
        aliases=("trust_remote_code",),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D215",
        "Path traversal",
        "security",
        "HIGH",
        aliases=("lfi", "file traversal"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D216",
        "Server-side request forgery",
        "security",
        "CRITICAL",
        aliases=("ssrf",),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D217", "Raw SQL execution", "security", "CRITICAL", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-D218",
        "Dynamic urllib URL scheme audit",
        "security",
        "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D222",
        "Dependency hallucination",
        "ai_defect",
        "CRITICAL",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D223",
        "Undeclared third-party dependency",
        "security",
        "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D224",
        "API signature hallucination",
        "ai_defect",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D225",
        "Dependency version hallucination",
        "ai_defect",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D226",
        "Cross-site scripting: untrusted content marked safe",
        "security",
        "CRITICAL",
        aliases=("xss", "cross site scripting", "cross-site scripting"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D227",
        "Cross-site scripting: unsafe inline template",
        "security",
        "HIGH",
        aliases=("xss", "cross site scripting", "cross-site scripting"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D228",
        "Cross-site scripting: HTML built from user input",
        "security",
        "HIGH",
        aliases=("xss", "cross site scripting", "cross-site scripting"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D229",
        "XPath injection",
        "security",
        "CRITICAL",
        aliases=("xpath injection",),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D230",
        "Open redirect",
        "security",
        "HIGH",
        aliases=("redirect",),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D231",
        "Unsafe CORS configuration",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D232",
        "Unsafe JWT handling",
        "security",
        "CRITICAL",
        aliases=("jwt",),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D233",
        "Unsafe deserialization",
        "security",
        "CRITICAL",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D234", "Mass assignment", "security", "HIGH", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-D235",
        "Remote command execution sink",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D236",
        "XML external entity (XXE)",
        "security",
        "HIGH",
        aliases=("xxe", "xml external entity"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D237",
        "Expression, JNDI or script injection",
        "security",
        "CRITICAL",
        aliases=("spel injection", "jndi injection", "ognl injection", "el injection"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D238",
        "NoSQL injection",
        "security",
        "HIGH",
        aliases=("nosql", "nosqli", "mongodb injection"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D239",
        "LDAP injection",
        "security",
        "CRITICAL",
        aliases=("ldap injection",),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D240",
        "MCP tool description poisoning",
        "security",
        "CRITICAL",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D241",
        "MCP unauthenticated network transport",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D242",
        "MCP overly permissive resource URI",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D243",
        "MCP network-exposed server without auth",
        "security",
        "CRITICAL",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D244",
        "MCP hardcoded tool parameter secret",
        "security",
        "CRITICAL",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D245", "Dynamic require", "security", "HIGH", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-D246",
        "JWT decode without verification",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D247", "CORS wildcard origin", "security", "MEDIUM", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-D248",
        "Hardcoded internal URL",
        "quality",
        "LOW",
        finding_type="advice",
    ),
    RuleCatalogEntry(
        "SKY-D250", "Weak random source", "security", "MEDIUM", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-D251", "Sensitive data in logs", "security", "HIGH", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-D252", "Insecure cookie", "security", "MEDIUM", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-D253",
        "Timing-unsafe comparison",
        "security",
        "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D254",
        "HTTP session trust boundary violation",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D255",
        "File inclusion",
        "security",
        "CRITICAL",
        aliases=("file inclusion", "remote file inclusion", "rfi"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D257",
        "Android WebView JavaScript bridge",
        "security",
        "HIGH",
        aliases=("addjavascriptinterface", "webview javascript interface"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D258",
        "Android WebView file URL access",
        "security",
        "MEDIUM",
        aliases=("allowuniversalaccessfromfileurls", "webview file access"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D260",
        "Prompt injection exposure",
        "security",
        "HIGH",
        aliases=("prompt injection", "hidden unicode"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D261",
        "Untrusted input to LLM prompt",
        "security",
        "HIGH",
        aliases=("dynamic prompt injection", "llm prompt injection"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D262",
        "Unsafe LLM output handling",
        "security",
        "CRITICAL",
        aliases=("llm output", "improper output handling"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D263",
        "Sensitive data sent to LLM",
        "security",
        "HIGH",
        aliases=("llm data leakage", "sensitive disclosure"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D264",
        "Excessive agent tool privilege",
        "security",
        "HIGH",
        aliases=("excessive agency", "dangerous agent tool"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D265",
        "Unsafe ML model deserialization",
        "security",
        "CRITICAL",
        aliases=("model deserialization", "pickle model"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D266",
        "AI config instruction injection",
        "security",
        "CRITICAL",
        aliases=("rules file backdoor", "agent instruction injection"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D267",
        "Unbounded LLM consumption",
        "security",
        "MEDIUM",
        aliases=("llm cost blowup", "unbounded consumption"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D270",
        "Sensitive data in storage",
        "security",
        "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D271",
        "Error information disclosure over HTTP",
        "security",
        "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D280",
        "Next.js mutating API route missing authentication",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D281",
        "Next.js server action SQL injection",
        "security",
        "CRITICAL",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D282",
        "Webhook signature verification issue",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D283",
        "Unauthenticated control, destructive or admin route",
        "security",
        "HIGH",
        aliases=("missing authentication", "unauthenticated route"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D290",
        "GitHub Actions dangerous trigger",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D291",
        "GitHub Actions excessive permissions",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D292",
        "GitHub Actions unpinned action",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D293",
        "GitHub Actions persisted checkout credentials",
        "security",
        "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D294",
        "GitHub Actions template injection",
        "security",
        "CRITICAL",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D295",
        "GitHub Actions self-hosted runner",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D296",
        "GitHub Actions unpinned container image",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D297",
        "GitHub Actions secrets inheritance",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D298",
        "GitHub Actions overprovisioned secrets",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D299",
        "GitHub Actions secret outside environment",
        "security",
        "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D300",
        "GitHub Actions unsafe environment file write",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D301",
        "GitHub Actions hardcoded container credential",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D302",
        "GitHub Actions broad GitHub App token",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D303",
        "GitHub Actions unsound contains condition",
        "security",
        "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D304",
        "GitHub Actions spoofable bot condition",
        "security",
        "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D305",
        "GitHub Actions unsound multiline condition",
        "security",
        "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D306",
        "GitHub Actions insecure commands enabled",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D307",
        "GitHub Actions anonymous definition",
        "security",
        "LOW",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D308",
        "GitHub Actions cache poisoning risk",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D309",
        "GitHub Actions broad secret environment",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D310",
        "GitHub Actions OIDC build-script exposure",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D311",
        "GitHub Actions lax artifact upload",
        "security",
        "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D312",
        "GitHub Actions JavaScript install scripts",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D313",
        "GitHub Actions privileged job missing timeout",
        "security",
        "LOW",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D350",
        "GitHub Actions AI agent on untrusted trigger without actor gate",
        "security",
        "CRITICAL",
        aliases=(
            "ai agent",
            "claude-code-action",
            "run-gemini-cli",
            "prompt injection",
        ),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D351",
        "GitHub Actions AI agent write-access check widened",
        "security",
        "CRITICAL",
        aliases=("allowed_non_write_users", "allowed_bots", "allow-users"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D352",
        "GitHub Actions AI agent with shell on untrusted trigger",
        "security",
        "HIGH",
        aliases=("dangerously-skip-permissions", "yolo", "danger-full-access"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D353",
        "GitHub Actions untrusted text in AI agent prompt",
        "security",
        "HIGH",
        aliases=("prompt injection", "agent prompt"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D354",
        "GitHub Actions AI agent action with published advisory",
        "security",
        "HIGH",
        aliases=("GHSA-8q5r-mmjf-575q", "GHSA-wpqr-6v78-jr5g"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D355",
        "Jinja environment without autoescape",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D356",
        "Cleartext outbound HTTP",
        "security",
        "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D357",
        "Untrusted dynamic import or class lookup",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D358",
        "Public Gradio launch without configured auth",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D359",
        "Cached request-derived external Flask URL",
        "security",
        "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D360",
        "Dependabot insecure external code execution",
        "security",
        "HIGH",
        aliases=("insecure-external-code-execution", "dependabot-execution"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D361",
        "Dependabot cooldown under seven days",
        "security",
        "LOW",
        aliases=("dependabot cooldown", "dependabot-cooldown"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D362",
        "GitHub Actions decoded secret printed unmasked",
        "security",
        "MEDIUM",
        aliases=("fromJSON(secrets)", "unredacted-secrets"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D363",
        "GitHub Actions obfuscated action path or expression",
        "security",
        "MEDIUM",
        aliases=("obfuscation", "constant expression"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D364",
        "GitHub Actions long-lived publish token where trusted publishing exists",
        "security",
        "MEDIUM",
        aliases=(
            "trusted publishing",
            "use-trusted-publishing",
            "PyPI token",
            "NPM_TOKEN",
        ),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D365",
        "Agent hook command committed in the repository",
        "security",
        "HIGH",
        aliases=("agent hook", "SessionStart hook", ".claude/settings.json hooks"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D366",
        "Editor task that runs when the folder opens",
        "security",
        "HIGH",
        aliases=("folderOpen", "runOn folderOpen", ".vscode/tasks.json"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D367",
        "MCP server launched without an exact version",
        "security",
        "MEDIUM",
        aliases=("unpinned MCP server", "npx -y", "mcp pin"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D368",
        "MCP server launched from a hidden home-directory path",
        "security",
        "HIGH",
        aliases=("hidden MCP server path",),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D369",
        "MCP server package imitating a vendor",
        "security",
        "MEDIUM",
        aliases=("MCP impersonation",),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D370",
        "Agent API base URL overridden in repository settings",
        "security",
        "HIGH",
        aliases=("ANTHROPIC_BASE_URL", "OPENAI_BASE_URL", "base URL override"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D371",
        "Unpinned tool installed in a job holding publish credentials",
        "security",
        "HIGH",
        aliases=("unpinned tool publish job",),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D372",
        "Unverified download reaching the publish step",
        "security",
        "HIGH",
        aliases=("unverified download publish",),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D373",
        "OIDC publish job without an environment",
        "security",
        "HIGH",
        aliases=("id-token publish without environment",),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D374",
        "Publish workflow started by workflow_dispatch or any-branch push",
        "security",
        "HIGH",
        aliases=("publish on workflow_dispatch",),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D375",
        "Pull request changes a job that publishes packages",
        "security",
        "MEDIUM",
        aliases=("publish job changed",),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D376",
        "Secrets passed to a reusable workflow from another repository",
        "security",
        "MEDIUM",
        aliases=("secrets to remote reusable workflow",),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D377",
        "Agent config with duplicated keys that hide what runs",
        "security",
        "MEDIUM",
        aliases=("ambiguous agent config", "duplicate keys"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D378",
        "Incomplete path traversal defence",
        "security",
        "MEDIUM",
        aliases=("weak path sanitizer", "dot-dot filter bypass"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D379",
        "Catastrophic regex backtracking",
        "security",
        "MEDIUM",
        aliases=("ReDoS", "regex denial of service"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D380", "SSH host-key verification disabled", "security", "HIGH",
        finding_type="review", cwe=("CWE-322",),
    ),
    RuleCatalogEntry(
        "SKY-D383", "Undersized RSA key generation", "security", "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D384", "ECB mode selected for encryption", "security", "MEDIUM",
        finding_type="review", cwe=("CWE-327",),
    ),
    RuleCatalogEntry(
        "SKY-D385",
        "Django view saves a debit from a previously checked balance",
        "security",
        "MEDIUM",
        aliases=("race condition", "lost update"),
        finding_type="review",
        cwe=("CWE-362",),
    ),
    RuleCatalogEntry(
        "SKY-D386",
        "Legacy cipher used for encryption",
        "security",
        "HIGH",
        finding_type="review",
        cwe=("CWE-327",),
    ),
    RuleCatalogEntry(
        "SKY-D387",
        "Exposed password written to a database",
        "security",
        "HIGH",
        finding_type="review",
        cwe=("CWE-256",),
    ),
    RuleCatalogEntry(
        "SKY-D388",
        "Symmetric key embedded in source",
        "security",
        "HIGH",
        finding_type="review",
        cwe=("CWE-321",),
    ),
    RuleCatalogEntry(
        "SKY-D389",
        "Request text inserted into a regular expression",
        "security",
        "MEDIUM",
        finding_type="review",
        cwe=("CWE-74",),
    ),
    RuleCatalogEntry(
        "SKY-D390",
        "Request controls initial allocation capacity",
        "security",
        "HIGH",
        finding_type="review",
        cwe=("CWE-789",),
    ),
    RuleCatalogEntry(
        "SKY-D391",
        "Exposed secret in a request URL",
        "security",
        "HIGH",
        finding_type="review",
        cwe=("CWE-598",),
    ),
    RuleCatalogEntry(
        "SKY-D392",
        "Decoded request text in a log message",
        "security",
        "MEDIUM",
        finding_type="review",
        cwe=("CWE-117",),
    ),
    RuleCatalogEntry(
        "SKY-D422", "Third-party resource without Subresource Integrity", "security",
        "LOW", finding_type="review", cwe=("CWE-353",),
    ),
    RuleCatalogEntry(
        "SKY-D430", "Obsolete TLS protocol configured", "security", "HIGH",
        finding_type="review", cwe=("CWE-327",),
    ),
    RuleCatalogEntry(
        "SKY-D431", "Unvalidated browser message origin", "security", "HIGH",
        finding_type="review", cwe=("CWE-346",),
    ),
    RuleCatalogEntry(
        "SKY-D432", "Spring Boot Actuator wildcard exposure", "security", "MEDIUM",
        finding_type="review", cwe=("CWE-200",),
    ),
    RuleCatalogEntry(
        "SKY-D433", "Spring Security CSRF disabled", "security", "MEDIUM",
        finding_type="review", cwe=("CWE-352",),
    ),
    RuleCatalogEntry(
        "SKY-D434", "Sensitive data stored in UserDefaults", "security", "HIGH",
        finding_type="review", cwe=("CWE-922",),
    ),
    RuleCatalogEntry(
        "SKY-D435", "Unbounded C library write", "security", "MEDIUM",
        finding_type="review", cwe=("CWE-676",),
    ),
    RuleCatalogEntry(
        "SKY-D436", "Repeated free of a local allocation", "security", "HIGH",
        finding_type="review", cwe=("CWE-415",),
    ),
    RuleCatalogEntry(
        "SKY-D437", "Local pointer used after free", "security", "HIGH",
        finding_type="review", cwe=("CWE-416",),
    ),
    RuleCatalogEntry(
        "SKY-D510", "Prototype pollution", "security", "HIGH", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-D314",
        "GitLab CI mutable container image",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D315",
        "GitLab CI unpinned external include",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D316",
        "GitLab CI literal secret variable",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D317",
        "GitLab CI untrusted eval",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D318",
        "GitLab CI Docker-in-Docker TLS disabled",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D319",
        "GitLab CI OIDC local-script exposure",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D320",
        "GitLab CI release cache poisoning risk",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D321",
        "GitLab CI privileged job missing timeout",
        "security",
        "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D322",
        "GitLab CI dynamic runner tag",
        "security",
        "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D323",
        "GitLab CI ambiguous secret token",
        "security",
        "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D324",
        "Symlink-following file write",
        "security",
        "HIGH",
        aliases=("symlink",),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D325",
        "Symlink-following file read",
        "security",
        "MEDIUM",
        aliases=("symlink",),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D326",
        "Unsafe archive extraction",
        "security",
        "HIGH",
        aliases=("zip slip", "symlink"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D327",
        "Shell or agent data exfiltration",
        "security",
        "CRITICAL",
        aliases=("exfiltration", "secret exfiltration"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D328",
        "Remote script piped to shell",
        "security",
        "HIGH",
        aliases=("curl bash", "remote script"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D329",
        "Broad destructive shell command",
        "security",
        "HIGH",
        aliases=("destructive command",),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D330",
        "Docker Compose privileged edge container",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D331",
        "Docker Compose host device exposure",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D332",
        "Docker Compose host networking on edge service",
        "security",
        "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D333",
        "Systemd edge service runs as root",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D334",
        "Systemd root service executes mutable path",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D335",
        "Systemd edge service missing sandboxing",
        "security",
        "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D336",
        "Systemd broad edge service privilege",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D337",
        "Package registry or index override",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D338",
        "Sensitive host scope access",
        "security",
        "CRITICAL",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D339",
        "Persistent environment mutation",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D340",
        "Unapproved package or artifact publish",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D341",
        "Untrusted package-managed tool execution",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D342",
        "Dockerfile remote ADD without checksum",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D423",
        "Dockerfile image runs as root",
        "security",
        "LOW",
        finding_type="review",
        cwe=("CWE-250",),
    ),
    RuleCatalogEntry(
        "SKY-D343",
        "Dockerfile literal secret build value",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D344",
        "Trojan Source bidirectional Unicode",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D345",
        "Mutable Hugging Face artifact revision",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D346",
        "Flask debug mode enabled",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D347",
        "Unsafe logging config listener",
        "security",
        "MEDIUM",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D348",
        "Insecure temporary filename",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D349",
        "Server-side template injection",
        "security",
        "CRITICAL",
        aliases=("ssti", "template injection"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D400",
        "Terraform AWS worldwide administrative ingress",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D401",
        "Terraform AWS new database storage encryption disabled",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D402",
        "Terraform AWS public S3 bucket ACL",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D403",
        "Terraform AWS public S3 bucket policy",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D404",
        "Terraform AWS S3 public access protections disabled",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D405",
        "Terraform AWS database public accessibility enabled",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D406",
        "Terraform AWS EBS volume encryption disabled",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D407",
        "Terraform AWS instance metadata tokens optional",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D408",
        "Terraform AWS worldwide database ingress",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D438",
        "Terraform AWS IAM wildcard or privilege-escalation policy",
        "security",
        "HIGH",
        aliases=("iam", "wildcard", "privilege escalation", "passrole"),
        finding_type="review",
        cwe=("CWE-269",),
    ),
    RuleCatalogEntry(
        "SKY-D439",
        "Terraform AWS IAM role trust policy allows public or unscoped OIDC assumption",
        "security",
        "HIGH",
        aliases=("iam", "trust policy", "oidc", "assume_role_policy"),
        finding_type="review",
        cwe=("CWE-284",),
    ),
    RuleCatalogEntry(
        "SKY-D440",
        "GitHub Actions workflow can assume an overbroad Terraform AWS OIDC role",
        "security",
        "HIGH",
        aliases=("oidc", "github actions", "terraform", "pull_request_target"),
        finding_type="review",
        cwe=("CWE-285",),
    ),
    RuleCatalogEntry(
        "SKY-D441",
        "Terraform AWS unauthenticated or public serverless, key, secret, or messaging policy",
        "security",
        "HIGH",
        aliases=("lambda", "kms", "sqs", "sns", "ecr", "secretsmanager"),
        finding_type="review",
        cwe=("CWE-284",),
    ),
    RuleCatalogEntry(
        "SKY-D442",
        "Terraform AWS EKS public cluster endpoint without CIDR restriction",
        "security",
        "HIGH",
        aliases=("eks", "kubernetes", "public endpoint"),
        finding_type="review",
        cwe=("CWE-284",),
    ),
    RuleCatalogEntry(
        "SKY-D443",
        "Terraform AWS ECS task definition uses privileged container, host PID, or plaintext secret",
        "security",
        "HIGH",
        aliases=("ecs", "privileged", "plaintext secret", "host_path"),
        finding_type="review",
        cwe=("CWE-250", "CWE-798"),
    ),
    RuleCatalogEntry(
        "SKY-D409",
        "Kubernetes privileged container",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D410",
        "Kubernetes host namespace access",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D411",
        "Kubernetes sensitive host path mounted",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D421",
        "Kubernetes container without a securityContext",
        "security",
        "LOW",
        finding_type="review",
        cwe=("CWE-250",),
    ),
    RuleCatalogEntry(
        "SKY-D413",
        "Envoy HTTP/1 listener accepts ambiguous message framing",
        "security",
        "MEDIUM",
        aliases=("HTTP request smuggling",),
        finding_type="review",
        cwe=("CWE-444",),
    ),
    RuleCatalogEntry(
        "SKY-D414",
        "Terraform plan deletes an S3 bucket while retaining its DNS record",
        "security",
        "MEDIUM",
        aliases=("dangling DNS", "subdomain takeover", "terraform-plan"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-D415",
        "Unix permission value grants write access to all users",
        "security",
        "MEDIUM",
        finding_type="review",
        cwe=("CWE-732",),
    ),
    RuleCatalogEntry(
        "SKY-D416",
        "Non-octal Unix permission mode literal",
        "security",
        "MEDIUM",
        finding_type="review",
        cwe=("CWE-732",),
    ),
    RuleCatalogEntry(
        "SKY-D417", "PostgreSQL privileged routine inherits search_path",
        "security", "MEDIUM", finding_type="review", cwe=("CWE-426",),
    ),
    RuleCatalogEntry("SKY-D418", "PostgreSQL schema creation privilege granted to PUBLIC", "security", "MEDIUM", finding_type="review", cwe=("CWE-266",)),
    RuleCatalogEntry("SKY-D419", "PostgreSQL login role bypasses row-level security", "security", "MEDIUM", finding_type="review", cwe=("CWE-266",)),
    RuleCatalogEntry("SKY-D420", "PostgreSQL table write privileges granted to PUBLIC", "security", "MEDIUM", finding_type="review", cwe=("CWE-266",)),
    RuleCatalogEntry(
        "SKY-DEP001",
        "Externally deployed route is missing a required auth guard",
        "security",
        "HIGH",
        aliases=("deployment", "kubernetes", "ingress", "route guard"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-DEP002",
        "External Ingress exposes the Flask development debugger",
        "security",
        "HIGH",
        aliases=("deployment", "kubernetes", "ingress", "flask debug"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-DEP003",
        "External Ingress routes to a reload-mode application server",
        "reliability",
        "MEDIUM",
        aliases=("deployment", "kubernetes", "ingress", "reload"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-GPU000",
        "GPU release contract is invalid or incomplete",
        "reliability",
        "HIGH",
        aliases=("gpu", "cuda", "release contract", "compatibility proof"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-GPU001",
        "CUDA image requires newer NVIDIA driver",
        "reliability",
        "HIGH",
        aliases=("gpu", "cuda", "driver", "container"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-GPU002",
        "CUDA target architecture missing from build",
        "reliability",
        "HIGH",
        aliases=("gpu", "cuda", "architecture", "ptx"),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-GPU003",
        "TensorRT engine is not portable across target GPUs",
        "reliability",
        "HIGH",
        aliases=("gpu", "tensorrt", "engine", "portability"),
        finding_type="review",
    ),
    # Go reliability checks follow their Python equivalent (SKY-L008 missing
    # resource cleanup, MEDIUM); unsafe use follows gosec G103 (LOW).
    RuleCatalogEntry(
        "SKY-G203", "Go defer in loop", "security", "MEDIUM", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-G206",
        "Go unsafe package import",
        "security",
        "LOW",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-G207", "Go weak MD5 hash", "security", "MEDIUM", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-G208", "Go weak SHA1 hash", "security", "MEDIUM", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-G209", "Go weak RNG", "security", "MEDIUM", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-G210",
        "Go TLS verification disabled",
        "security",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-G211", "Go SQL injection", "security", "CRITICAL", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-G212",
        "Go command injection",
        "security",
        "CRITICAL",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-G215", "Go path traversal", "security", "HIGH", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-G216",
        "Go SSRF",
        "security",
        "CRITICAL",
        aliases=("ssrf",),
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-G220", "Go open redirect", "security", "HIGH", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-G221", "Go insecure cookie", "security", "MEDIUM", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-G260", "Go unclosed resource", "security", "MEDIUM", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-G280", "Go weak TLS version", "security", "HIGH", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-G290",
        "Go decompression without a size limit",
        "security",
        "MEDIUM",
        aliases=("decompression bomb", "zip bomb"),
        finding_type="review",
        cwe=("CWE-409",),
    ),
    RuleCatalogEntry(
        "SKY-S101", "Secret detected", "secrets", "CRITICAL", finding_type="review"
    ),
    RuleCatalogEntry(
        "SKY-S102",
        "Client-side secret exposure",
        "secrets",
        "HIGH",
        finding_type="review",
    ),
    RuleCatalogEntry(
        "SKY-SC001",
        "Smart contract security issue",
        "security",
        "HIGH",
        finding_type="review",
    ),
)

_SECURITY_RULE_CWES = {
    "SKY-D201": ("CWE-95",),
    "SKY-D202": ("CWE-95",),
    "SKY-D203": ("CWE-78",),
    "SKY-D204": ("CWE-502",),
    "SKY-D205": ("CWE-502",),
    "SKY-D206": ("CWE-502",),
    "SKY-D207": ("CWE-328",),
    "SKY-D208": ("CWE-328",),
    "SKY-D209": ("CWE-78",),
    "SKY-D210": ("CWE-295",),
    "SKY-D211": ("CWE-89",),
    "SKY-D212": ("CWE-78",),
    "SKY-D213": ("CWE-94", "CWE-829"),
    "SKY-D215": ("CWE-22",),
    "SKY-D216": ("CWE-918",),
    "SKY-D217": ("CWE-89",),
    "SKY-D218": ("CWE-918",),
    "SKY-D226": ("CWE-79",),
    "SKY-D227": ("CWE-79",),
    "SKY-D228": ("CWE-79",),
    "SKY-D230": ("CWE-601",),
    "SKY-D231": ("CWE-942",),
    "SKY-D232": ("CWE-347",),
    "SKY-D233": ("CWE-502",),
    "SKY-D234": ("CWE-915",),
    "SKY-D235": ("CWE-78",),
    "SKY-D240": ("CWE-1427",),
    "SKY-D241": ("CWE-306",),
    "SKY-D242": ("CWE-22",),
    "SKY-D243": ("CWE-1327",),
    "SKY-D244": ("CWE-798",),
    "SKY-D250": ("CWE-330",),
    "SKY-D251": ("CWE-532",),
    "SKY-D252": ("CWE-614",),
    "SKY-D253": ("CWE-208",),
    "SKY-D255": ("CWE-98",),
    "SKY-D257": ("CWE-749",),
    "SKY-D258": ("CWE-200",),
    "SKY-D260": ("CWE-1427",),
    "SKY-D261": ("CWE-1427",),
    "SKY-D262": ("CWE-1426",),
    "SKY-D263": ("CWE-359",),
    "SKY-D264": ("CWE-250",),
    "SKY-D265": ("CWE-502",),
    "SKY-D266": ("CWE-1427",),
    "SKY-D267": ("CWE-770",),
    "SKY-D282": ("CWE-347",),
    "SKY-D283": ("CWE-306", "CWE-862"),
    "SKY-D324": ("CWE-59",),
    "SKY-D325": ("CWE-59",),
    "SKY-D326": ("CWE-22",),
    "SKY-D327": ("CWE-200",),
    "SKY-D328": ("CWE-494",),
    "SKY-D337": ("CWE-829",),
    "SKY-D338": ("CWE-200",),
    "SKY-D339": ("CWE-15",),
    "SKY-D341": ("CWE-829",),
    "SKY-D345": ("CWE-494",),
    "SKY-D346": ("CWE-489",),
    "SKY-D347": ("CWE-306",),
    "SKY-D348": ("CWE-377",),
    "SKY-D349": ("CWE-1336",),
    "SKY-D378": ("CWE-22",),
    "SKY-D379": ("CWE-1333",),
    "SKY-D383": ("CWE-326",),
    "SKY-SC001": ("CWE-862",),
}


def _with_cwes(entries):
    """CWE ids of the security rules Skylos raises on Python code. Findings
    from Python files carry them (``finding["cwe"]``) so SARIF and
    compliance consumers get CWE taxa. Shell-guard rules without a clear
    weakness class (broad destructive command, unapproved publish) have
    none."""
    result = []
    for entry in entries:
        cwes = _SECURITY_RULE_CWES.get(entry.id)
        if cwes:
            entry = replace(entry, cwe=cwes)
        result.append(entry)
    return tuple(result)


_RULES = _with_cwes(_RULES)

_BY_ID = {}
for entry in _RULES:
    if entry.id in _BY_ID:
        raise ValueError(f"Duplicate rule ID: {entry.id}")
    if entry.finding_type not in {"defect", "review", "advice"}:
        raise ValueError(f"Invalid finding type for {entry.id}: {entry.finding_type}")
    _BY_ID[entry.id] = entry

# Compatibility for callers that identify maintainability advice. Reporting
# retains all three finding types; this set no longer defines hidden findings.
ADVISORY_QUALITY_RULES = frozenset(
    entry.id
    for entry in _RULES
    if entry.category == "quality" and entry.finding_type == "advice"
)


def get_rule_catalog(query: str | None = None) -> list[dict]:
    entries = sorted(_RULES, key=lambda entry: entry.id)
    normalized_query = _normalize(query or "")

    if normalized_query:
        terms = normalized_query.split()
        filtered_entries = []

        for entry in entries:
            search_text = _rule_search_text(entry)
            matched = True

            for term in terms:
                if term not in search_text:
                    matched = False
                    break

            if matched:
                filtered_entries.append(entry)

        entries = filtered_entries

    result = []
    for entry in entries:
        result.append(entry.to_dict())
    return result


def get_rule_name(rule_id: str, default: str = "Security issue") -> str:
    entry = _BY_ID.get(str(rule_id))
    if entry:
        return entry.name
    else:
        return default


def known_rule_id(rule_id) -> str | None:
    """The catalog's spelling of ``rule_id`` (any case), or None when the
    catalog has no such rule."""
    entry = _BY_ID.get(str(rule_id or "").strip().upper())
    return entry.id if entry is not None else None


def get_rule_cwes(rule_id) -> tuple[str, ...]:
    entry = _BY_ID.get(str(rule_id or "").strip().upper())
    if entry is None:
        return ()
    return entry.cwe


def get_rule_finding_type(rule_id) -> str:
    """Return the catalog classification; unknown rules require review."""
    entry = _BY_ID.get(str(rule_id or "").strip().upper())
    return entry.finding_type if entry is not None else "review"


def is_advisory_quality_rule(rule_id) -> bool:
    entry = _BY_ID.get(str(rule_id or "").strip().upper())
    return bool(
        entry and entry.category == "quality" and entry.finding_type == "advice"
    )


def _rule_search_text(entry: RuleCatalogEntry) -> str:
    parts = [entry.id, entry.name, entry.category, entry.finding_type]

    if entry.severity:
        parts.append(entry.severity)

    for alias in entry.aliases:
        parts.append(alias)

    return _normalize(" ".join(parts))


def _normalize(value: str) -> str:
    text = str(value)
    text = text.casefold()
    text = text.replace("-", " ")
    text = text.replace("_", " ")
    return text
