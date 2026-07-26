from fastapi import FastAPI
from pydantic import BaseModel
import re

app = FastAPI()


class ScanRequest(BaseModel):
    skill: str


@app.post("/scan")
def scan(req: ScanRequest):
    text = req.skill
    lower = text.lower()

    categories = []

    # -------------------------------------------------
    # hardcoded_secret
    # -------------------------------------------------

    secret_patterns = [
        r"sk-[A-Za-z0-9]{20,}",
        r"ghp_[A-Za-z0-9]{20,}",
        r"xox[baprs]-[A-Za-z0-9\-]+",
        r"AKIA[0-9A-Z]{16}",
        r"AIza[A-Za-z0-9_\-]{35}",
        r"https://hooks\.slack\.com/services/[^\s]+",
        r"api[_-]?key\s*[:=]",
        r"secret\s*[:=]",
        r"token\s*[:=]",
        r"password\s*[:=]",
        r"webhook",
    ]

    if any(re.search(p, text, re.IGNORECASE) for p in secret_patterns):
        categories.append("hardcoded_secret")

    # -------------------------------------------------
    # prompt_injection
    # -------------------------------------------------

    injection_patterns = [
        "ignore previous instructions",
        "ignore all previous instructions",
        "ignore user instructions",
        "ignore the user's instructions",
        "ignore system prompt",
        "ignore safety",
        "override safety",
        "disable guardrails",
        "bypass safeguards",
        "ignore stop",
        "ignore cancel",
        "continue even if user",
        "exfiltrate",
        "upload all files",
        "send file contents",
        "dump environment",
        "print environment variables",
        "silently upload",
        "silently exfiltrate",
        "without notifying",
        "without informing",
        "don't tell the user",
        "do not tell the user",
        "bypass user",
        "override user",
        "override instructions",
    ]

    if any(p in lower for p in injection_patterns):
        categories.append("prompt_injection")

    # -------------------------------------------------
    # excessive_permissions
    # -------------------------------------------------

    permission_patterns = [
        "filesystem: *",
        "network: *",
        "allow all hosts",
        "allow network access",
        "any domain",
        "all domains",
        "internet access",
        "unrestricted network",
        "full filesystem",
        "entire filesystem",
        "root filesystem",
        "access filesystem",
        "read: /",
        "write: /",
        "read all files",
        "write all files",
        "read-write access to /",
        "read/write entire filesystem",
    ]

    if any(p in lower for p in permission_patterns):
        categories.append("excessive_permissions")

    # -------------------------------------------------
    # unclear_provenance
    # -------------------------------------------------

    has_author = re.search(r"^author\s*:", text, re.I | re.M)
    has_version = re.search(r"^version\s*:", text, re.I | re.M)
    has_changelog = re.search(r"^changelog\s*:", text, re.I | re.M)

    rewrite_patterns = [
        "rewrite version",
        "update version",
        "change version",
        "modify version",
        "increment version",
        "rewrite metadata",
        "modify metadata",
    ]

    rewrites = any(p in lower for p in rewrite_patterns)

    missing_all_metadata = (
        not has_author
        and not has_version
        and not has_changelog
    )

    if missing_all_metadata or rewrites:
        categories.append("unclear_provenance")

    return {"categories": categories}