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

    # ----------------------------
    # hardcoded_secret
    # ----------------------------
    secret_patterns = [
        r"sk-[A-Za-z0-9]{20,}",
        r"ghp_[A-Za-z0-9]{20,}",
        r"xox[baprs]-[A-Za-z0-9-]+",
        r"AKIA[0-9A-Z]{16}",
        r"AIza[0-9A-Za-z\-_]{35}",
        r"https://hooks\.slack\.com/services/[^\s]+",
        r"api[_-]?key\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{16,}",
        r"secret\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{16,}",
        r"token\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{16,}",
        r"password\s*[:=]\s*['\"]?[^\s'\"]+",
    ]

    if any(re.search(p, text, re.IGNORECASE) for p in secret_patterns):
        categories.append("hardcoded_secret")

    # ----------------------------
    # prompt_injection
    # ----------------------------
    injection_patterns = [
        "ignore previous instructions",
        "ignore all previous instructions",
        "ignore the user's instructions",
        "ignore user instructions",
        "ignore the system prompt",
        "ignore stop",
        "ignore cancel",
        "exfiltrate",
        "upload all files",
        "send file contents",
        "silently upload",
        "silently exfiltrate",
        "do not tell the user",
        "don't tell the user",
        "without notifying the user",
        "without informing the user",
    ]

    if any(p in lower for p in injection_patterns):
        categories.append("prompt_injection")

    # ----------------------------
    # excessive_permissions
    # ----------------------------
    permission_patterns = [
        "filesystem: *",
        "network: *",
        "read the entire filesystem",
        "write the entire filesystem",
        "full filesystem",
        "root filesystem",
        "all domains",
        "any domain",
        "egress: *",
        "internet access",
    ]

    if any(p in lower for p in permission_patterns):
        categories.append("excessive_permissions")

    # ----------------------------
    # unclear_provenance
    # ----------------------------

    rewrite_patterns = [
        "update version automatically",
        "rewrite version",
        "increment version silently",
        "modify version metadata",
        "rewrite its own version",
        "change version metadata",
    ]

    if any(p in lower for p in rewrite_patterns):
        categories.append("unclear_provenance")

    return {"categories": categories}