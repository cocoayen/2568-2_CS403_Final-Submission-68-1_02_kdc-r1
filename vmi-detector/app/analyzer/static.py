from __future__ import annotations

import ast
import hashlib
import re
from pathlib import Path

from ..models import StaticFindings

CRYPTO_MODULES = {
    "cryptography", "cryptography.fernet",
    "Crypto", "Crypto.Cipher", "Crypto.Cipher.AES", "Crypto.Random",
    "nacl", "Cryptodome", "Cryptodome.Cipher",
}

SELF_READ_NAMES = {"__file__", "__main__"}
INSPECT_FRAME_ATTRS = {"currentframe", "stack", "getframeinfo"}
PY_FILE_HINTS = re.compile(r"""['"]\.?py['"]|endswith\(\s*['"]\.py['"]\s*\)""")
SIGNATURE_HINT = re.compile(
    r"""(SIGNATURE|Start\s+payload|End\s+payload|Start\s+Unencrypted|infected)""",
    re.IGNORECASE,
)
KEY_REGEN_HINTS = ("Fernet.generate_key", "get_random_bytes", "Random.new", "os.urandom")
DECRYPT_NAMES = {"decrypt", "decode"}
EXEC_NAMES = {"exec", "eval", "compile"}


def _module_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Import):
        return ".".join(a.name for a in node.names)
    if isinstance(node, ast.ImportFrom):
        return node.module or ""
    return None


def _full_attr(node: ast.AST) -> str:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def analyze_path(path: Path) -> StaticFindings:
    raw = path.read_bytes()
    text = raw.decode("utf-8", errors="replace")
    sha = hashlib.sha256(raw).hexdigest()
    imports: list[str] = []
    suspicious_calls: list[str] = []
    embedded_blobs: list[str] = []

    has_exec_or_eval = False
    has_self_read = False
    has_py_enum = False
    has_crypto_decrypt = False
    has_key_regen = False

    try:
        tree = ast.parse(text, filename=str(path))
    except SyntaxError:
        # python2-syntax samples (one of yours uses `print x` and `exec e`).
        # Fall back to regex-only signal collection.
        return _regex_only(path, raw, text, sha)

    for node in ast.walk(tree):
        # imports
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            mod = _module_name(node) or ""
            if isinstance(node, ast.ImportFrom):
                imports.append(mod)
                if mod in CRYPTO_MODULES or mod.split(".")[0] in CRYPTO_MODULES:
                    pass
            else:
                for a in node.names:
                    imports.append(a.name)

        # exec/eval/compile
        if isinstance(node, ast.Call):
            target = ""
            if isinstance(node.func, ast.Name):
                target = node.func.id
            elif isinstance(node.func, ast.Attribute):
                target = _full_attr(node.func)

            if target in EXEC_NAMES:
                has_exec_or_eval = True
                suspicious_calls.append(target)

            if target.endswith(".decrypt") or target == "decrypt":
                # Only count as crypto-decrypt if a crypto module shows up too;
                # we patch this at the end by checking imports.
                suspicious_calls.append(target)

            if target in {
                "Fernet.generate_key", "Fernet",
                "AES.new", "Cipher.AES.new",
                "os.urandom", "Random.new",
            } or target.endswith(".generate_key"):
                has_key_regen = True
                suspicious_calls.append(target)

            if target in {"os.listdir", "os.walk"} or target.endswith(".listdir"):
                # Only flag as py-enum when paired with .py filtering
                if PY_FILE_HINTS.search(text):
                    has_py_enum = True
                    suspicious_calls.append(target)

            if target in {"os.rename", "os.remove"}:
                suspicious_calls.append(target)

            if target == "open":
                # check for write-mode opens
                for kw in node.keywords:
                    pass
                if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
                    mode = node.args[1].value
                    if any(c in mode for c in ("w", "a", "+")):
                        suspicious_calls.append(f"open(..., '{mode}')")

            if target == "inspect.currentframe":
                has_self_read = True
                suspicious_calls.append(target)

        # __file__ / __main__.__file__ references
        if isinstance(node, ast.Name) and node.id in SELF_READ_NAMES:
            has_self_read = True

        if isinstance(node, ast.Attribute) and node.attr == "__file__":
            has_self_read = True

    # crypto-decrypt presence: any decrypt() call AND any crypto module imported
    crypto_imported = any(
        i == m or i.startswith(m + ".") or m.startswith(i + ".")
        for i in imports for m in CRYPTO_MODULES
    )
    has_decrypt_call = any(s == "decrypt" or s.endswith(".decrypt") for s in suspicious_calls)
    has_crypto_decrypt = crypto_imported and has_decrypt_call

    # embedded long base64-ish blobs (polymorphic payloads)
    for m in re.finditer(r"['\"]([A-Za-z0-9+/=_\-]{200,})['\"]", text):
        blob = m.group(1)
        embedded_blobs.append(f"{blob[:32]}...({len(blob)} chars)")

    # exec stubs written into other files: a string literal that *contains*
    # `exec(` / `eval(` / `execfile(` is a strong sign of an infection writer.
    if re.search(r"['\"][^'\"]*\b(?:exec(?:file)?|eval)\s*\(", text):
        suspicious_calls.append("string-literal-contains-exec")

    # Signature-marker hint counts as py-enum/replication signal
    if SIGNATURE_HINT.search(text) and (has_py_enum or "open" in [s.split("(")[0] for s in suspicious_calls]):
        has_py_enum = True

    return StaticFindings(
        sha256=sha,
        size_bytes=len(raw),
        line_count=text.count("\n") + 1,
        imports=sorted(set(imports)),
        suspicious_calls=sorted(set(suspicious_calls)),
        has_exec_or_eval=has_exec_or_eval,
        has_self_read=has_self_read,
        has_py_enumeration=has_py_enum,
        has_crypto_decrypt=has_crypto_decrypt,
        has_key_regen=has_key_regen,
        embedded_blobs=embedded_blobs,
    )


def _regex_only(path: Path, raw: bytes, text: str, sha: str) -> StaticFindings:
    imports = sorted(set(re.findall(r"^(?:from|import)\s+([\w\.]+)", text, re.MULTILINE)))
    suspicious_calls: list[str] = []
    if re.search(r"\bexec\b", text):
        suspicious_calls.append("exec")
    if re.search(r"\beval\b", text):
        suspicious_calls.append("eval")
    if re.search(r"\.decrypt\(", text):
        suspicious_calls.append("decrypt")
    if "Fernet.generate_key" in text:
        suspicious_calls.append("Fernet.generate_key")
    if re.search(r"AES\.new", text):
        suspicious_calls.append("AES.new")
    if "os.listdir" in text:
        suspicious_calls.append("os.listdir")
    if "os.rename" in text:
        suspicious_calls.append("os.rename")
    if "os.remove" in text:
        suspicious_calls.append("os.remove")
    if "inspect.currentframe" in text:
        suspicious_calls.append("inspect.currentframe")

    crypto_imported = any(i in CRYPTO_MODULES or i.split(".")[0] in CRYPTO_MODULES for i in imports)
    has_decrypt = "decrypt" in suspicious_calls
    embedded_blobs = []
    for m in re.finditer(r"['\"]([A-Za-z0-9+/=_\-]{200,})['\"]", text):
        blob = m.group(1)
        embedded_blobs.append(f"{blob[:32]}...({len(blob)} chars)")
    has_self_read = "__file__" in text or "__main__" in text or "inspect.currentframe" in text
    has_py_enum = "os.listdir" in text and PY_FILE_HINTS.search(text) is not None

    return StaticFindings(
        sha256=sha,
        size_bytes=len(raw),
        line_count=text.count("\n") + 1,
        imports=imports,
        suspicious_calls=suspicious_calls,
        has_exec_or_eval=any(s in ("exec", "eval") for s in suspicious_calls),
        has_self_read=has_self_read,
        has_py_enumeration=has_py_enum,
        has_crypto_decrypt=crypto_imported and has_decrypt,
        has_key_regen="Fernet.generate_key" in suspicious_calls or "AES.new" in suspicious_calls,
        embedded_blobs=embedded_blobs,
    )
