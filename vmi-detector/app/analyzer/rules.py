"""
Detection rules. Each rule inspects static + dynamic findings and emits a
RuleHit if its signal fires. The combined score determines the verdict.

Polymorphic Python virus rules are tuned from the three real samples in
this project (Polymorphic-Virus-Python-master, polymorphic-malware-main,
python-virus-master).
"""
from __future__ import annotations

from ..models import DynamicFindings, RuleHit, StaticFindings, Verdict


def _rule(rule_id, name, severity, source, evidence, score) -> RuleHit:
    return RuleHit(
        rule_id=rule_id, name=name, severity=severity,
        source=source, evidence=evidence, score=score,
    )


def evaluate(static: StaticFindings, dynamic: DynamicFindings | None) -> tuple[list[RuleHit], int, Verdict, str]:
    hits: list[RuleHit] = []

    # ---- Static rules ----
    if static.has_crypto_decrypt and static.has_exec_or_eval:
        hits.append(_rule(
            "S001", "Encrypt-decrypt-exec engine",
            "critical", "static",
            "Imports a crypto module and calls .decrypt() then exec/eval. "
            "This is the polymorphic-virus core: ciphertext is decrypted at "
            "runtime and executed, so each generation has different bytes.",
            40,
        ))

    if static.has_self_read:
        hits.append(_rule(
            "S002", "Reads own source",
            "medium", "static",
            "References __file__ / __main__.__file__ / inspect.currentframe — "
            "self-introspection used to copy own body for replication.",
            15,
        ))

    if static.has_py_enumeration:
        hits.append(_rule(
            "S003", "Enumerates .py files",
            "high", "static",
            "Walks directories looking for .py files (os.listdir + .py filter). "
            "Matches infection-target search.",
            20,
        ))

    if static.has_key_regen:
        hits.append(_rule(
            "S004", "Per-infection key regeneration",
            "high", "static",
            "Generates a new symmetric key per run/infection "
            "(Fernet.generate_key / new AES IV / os.urandom). "
            "This is what makes the resulting infections polymorphic.",
            20,
        ))

    if static.embedded_blobs:
        hits.append(_rule(
            "S005", "Large embedded encoded blob",
            "medium", "static",
            f"{len(static.embedded_blobs)} long base64/hex-like string(s) "
            "embedded in source. Typical polymorphic payload carrier.",
            10,
        ))

    if "string-literal-contains-exec" in static.suspicious_calls:
        hits.append(_rule(
            "S007", "Generates exec stub into other files",
            "high", "static",
            "Source contains a string literal with exec/eval/execfile inside — "
            "matches infection writers that embed an exec'ing decryptor stub "
            "into target files.",
            20,
        ))

    if any(s in static.suspicious_calls for s in ("os.rename", "os.remove")) and \
       any(s.startswith("open(..., '") for s in static.suspicious_calls):
        hits.append(_rule(
            "S006", "Self-rewrite primitives",
            "medium", "static",
            "Combines write-mode open() with os.rename / os.remove — "
            "pattern used to overwrite the host file with a new generation.",
            10,
        ))

    # ---- Dynamic rules ----
    if dynamic and dynamic.ran:
        if dynamic.py_files_touched:
            hits.append(_rule(
                "D001", "Modified .py files in sandbox",
                "critical", "dynamic",
                f"At runtime, sample modified {len(dynamic.py_files_touched)} "
                "decoy .py file(s) in the sandbox: "
                f"{', '.join(p.split('/')[-1] for p in dynamic.py_files_touched)}",
                40,
            ))

        if dynamic.code_exec_calls > 0 or dynamic.code_compiled > 0:
            hits.append(_rule(
                "D002", "Runtime code generation / exec",
                "high", "dynamic",
                f"compile() called {dynamic.code_compiled}x, "
                f"exec() called {dynamic.code_exec_calls}x at runtime — "
                "consistent with decrypt-then-exec polymorphic engine.",
                20,
            ))

        if dynamic.network_attempts:
            hits.append(_rule(
                "D003", "Network activity",
                "high", "dynamic",
                f"{len(dynamic.network_attempts)} network event(s): "
                f"{dynamic.network_attempts[0]}",
                15,
            ))

        if dynamic.subprocesses:
            hits.append(_rule(
                "D004", "Subprocess spawn",
                "medium", "dynamic",
                f"Spawned: {dynamic.subprocesses[0][:120]}",
                10,
            ))

        if dynamic.files_written:
            non_self = [
                p for p in dynamic.files_written
                if not p.endswith("sample_under_test.py") and "sample_under_test" not in p
            ]
            if non_self:
                hits.append(_rule(
                    "D005", "Wrote files outside its own source",
                    "medium", "dynamic",
                    f"{len(non_self)} file(s) written, e.g. {non_self[0]}",
                    10,
                ))

    score = sum(h.score for h in hits)
    if score >= 60:
        verdict = Verdict.malicious
    elif score >= 25:
        verdict = Verdict.suspicious
    else:
        verdict = Verdict.clean

    summary = _summarize(verdict, hits, static, dynamic)
    return hits, score, verdict, summary


def _summarize(verdict: Verdict, hits, static: StaticFindings, dynamic: DynamicFindings | None) -> str:
    if verdict == Verdict.clean:
        return "No polymorphic-virus indicators above threshold."
    top = sorted(hits, key=lambda h: -h.score)[:3]
    parts = [f"{verdict.value.upper()}."]
    parts.append("Top indicators: " + "; ".join(h.name for h in top) + ".")
    if dynamic and dynamic.py_files_touched:
        parts.append(f"Sample infected {len(dynamic.py_files_touched)} decoy .py file(s) at runtime.")
    if static.has_crypto_decrypt and static.has_exec_or_eval:
        parts.append("Encrypt-decrypt-exec engine detected statically.")
    return " ".join(parts)
