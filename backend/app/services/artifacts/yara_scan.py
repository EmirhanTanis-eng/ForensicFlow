from itertools import islice
from pathlib import Path
from time import monotonic

from app.services.artifacts.common import ArtifactError, row


def scan_yara(job):
    import yara

    files = job["files"][:job["target_count"]]
    inputs = job["files"][job["target_count"]:]
    names = {f"source_{index + 1}": item for index, item in enumerate(inputs)}
    try:
        rules = yara.compile(sources={name: Path(item["path"]).read_text(encoding="utf-8-sig")
                                      for name, item in names.items()}, includes=False)
    except UnicodeError:
        raise ArtifactError("YARA rule sources must be UTF-8 text.") from None
    except yara.Error as problem:
        raise ArtifactError(f"YARA rule compilation failed: {str(problem)[:300]}") from None

    warnings = ["A rule match is an indicator for review and does not establish maliciousness."]
    warnings.extend(str(message)[:300] for message in islice(getattr(rules, "warnings", []), 8))
    rows = []
    deadline = monotonic() + 100
    scanned = 0
    matched_files = 0
    matched_rules = 0
    reported_matches = 0
    failures = 0
    for item in files:
        budget = min(12, int(deadline - monotonic()))
        if budget < 1:
            rows.append(row("Scan skipped", item["filename"], evidence_id=item["evidence_id"], source=item["source"],
                            reason="Batch time limit"))
            continue
        try:
            matches = rules.match(filepath=item["path"], fast=True, timeout=budget)
        except (yara.TimeoutError, yara.Error, OSError):
            failures += 1
            rows.append(row("Scan error", item["filename"], evidence_id=item["evidence_id"], source=item["source"],
                            reason="File could not be scanned within the configured limits"))
            continue
        scanned += 1
        matched_rules += len(matches)
        if matches:
            matched_files += 1
        rows.append(row("File matched" if matches else "No match", item["filename"], evidence_id=item["evidence_id"],
                        source=item["source"], sha256=item["sha256"], match_count=len(matches)))
        for match in islice(matches, max(0, job["limit"] - reported_matches)):
            identifiers = ", ".join(value.identifier for value in islice(match.strings, 20))
            rows.append(row("Rule match", match.rule, evidence_id=item["evidence_id"], target=item["source"],
                            rule_source=names[match.namespace]["filename"], rule_evidence_id=names[match.namespace]["evidence_id"],
                            namespace=match.namespace, tags=", ".join(match.tags[:20]), strings=identifiers))
            reported_matches += 1
    if not scanned:
        raise ArtifactError("YARA could not successfully scan any selected file.")
    if failures or scanned < len(files):
        warnings.append("The scan is partial. Review the skipped and failed files.")
    if reported_matches < matched_rules:
        warnings.append("The rule-match detail limit was reached. Per-file match counts include all returned matches.")
    return {"rows": [row("Scan summary", "YARA", rule_sources=len(inputs), requested_files=len(files),
                         scanned_files=scanned, matched_files=matched_files, rule_matches=matched_rules), *rows],
            "warnings": warnings}
