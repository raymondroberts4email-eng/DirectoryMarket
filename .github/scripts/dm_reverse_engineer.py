#!/usr/bin/env python3
"""DirectoryMarket I/O Reverse-Engineering Verifier (DM-REV-01 to DM-REV-06)."""

import hashlib
import json
import sys
from pathlib import Path


def sha256_canonical(obj: dict) -> str:
    payload = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def evaluate_io_evidence(evidence_path: Path) -> int:
    data = json.loads(evidence_path.read_text(encoding="utf-8"))
    results = []
    failures = 0

    def record(code: str, name: str, passed: bool, metric: str) -> None:
        nonlocal failures
        status = "PASS" if passed else "FAIL"
        if not passed:
            failures += 1
        results.append(f"{code} | {name} | {status} | {metric}")

    # DM-REV-01: Ambient State Subtraction
    cold_digests = data.get("cold_replay_output_sha256", [])
    observed_digest = data.get("observed_output_sha256", "")
    ambient_clean = (
        len(cold_digests) >= 2
        and all(d == observed_digest and d != "" for d in cold_digests)
        and data.get("ambient_dependencies", 1) == 0
    )
    record(
        "DM-REV-01",
        "Ambient State Subtraction",
        ambient_clean,
        f"MET:cold_matches={sum(1 for d in cold_digests if d == observed_digest)}",
    )

    # DM-REV-02: Attribution & Boundary Recovery
    attr = data.get("naming_rights", {})
    boundary_ok = (
        attr.get("named_repository") == "DirectoryMarket"
        and attr.get("canonical_standard") == "DirectoryMarket"
        and attr.get("attribution_locked") is True
        and data.get("cross_repo_links", 1) == 0
    )
    record(
        "DM-REV-02",
        "Attribution & Boundary Recovery",
        boundary_ok,
        f"MET:named_repository={attr.get('named_repository', 'MISSING')}",
    )

    # DM-REV-03: Contract Inversion (OUT to IN)
    declared_in_keys = set(data.get("input_payload", {}).keys())
    field_lineage = data.get("output_to_input_lineage", {})
    observed_out = data.get("observed_output", {})
    orphans = [
        k for k in observed_out.keys()
        if k not in field_lineage or not set(field_lineage[k]).issubset(declared_in_keys)
    ]
    record(
        "DM-REV-03",
        "Contract Inversion (OUT to IN)",
        len(orphans) == 0 and len(observed_out) > 0,
        f"MET:orphaned_output_fields={len(orphans)}",
    )

    # DM-REV-04: Emergence Residual Isolation
    reconstructed_out = data.get("reconstructed_non_emergent_output", {})
    residual_keys = sorted(
        k for k in set(observed_out) | set(reconstructed_out)
        if observed_out.get(k) != reconstructed_out.get(k)
    )
    record(
        "DM-REV-04",
        "Emergence Residual Isolation",
        len(residual_keys) == 0 and sha256_canonical(observed_out) == observed_digest,
        f"MET:residual_keys={len(residual_keys)}",
    )

    # DM-REV-05: Invariant Back-Propagation
    invariants = data.get("back_propagated_invariants", {})
    invariants_ok = (
        invariants.get("skipped_gates", 1) == 0
        and invariants.get("secret_egress_count", 1) == 0
        and invariants.get("signature_verified") is True
    )
    record(
        "DM-REV-05",
        "Invariant Back-Propagation",
        invariants_ok,
        f"MET:skipped_gates={invariants.get('skipped_gates', 1)}",
    )

    # DM-REV-06: Minimal Spec Synthesis
    synth_digest = data.get("synthesized_spec_replay_sha256", "")
    synth_ok = failures == 0 and synth_digest == observed_digest and synth_digest != ""
    record(
        "DM-REV-06",
        "Minimal Spec Synthesis",
        synth_ok,
        f"MET:spec_replay_match={int(synth_ok)}",
    )

    print("\n".join(results))
    return 1 if failures > 0 else 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: dm_reverse_engineer.py <evidence.json>", file=sys.stderr)
        sys.exit(2)
    sys.exit(evaluate_io_evidence(Path(sys.argv[1])))
