"""Check RDP address and source continuity on a balanced pair of public captures."""

import argparse
from pathlib import Path

from scenar.evaluation.audit import address, read_records, timestamp


def rdp_identity(capture: Path) -> tuple[str, str, str]:
    records, _ = read_records(capture)
    logons = [
        row
        for row in records
        if row["source"] == "security"
        and row["event_id"] == 4624
        and row["host"].casefold() == "file-01.office.example"
    ]
    sessions = [row for row in logons if row["data"].get("LogonType") == "10"]
    if len(sessions) != 1:
        raise ValueError(f"Expected one FILE-01 RDP logon per capture, found {len(sessions)}")
    fields = sessions[0]["data"]
    if not fields.get("IpAddress") or not fields.get("TargetUserName"):
        raise ValueError("Missing RDP source or user")
    user = fields["TargetUserName"].casefold()
    domain = fields.get("TargetDomainName", "").casefold()
    instant = timestamp(sessions[0]["time"])
    prior = [
        (timestamp(row["time"]), row["data"].get("IpAddress"))
        for row in logons
        if row["data"].get("LogonType") == "3"
        and row["data"].get("TargetUserName", "").casefold() == user
        and row["data"].get("TargetDomainName", "").casefold() == domain
        and timestamp(row["time"]) < instant
    ]
    if not prior:
        raise ValueError("Missing prior network logon for the RDP user")
    latest = max(time for time, _ in prior)
    sources = [ip for time, ip in prior if time == latest]
    if len(sources) != 1 or not sources[0]:
        raise ValueError("Ambiguous or missing prior source for the RDP user")
    return address(fields["IpAddress"]), user, address(sources[0])


def paired_captures(export: Path, run: Path | None) -> list[Path]:
    if run is None:
        captures = [path for path in export.iterdir() if path.is_dir()]
        if len(captures) != 2:
            raise ValueError("Expected two public captures. For deduplicated exports supply --run")
        return captures

    # One exported directory can represent two verified cases with identical bytes.
    from scenar.datasets.matrix import load_dataset, verify_dataset_public
    from scenar.io import files
    from scenar.replay import verify_bundle

    manifest = verify_bundle(run)
    plan = load_dataset(run)
    if not manifest.qualified or sorted(c.variant for c in plan.cases) != ["benign", "malicious"]:
        raise ValueError("Expected one qualified benign/malicious pair")
    left, right = plan.cases
    if (left.family, left.seed, left.size, left.visibility_index, left.c2_pattern) != (
        right.family,
        right.seed,
        right.size,
        right.visibility_index,
        right.c2_pattern,
    ):
        raise ValueError("The pair must use the same dataset settings")
    verify_dataset_public(run)
    if files(export) != files(run / "public"):
        raise ValueError("Export differs from the verified dataset")
    captures = {c.id: export / c.source_sha256 for c in manifest.captures}
    if set(captures) != {left.id, right.id} or set(captures.values()) != set(export.iterdir()):
        raise ValueError("Expected the native public captures of both cases")
    if files(captures[left.id]) != files(captures[right.id]):
        raise ValueError("Public telemetry differs between matched authorization controls")
    return [captures[left.id], captures[right.id]]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("export", type=Path)
    parser.add_argument(
        "--run", type=Path, help="Verify pair membership against the private dataset"
    )
    args = parser.parse_args()
    try:
        left, right = map(rdp_identity, paired_captures(args.export, args.run))
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    if left != right:
        parser.error("RDP address, user or prior source separates the pair")
    print("RDP address, user and prior source together can classify at most 1 of 2 cases (50%).")


if __name__ == "__main__":
    main()
