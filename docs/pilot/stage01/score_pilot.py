"""Score a Stage 01 CSV locally. Use --json for machine-readable results."""

import argparse
import csv
import json
from pathlib import Path
from statistics import median


def boolean(value, field):
    value = value.lower()
    if value in ("yes", "true", "1"):
        return True
    if value in ("no", "false", "0"):
        return False
    raise ValueError(f"invalid boolean in {field}")


def sessions(path):
    template = Path(__file__).with_name("scorecard-template.csv")
    with template.open(encoding="utf-8", newline="") as source:
        fields = next(csv.reader(source))
    seen = set()
    counts = {"A": 0, "B": 0}
    with path.open(encoding="utf-8", newline="") as source:
        reader = csv.reader(source, strict=True)
        if next(reader, None) != fields:
            raise ValueError("header must match scorecard-template.csv")
        for row in reader:
            try:
                if len(row) != len(fields):
                    raise ValueError("expected 11 columns")
                cells = dict(zip(fields, map(str.strip, row)))
                if not any(cells.values()):
                    continue
                participant = cells["participant_id"]
                if not participant or participant in seen:
                    raise ValueError("missing or duplicate participant_id")
                seen.add(participant)
                track = cells["track"].upper()
                if track not in counts or counts[track] >= 5:
                    raise ValueError("expected track A or B, maximum five each")
                counts[track] += 1
                if not cells["first_sample_order"]:
                    raise ValueError("missing first_sample_order")
                criteria = [boolean(cells[key], key) for key in fields[3:7]]
                passed = all(criteria)
                if boolean(cells["session_pass"], "session_pass") != passed:
                    raise ValueError("session_pass disagrees with criteria")
                seconds = cells["time_to_first_check_sec"]
                if not seconds.isascii() or not seconds.isdecimal() or len(seconds) > 9:
                    raise ValueError("expected whole nonnegative time_to_first_check_sec")
                requested = boolean(cells["requested_second_record"], "requested_second_record")
                yield track, passed, int(seconds), bool(cells["key_confusion_note"]), requested
            except ValueError as exc:
                raise ValueError(f"line {reader.line_num}: {exc}") from exc


def stats(rows):
    return {
        "completed": len(rows),
        "passed": sum(row[1] for row in rows),
        "median_seconds": median(row[2] for row in rows) if rows else None,
        "key_confusion": sum(row[3] for row in rows),
        "requested_second_record": sum(row[4] for row in rows),
    }


def score(path):
    rows = list(sessions(path))
    overall = stats(rows)
    decision = "IN_PROGRESS"
    if overall["passed"] + 10 - len(rows) < 8:
        decision = "HOLD_REVISE"
    elif len(rows) == 10:
        decision = "ADVANCE"
    return {"decision": decision, "overall": overall,
            "tracks": {t: stats([r for r in rows if r[0] == t]) for t in "AB"}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    try:
        result = score(args.csv)
    except (OSError, ValueError, csv.Error) as exc:
        parser.error(str(exc))
    if args.json:
        print(json.dumps(result))
        return
    print(f"## Stage 01 Gate Decision: {result['decision']}\n")
    for label, data, target in (("Overall", result["overall"], 10),
                                ("Track A (developers)", result["tracks"]["A"], 5),
                                ("Track B (gamers/leagues)", result["tracks"]["B"], 5)):
        seconds = data["median_seconds"]
        timing = "n/a" if seconds is None else f"{seconds} s"
        print(f"- {label}: {data['completed']}/{target} completed, {data['passed']} passed; "
              f"median first check: {timing}; key confusion: {data['key_confusion']}; "
              f"second record requests: {data['requested_second_record']}")


if __name__ == "__main__":
    main()
