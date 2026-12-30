import argparse
import json
import sys
from pathlib import Path

from .check import check


def main():
    parser = argparse.ArgumentParser(prog="gpu_baseline")
    parser.add_argument("export", help="output of: kubectl get nodes,pods -A -o json")
    parser.add_argument("--trusted", default="", help="comma-separated namespaces to skip, such as gpu-operator")
    parser.add_argument("--toolkit", help="NVIDIA Container Toolkit version")
    parser.add_argument("--operator", help="NVIDIA GPU Operator version")
    args = parser.parse_args()
    trusted = [name for name in args.trusted.split(",") if name]
    try:
        export = json.loads(Path(args.export).read_text(encoding="utf-8"))
        findings, counts = check(export, trusted, {"toolkit": args.toolkit, "operator": args.operator})
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        print(f"error: {type(error).__name__}: {error}", file=sys.stderr)
        return 2
    if not counts["nodes"]:
        print("error: no GPU nodes in this export", file=sys.stderr)
        return 2
    print(f"GPU nodes: {counts['nodes']}  GPU pods: {counts['pods']}  Findings: {len(findings)}")
    if trusted:
        print(f"Skipped namespaces: {', '.join(trusted)}")
    for severity, name, text in findings:
        print(f"  {severity:<6} {name}: {text}")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
