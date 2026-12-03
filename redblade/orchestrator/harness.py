"""Tiny CLI harness to run the NativeModule against one target and dump its
ModuleResult as readable JSON.

This exists to validate the module contract against a REAL run — you inspect the
findings / raw_artifacts / leads / cost it produces. It is not part of the
pipeline or the Web UI.

Usage (run it yourself — needs your network, venv and the Kali MCP up):

    python -m redblade.orchestrator.harness --target 192.168.100.21 --kind ip
    python -m redblade.orchestrator.harness --target https://app.local --kind url
    python -m redblade.orchestrator.harness --target 192.168.100.21 --json-out result.json

The harness runs preflight first: if the native module is enabled but the Kali
MCP is unreachable, it prints the error and exits non-zero WITHOUT scanning.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import sys
import time
from pathlib import Path

from redblade.orchestrator.contract import Target, TargetKind
from redblade.orchestrator.modules.native import NativeModule
from redblade.orchestrator.preflight import preflight


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="redblade.orchestrator.harness",
        description="Run the native-kali module against one target and dump the ModuleResult as JSON.",
    )
    p.add_argument("--target", required=True, help="Target value (host/IP/URL), e.g. 192.168.100.21")
    p.add_argument(
        "--kind",
        default="host",
        choices=[k.value for k in TargetKind],
        help="TargetKind (default: host). native-kali accepts host/ip/url.",
    )
    p.add_argument(
        "--url",
        default="",
        help="Optional original URL to stash in Target.context (when kind was normalized to host/ip).",
    )
    p.add_argument(
        "--output-root",
        default="",
        help="Base output dir (default: config.OUTPUT_DIR). Scan writes to <root>/<target>/.",
    )
    p.add_argument(
        "--llm-mode",
        default="",
        help="Override LLM mode: hybrid|api|manual|local (default: the phase default, hybrid).",
    )
    p.add_argument("--poll-interval", type=float, default=3.0, help="Seconds between polls (default: 3).")
    p.add_argument(
        "--timeout",
        type=float,
        default=1800.0,
        help="Max seconds to wait for the run before giving up the wait (default: 1800).",
    )
    p.add_argument("--json-out", default="", help="Also write the JSON ModuleResult to this file.")
    p.add_argument(
        "--skip-preflight",
        action="store_true",
        help="Skip the Kali MCP preflight check (for debugging only).",
    )
    return p.parse_args(argv)


def _result_to_jsonable(result) -> dict:
    """ModuleResult -> plain dict. The contract's enums are str-valued, so
    dataclasses.asdict + json serialize them to their string values."""
    return dataclasses.asdict(result)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)

    target = Target(
        kind=TargetKind(args.kind),
        value=args.target,
        context={"url": args.url} if args.url else {},
    )

    module = NativeModule(
        output_root=Path(args.output_root) if args.output_root else None,
        llm_mode=args.llm_mode or None,
    )

    # Preflight: only the enabled modules' required services are checked.
    if not args.skip_preflight:
        pf = preflight([module])
        if not pf:
            print(f"[preflight] ABORT: {pf.error}", file=sys.stderr)
            return 2
        for c in pf.checks:
            print(f"[preflight] {c.service}: OK — {c.detail}", file=sys.stderr)

    print(f"[harness] submitting native-kali on {target.kind.value}={target.value}", file=sys.stderr)
    handle = module.submit(target, hints=[])

    start = time.monotonic()
    last_status = ""
    while True:
        state = module.poll(handle)
        status = state.get("status", "running")
        if status != last_status:
            print(f"[harness] status={status} {state.get('progress', {})}", file=sys.stderr)
            last_status = status
        if status != "running":
            break
        if time.monotonic() - start > args.timeout:
            print(
                f"[harness] wait timeout after {args.timeout:.0f}s "
                f"(the scan may still be running in the background).",
                file=sys.stderr,
            )
            break
        time.sleep(args.poll_interval)

    result = module.collect(handle)
    payload = _result_to_jsonable(result)
    text = json.dumps(payload, indent=2, ensure_ascii=False, default=str)

    if args.json_out:
        Path(args.json_out).write_text(text, encoding="utf-8")
        print(f"[harness] wrote {args.json_out}", file=sys.stderr)

    # The JSON goes to stdout (clean), logs to stderr, so it can be piped.
    print(text)

    # Exit code mirrors completion: 0 completed, 1 anything else.
    from redblade.orchestrator.contract import CompletionReason
    return 0 if result.completion_reason == CompletionReason.COMPLETED else 1


if __name__ == "__main__":
    raise SystemExit(main())
