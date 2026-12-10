from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import uuid

from .resources import resource_path


def parser():
    root = argparse.ArgumentParser(description="Original educational CMA security review (not the Claude Security product)")
    commands = root.add_subparsers(dest="command", required=True)
    offline = commands.add_parser("offline", help="Local instructor assertions only; no AWS calls")
    offline.add_argument("--output-dir", type=Path, help="A new directory; existing paths are refused")
    cleanup = commands.add_parser("cleanup", help="Plan cleanup of IDs in state.json; --execute is required for writes")
    cleanup.add_argument("--state", type=Path, required=True)
    cleanup.add_argument("--profile")
    cleanup.add_argument("--execute", action="store_true", help="Delete tracked sessions and archive tracked agents")
    cleanup.add_argument("--interrupt-running", action="store_true", help="Explicitly authorize stopping running tracked sessions")
    cleanup.add_argument("--timeout", type=float, default=120)
    run = commands.add_parser("run", help="Create CMA agents/sessions; keep remote resources for inspection")
    run.add_argument("--region", default=os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION", "us-west-2"))
    run.add_argument("--profile", default=None)
    run.add_argument("--foundation-stack")
    run.add_argument("--runtime-stack")
    run.add_argument("--session-role-arn")
    run.add_argument("--source-bucket")
    run.add_argument("--results-bucket")
    run.add_argument("--runtime-arn")
    run.add_argument("--model", help="Defaults to the foundation's ModelId, or us.anthropic.claude-sonnet-5-5")
    run.add_argument("--max-workers", type=int, default=2)
    run.add_argument("--max-findings", type=int, default=4)
    run.add_argument("--timeout", type=float, default=600, help="Wall-clock seconds for each turn, including silence")
    run.add_argument("--request-timeout", type=float, default=60, help="Socket timeout in seconds")
    run.add_argument("--source-dir", type=Path, default=resource_path("fixtures/repository"))
    run.add_argument("--output-dir", type=Path, help="A new directory; existing paths are refused")
    run.add_argument("--upload-results", action="store_true", help="Explicitly upload only report.json/report.md to ResultsBucket")
    return root


def resolve_config(args, aws_session):
    from .workflow import Configuration
    foundation, runtime = {}, {}
    if args.foundation_stack or args.runtime_stack:
        client = aws_session.client("cloudformation")

        def outputs(name):
            return {
                item["OutputKey"]: item["OutputValue"]
                for item in client.describe_stacks(StackName=name)["Stacks"][0].get("Outputs", [])
            }

        if args.foundation_stack:
            foundation = outputs(args.foundation_stack)
        if args.runtime_stack:
            runtime = outputs(args.runtime_stack)
    values = {
        "session_role_arn": args.session_role_arn or foundation.get("SessionRoleArn"),
        "source_bucket": args.source_bucket or foundation.get("SourceBucketName"),
        "results_bucket": args.results_bucket or foundation.get("ResultsBucketName"),
        "runtime_arn": args.runtime_arn or runtime.get("RuntimeArn"),
    }
    missing = [key for key, value in values.items() if not value and key != "results_bucket"]
    if missing:
        raise ValueError("Missing configuration: " + ", ".join(missing))
    if args.upload_results and not values["results_bucket"]:
        raise ValueError("--upload-results requires --results-bucket or ResultsBucketName output")
    config = Configuration(
        region=args.region, model=args.model or foundation.get("ModelId") or "us.anthropic.claude-sonnet-5-5", max_workers=args.max_workers,
        max_findings=args.max_findings, timeout=args.timeout, **values
    )
    config.validate()
    return config


def main(argv=None):
    args = parser().parse_args(argv)
    from .storage import atomic_json, upload_reports, write_reports
    from .validation import SourceSnapshot, validate_report
    from .workflow import Workflow, base_report, error_summary
    if args.command == "cleanup":
        from .cleanup import execute_cleanup, load_plan
        try:
            config, plan = load_plan(args.state)
            if not args.execute:
                print(json.dumps({"status": "plan_only", **plan}, indent=2))
                return 0
            import boto3
            from .client import CMAClient
            aws = boto3.Session(profile_name=args.profile, region_name=config.region)
            result = execute_cleanup(
                CMAClient(aws, config.region), config, plan, args.state,
                interrupt_running=args.interrupt_running, timeout=args.timeout,
            )
            print(json.dumps({"status": result["status"], "cleanup_journal": str((args.state.parent / "cleanup.json").resolve())}))
            return 0 if result["status"] == "completed" else 2
        except Exception as exc:
            print(json.dumps({"status": "failed", "error": error_summary(exc)}), file=sys.stderr)
            return 2
    run_id = uuid.uuid4().hex
    directory = args.output_dir or Path("outputs/cma-security") / run_id
    try:
        source = resource_path("fixtures/repository") if args.command == "offline" else args.source_dir
        snapshot = SourceSnapshot(source)
        if args.command == "run":
            import boto3
            from .client import CMAClient
            if args.request_timeout <= 0:
                raise ValueError("--request-timeout must be positive")
            aws = boto3.Session(profile_name=args.profile, region_name=args.region)
            config = resolve_config(args, aws)
        # Refuse overwriting another run or an arbitrary user directory.
        directory.mkdir(parents=True, exist_ok=False, mode=0o700)
        if args.command == "offline":
            from .offline import instructor_checks
            report = base_report(run_id, snapshot, "offline_instructor")
            report["instructor_checks"] = instructor_checks()
            report["limitations"] = [
                "These are deterministic instructor assertions against a bundled intentionally vulnerable fixture, not CMA discoveries.",
                "No AWS call, model inference, network scan, listener, or package install is performed by this command.",
                "Synthetic data and temporary directories only. These assertions do not establish general application security.",
            ]
            report["run_status"] = "completed" if all(c["passed"] for c in report["instructor_checks"]) else "failed"
            validate_report(report, snapshot)
            write_reports(directory, report)
        else:
            workflow = Workflow(CMAClient(aws, config.region, args.request_timeout), config, snapshot, directory, run_id)
            report = workflow.run()
            if args.upload_results:
                from botocore.config import Config
                s3 = aws.client("s3", config=Config(retries={"total_max_attempts": 1}))
                try:
                    uris = upload_reports(s3, config.results_bucket, directory, run_id)
                    atomic_json(directory / "upload.json", {"status": "completed", "uris": uris})
                except Exception as exc:
                    atomic_json(directory / "upload.json", {
                        "status": "partial_or_unknown", "error": type(exc).__name__,
                        "note": "Local reports are complete; a subset of S3 objects may exist. No automatic retry.",
                    })
                    print(json.dumps({"status": "upload_failed", "output_dir": str(directory.resolve())}))
                    return 2
        print(json.dumps({
            "status": report["run_status"], "mode": report["mode"],
            "output_dir": str(directory.resolve()), "findings": len(report["findings"]),
        }))
        return 0 if report["run_status"] == "completed" else 2
    except Exception as exc:
        print(json.dumps({"status": "failed", "error": error_summary(exc)}), file=sys.stderr)
        return 2
