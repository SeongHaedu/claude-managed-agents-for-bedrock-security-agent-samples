"""Two explicit deployment phases; an image must exist before Runtime creation."""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess

from _common import ROOT, aws, command, emit, optional_stack, outputs, run_main, stack


def deploy(region, name, template, parameters):
    command([
        "aws", "--region", region, "--no-cli-pager", "cloudformation", "deploy",
        "--stack-name", name, "--template-file", ROOT / "infra" / template,
        "--capabilities", "CAPABILITY_IAM", "--no-fail-on-empty-changeset",
        "--parameter-overrides", *[f"{key}={value}" for key, value in parameters.items()],
        "--tags", "Sample=cma-security-review",
    ])
    return stack(region, name)


def check_stack_ownership(value):
    """Ownership is independent of readiness, including failed stack creation."""
    if not any(tag == {"Key": "Sample", "Value": "cma-security-review"} for tag in value.get("Tags", [])):
        raise ValueError("The selected stack lacks Sample=cma-security-review.")


def owned_foundation(args):
    value = stack(args.region, args.stack)
    check_stack_ownership(value)
    return value, outputs(value)


def selected_foundation(args):
    value, values = owned_foundation(args)
    if value["StackStatus"] not in ("CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"):
        raise ValueError(f"Foundation is not ready: {value['StackStatus']}")
    return value, values


def selected_runtime(region, name, foundation_values):
    value = optional_stack(region, name)
    if value:
        check_stack_ownership(value)
        parameters = {item["ParameterKey"]: item["ParameterValue"] for item in value.get("Parameters", [])}
        for key in ["RuntimeName", "RuntimeRoleArn", "SessionRoleName"]:
            if key not in foundation_values or parameters.get(key) != foundation_values[key]:
                raise ValueError("The runtime stack belongs to another foundation.")
    return value


def image_digest(region, repository_name, tag):
    try:
        result = aws(region, "ecr", "describe-images", "--repository-name", repository_name,
                     "--image-ids", f"imageTag={tag}")
        return result["imageDetails"][0]["imageDigest"]
    except subprocess.CalledProcessError as exc:
        if "ImageNotFoundException" in (exc.stderr or ""):
            return None
        raise


def publish_image(args, values):
    metadata = json.loads(command(["docker", "image", "inspect", args.image], capture=True))[0]
    if metadata.get("Architecture") != "arm64" or metadata.get("Os") != "linux":
        raise ValueError("The runtime image must be Linux ARM64.")
    tag = "runner-" + metadata["Id"].split(":")[-1]
    repository = values["RepositoryUri"]
    digest = image_digest(args.region, values["RepositoryName"], tag)
    if digest is None:
        registry = repository.split("/")[0]
        password = command(["aws", "--region", args.region, "ecr", "get-login-password"], capture=True)
        command(["docker", "login", "--username", "AWS", "--password-stdin", registry], input_text=password)
        command(["docker", "tag", args.image, f"{repository}:{tag}"])
        command(["docker", "push", f"{repository}:{tag}"])
        digest = image_digest(args.region, values["RepositoryName"], tag)
    if digest is None:
        raise ValueError("The image digest was not returned after publication.")
    return f"{repository}@{digest}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=["foundation", "runtime", "outputs"])
    parser.add_argument("--stack", required=True, help="Foundation stack name; runtime stack is NAME-runtime.")
    parser.add_argument("--region", default=os.environ.get("AWS_REGION"), required=not os.environ.get("AWS_REGION"))
    parser.add_argument("--runtime-name", default="cma_security_review")
    parser.add_argument("--zone-a")
    parser.add_argument("--zone-b")
    parser.add_argument("--model-id", default="us.anthropic.claude-sonnet-5-5")
    images = parser.add_mutually_exclusive_group()
    images.add_argument("--image", help="Existing local Linux ARM64 image; this phase publishes it to the foundation ECR.")
    images.add_argument("--image-uri", help="Already published repository@sha256:... in the foundation ECR.")
    parser.add_argument("--output", help="Save merged stack outputs as a JSON object (local controller configuration).")
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9-]{0,119}", args.stack):
        parser.error("--stack must be an AWS stack name of at most 120 characters.")
    if args.phase == "foundation":
        if not args.zone_a or not args.zone_b or args.zone_a == args.zone_b:
            parser.error("foundation requires two different --zone-a/--zone-b IDs supported by AgentCore.")
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,47}", args.runtime_name):
            parser.error("--runtime-name must match [a-z][a-z0-9_]{0,47}.")
        if not re.fullmatch(r"(us|eu|apac|global)\.anthropic\.[a-zA-Z0-9.:-]+", args.model_id):
            parser.error("--model-id must be an Anthropic cross-Region inference profile ID.")
        existing = optional_stack(args.region, args.stack)
        if existing:
            selected_foundation(args)
            if outputs(existing).get("RuntimeName") != args.runtime_name:
                raise ValueError("RuntimeName is stable: use another stack for another runtime name.")
        foundation = deploy(args.region, args.stack, "foundation.yaml", {
            "RuntimeName": args.runtime_name, "FirstZoneId": args.zone_a, "SecondZoneId": args.zone_b,
            "ModelId": args.model_id, "FoundationModelId": args.model_id.split(".", 1)[1],
        })
        result = {**outputs(foundation), "FoundationStackId": foundation["StackId"]}
    else:
        foundation, values = selected_foundation(args)
        runtime_name = args.stack + "-runtime"
        existing_runtime = selected_runtime(args.region, runtime_name, values)
        if args.phase == "runtime":
            if not args.image and not args.image_uri:
                parser.error("runtime requires --image or --image-uri.")
            image_uri = args.image_uri or publish_image(args, values)
            prefix = values["RepositoryUri"] + "@sha256:"
            if not image_uri.startswith(prefix) or not re.fullmatch(r"[a-f0-9]{64}", image_uri[len(prefix):]):
                raise ValueError("--image-uri must be a digest in this foundation's ECR repository.")
            aws(args.region, "ecr", "describe-images", "--repository-name", values["RepositoryName"],
                "--image-ids", "imageDigest=" + image_uri.split("@")[1])
            parameters = {key: values[key] for key in [
                "RuntimeName", "RuntimeRoleArn", "SessionRoleName", "FirstSubnet",
                "SecondSubnet", "RuntimeSecurityGroup",
            ]}
            parameters["ImageUri"] = image_uri
            runtime = deploy(args.region, runtime_name, "runtime.yaml", parameters)
        else:
            runtime = existing_runtime
        result = {**values, "FoundationStackId": foundation["StackId"]}
        if runtime:
            result.update(outputs(runtime))
            result["RuntimeStackId"] = runtime["StackId"]
    emit(result, args.output)


if __name__ == "__main__":
    run_main(main)
