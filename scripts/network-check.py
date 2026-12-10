#!/usr/bin/env python3
"""Read-only infrastructure inspection, or stdlib-only diagnostics inside the runtime."""
from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import uuid


def inside(args):
    expected = json.loads(args.expected_endpoint_ips)
    if not expected or any(not isinstance(ips, list) or not ips for ips in expected.values()):
        raise ValueError("--expected-endpoint-ips must map AWS endpoint hostnames to their ENI IPs.")
    context = ssl.create_default_context()
    peers = []
    for host, expected_ips in expected.items():
        try:
            with socket.create_connection((host, 443), timeout=5) as connection:
                with context.wrap_socket(connection, server_hostname=host) as connection:
                    peer = connection.getpeername()[0]
                    peers.append({"host": host, "peer": peer, "matches_vpce_eni": peer in expected_ips})
        except (OSError, ssl.SSLError) as exc:
            peers.append({"host": host, "matches_vpce_eni": False, "error": type(exc).__name__})
    mount = Path(args.mount_path)
    mount_rows = [line.split() for line in Path("/proc/mounts").read_text().splitlines()]
    mounted = [row for row in mount_rows if row[1] == str(mount) and row[2].startswith("fuse")]
    read_only = bool(mounted) and all("ro" in row[3].split(",") for row in mounted)
    write_rejected = False
    candidate = mount / (".cma-readonly-check-" + uuid.uuid4().hex)
    try:
        with candidate.open("x") as stream:
            stream.write("")
    except OSError as exc:
        write_rejected = exc.errno == errno.EROFS
    else:
        candidate.unlink()
    try:
        with socket.create_connection((args.internet_host, 443), timeout=5):
            internet_blocked = False
    except OSError:
        internet_blocked = True
    checks = {
        "tool_uid_65534": os.getuid() == 65534,
        "all_interface_tls_peers_match_vpce_enis": all(row["matches_vpce_eni"] for row in peers),
        "skills_fuse_mount_exists": bool(mounted),
        "skills_mount_read_only": read_only,
        "skills_write_returns_erofs": write_rejected,
        "internet_connection_blocked": internet_blocked,
    }
    if args.skill_file:
        path = mount / args.skill_file
        if not path.resolve().is_relative_to(mount.resolve()):
            raise ValueError("--skill-file must stay beneath the skills mount.")
        checks["skill_hash_matches"] = hashlib.sha256(path.read_bytes()).hexdigest() == args.skill_sha256
    result = {"mode": "runtime", "checks": checks, "passed": all(checks.values()), "tls_peers": peers,
              "note": "The internet probe alone is not a routing proof; pair it with the control-plane checks."}
    print(json.dumps(result, indent=2))
    return result["passed"]


def control_plane(args):
    # These local helpers and the AWS CLI are intentionally not in the image.
    from _common import aws
    from deploy import selected_foundation
    _, values = selected_foundation(args)
    routes = aws(args.region, "ec2", "describe-route-tables", "--route-table-ids", values["RouteTableId"])["RouteTables"][0]
    allowed_routes = all(
        route.get("GatewayId") == "local" or (
            route.get("GatewayId") == values["S3EndpointId"] and route.get("DestinationPrefixListId")
        ) for route in routes["Routes"]
    )
    associated = {row.get("SubnetId") for row in routes["Associations"]}
    endpoints = aws(args.region, "ec2", "describe-vpc-endpoints",
                    "--filters", f"Name=vpc-id,Values={values['VpcId']}")["VpcEndpoints"]
    expected_ids = set(values["InterfaceEndpointIds"].split(","))
    interfaces = [endpoint for endpoint in endpoints if endpoint["VpcEndpointType"] == "Interface"]
    groups = aws(args.region, "ec2", "describe-security-groups",
                 "--group-ids", values["RuntimeSecurityGroup"])["SecurityGroups"][0]
    egress = groups["IpPermissionsEgress"]
    expected_subnets = {values["FirstSubnet"], values["SecondSubnet"]}
    gateway = [endpoint for endpoint in endpoints if endpoint["VpcEndpointId"] == values["S3EndpointId"]]
    checks = {
        "only_local_and_s3_routes": bool(allowed_routes),
        "both_subnets_use_isolated_routes": expected_subnets.issubset(associated),
        "only_expected_endpoints": {endpoint["VpcEndpointId"] for endpoint in endpoints} == expected_ids | {values["S3EndpointId"]},
        "interfaces_available_with_private_dns": len(interfaces) == 5 and all(
            endpoint["State"] == "available" and endpoint.get("PrivateDnsEnabled")
            and set(endpoint["SubnetIds"]) == expected_subnets for endpoint in interfaces),
        "s3_gateway_attached": len(gateway) == 1 and values["RouteTableId"] in gateway[0].get("RouteTableIds", []),
        "runtime_has_no_inbound_rule": not groups["IpPermissions"],
        "runtime_egress_https_only": len(egress) == 1 and egress[0].get("IpProtocol") == "tcp"
            and egress[0].get("FromPort") == 443 and egress[0].get("ToPort") == 443,
    }
    policy = json.loads(aws(args.region, "s3api", "get-bucket-policy", "--bucket", values["SourceBucketName"])["Policy"])
    checks["source_reads_require_this_vpce"] = any(
        item.get("Effect") == "Deny" and item.get("Principal") == "*"
        and {"s3:GetObject", "s3:GetObjectVersion"}.issubset(item.get("Action", []))
        and item.get("Condition", {}).get("StringNotEquals", {}).get("aws:SourceVpce") == values["S3EndpointId"]
        for item in policy["Statement"]
    )
    peers = {}
    suffix = "amazonaws.com.cn" if args.region.startswith("cn-") else "amazonaws.com"
    hosts = {"bedrock": f"bedrock.{args.region}.{suffix}",
             "ecr.api": f"api.ecr.{args.region}.{suffix}",
             "ecr.dkr": values["RepositoryUri"].split("/")[0],
             "logs": f"logs.{args.region}.{suffix}", "sts": f"sts.{args.region}.{suffix}"}
    for endpoint in interfaces:
        service = endpoint["ServiceName"].split(f".{args.region}.", 1)[-1]
        enis = aws(args.region, "ec2", "describe-network-interfaces",
                   "--network-interface-ids", *endpoint["NetworkInterfaceIds"])["NetworkInterfaces"]
        if service in hosts:
            peers[hosts[service]] = sorted(eni["PrivateIpAddress"] for eni in enis)
    if args.probe_key:
        listing = aws(args.region, "s3api", "list-objects-v2", "--bucket", values["SourceBucketName"],
                      "--prefix", args.probe_key)
        if args.probe_key not in {item["Key"] for item in listing.get("Contents", [])}:
            raise ValueError("--probe-key must be an existing uploaded object.")
        try:
            aws(args.region, "s3api", "get-object", "--bucket", values["SourceBucketName"],
                "--key", args.probe_key, os.devnull)
        except subprocess.CalledProcessError as exc:
            if "AccessDenied" not in (exc.stderr or ""):
                raise
            checks["outside_endpoint_read_denied"] = True
        else:
            checks["outside_endpoint_read_denied"] = False
    result = {
        "mode": "control-plane", "checks": checks, "passed": all(checks.values()),
        "runtime_probe_argv": ["python3", "/opt/security-sample/network-check.py", "--inside",
                              "--expected-endpoint-ips", json.dumps(peers, separators=(",", ":"))],
        "note": "Run runtime_probe_argv through the agent's bash tool; this command does not invoke the runtime.",
    }
    print(json.dumps(result, indent=2))
    return result["passed"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inside", action="store_true")
    parser.add_argument("--stack")
    parser.add_argument("--region", default=os.environ.get("AWS_REGION"))
    parser.add_argument("--probe-key", help="Existing source key; checks an outside-VPCE GET is denied.")
    parser.add_argument("--expected-endpoint-ips", help="JSON hostname -> ENI IP list, produced by control-plane mode.")
    parser.add_argument("--mount-path", default="/mnt/skills")
    parser.add_argument("--skill-file", help="Optional mount-relative file to checksum.")
    parser.add_argument("--skill-sha256")
    parser.add_argument("--internet-host", default="example.com")
    args = parser.parse_args()
    if args.inside and not args.expected_endpoint_ips:
        parser.error("--inside requires --expected-endpoint-ips.")
    if not args.inside and (not args.stack or not args.region):
        parser.error("Control-plane inspection requires --stack and --region.")
    if bool(args.skill_file) != bool(args.skill_sha256):
        parser.error("--skill-file and --skill-sha256 are required together.")
    try:
        passed = inside(args) if args.inside else control_plane(args)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as exc:
        print(f"ERROR: {getattr(exc, 'stderr', None) or str(exc)}", file=sys.stderr)
        raise SystemExit(1) from None
    raise SystemExit(0 if passed else 1)


if __name__ == "__main__":
    main()
