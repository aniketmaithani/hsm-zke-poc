#!/usr/bin/env python3
"""
EC2 Security Group Attachment Script for CloudHSM
Attaches a base security group (by name) and the CloudHSM cluster SG
to an EC2 instance identified by private IP address.

Run this from your LOCAL machine when the HSM is unreachable via nc
(i.e. TCP 2223-2225 is blocked because the EC2 SG doesn't include
the CloudHSM cluster security group).

Usage:
    python attach_cloudhsm_sg.py \\
        --access-key  YOUR_ACCESS_KEY_ID \\
        --secret-key  YOUR_SECRET_ACCESS_KEY \\
        --private-ip  172.31.26.176 \\
        --region      ap-south-1

    # If you already know the CloudHSM SG ID, skip the auto-lookup:
    python attach_cloudhsm_sg.py \\
        --access-key  YOUR_ACCESS_KEY_ID \\
        --secret-key  YOUR_SECRET_ACCESS_KEY \\
        --private-ip  172.31.26.176 \\
        --cloudhsm-sg-id sg-0abc1234def56789 \\
        --region      ap-south-1

    # Dry-run — prints what would happen without making any changes:
    python attach_cloudhsm_sg.py ... --dry-run

Environment variable alternative (avoids credentials on CLI):
    export AWS_ACCESS_KEY_ID=...
    export AWS_SECRET_ACCESS_KEY=...
    python attach_cloudhsm_sg.py --private-ip 172.31.26.176
"""

import argparse
import logging
import os
import sys
from datetime import datetime

import boto3
from botocore.exceptions import BotoCoreError, ClientError


# ─── Logging ──────────────────────────────────────────────────────────────────

def setup_logging(log_level: str = "INFO") -> logging.Logger:
    logger = logging.getLogger("attach_cloudhsm_sg")
    logger.setLevel(getattr(logging, log_level.upper(), logging.INFO))

    fmt = logging.Formatter(
        fmt="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    ch = logging.StreamHandler(sys.stdout)
    ch.setFormatter(fmt)
    logger.addHandler(ch)

    log_filename = f"attach_cloudhsm_sg_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
    fh = logging.FileHandler(log_filename)
    fh.setFormatter(fmt)
    logger.addHandler(fh)

    logger.info(f"Logging to console and file: {log_filename}")
    return logger


# ─── AWS Steps ────────────────────────────────────────────────────────────────

def get_ec2_client(access_key: str | None, secret_key: str | None,
                   session_token: str | None, region: str):
    """
    Build EC2 client. Credentials priority:
      1. Explicit --access-key / --secret-key flags
      2. AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY env vars
      3. ~/.aws/credentials (boto3 default chain)
    """
    kwargs = {"region_name": region}
    if access_key and secret_key:
        kwargs["aws_access_key_id"]     = access_key
        kwargs["aws_secret_access_key"] = secret_key
        if session_token:
            kwargs["aws_session_token"] = session_token
    return boto3.client("ec2", **kwargs)


def step1_get_instance_id(ec2, private_ip: str, logger: logging.Logger) -> str:
    logger.info(f"STEP 1 — Find EC2 instance by private IP: {private_ip}")
    resp = ec2.describe_instances(
        Filters=[{"Name": "private-ip-address", "Values": [private_ip]}]
    )
    reservations = resp.get("Reservations", [])
    if not reservations or not reservations[0].get("Instances"):
        raise ValueError(f"No instance found with private IP: {private_ip}")

    instance   = reservations[0]["Instances"][0]
    instance_id = instance["InstanceId"]
    state      = instance["State"]["Name"]
    logger.info(f"  ✓ Instance ID : {instance_id}")
    logger.info(f"  ✓ State       : {state}")

    # Show currently attached SGs so the operator knows what's already there
    current_sgs = [sg["GroupId"] for sg in instance.get("SecurityGroups", [])]
    logger.info(f"  ✓ Current SGs : {current_sgs}")
    return instance_id, current_sgs


def step2_get_base_sg(ec2, sg_name: str, logger: logging.Logger) -> str:
    """Lookup SG by exact name (e.g. 'launch-wizard-1' or any custom SG)."""
    logger.info(f"STEP 2 — Lookup base SG by name: {sg_name}")
    resp = ec2.describe_security_groups(
        Filters=[{"Name": "group-name", "Values": [sg_name]}]
    )
    sgs = resp.get("SecurityGroups", [])
    if not sgs:
        raise ValueError(
            f"Security group '{sg_name}' not found. "
            f"Pass --base-sg-name with the correct name, or --base-sg-id to skip lookup."
        )
    sg_id = sgs[0]["GroupId"]
    logger.info(f"  ✓ SG Name : {sg_name}")
    logger.info(f"  ✓ SG ID   : {sg_id}")
    logger.info(f"  ✓ SG Desc : {sgs[0].get('Description', 'N/A')}")
    return sg_id


def step3_get_cloudhsm_sg(ec2, logger: logging.Logger) -> str:
    """Auto-discover CloudHSM cluster SG by name pattern cloudhsm-cluster-*."""
    pattern = "cloudhsm-cluster-*"
    logger.info(f"STEP 3 — Auto-discover CloudHSM SG matching: {pattern}")
    resp = ec2.describe_security_groups(
        Filters=[{"Name": "group-name", "Values": [pattern]}]
    )
    sgs = resp.get("SecurityGroups", [])
    if not sgs:
        raise ValueError(
            f"No SG matching '{pattern}' found. "
            f"Pass --cloudhsm-sg-id <sg-id> to provide it directly."
        )

    logger.info(f"  Found {len(sgs)} matching SG(s):")
    for sg in sgs:
        logger.info(f"    {sg['GroupName']}  →  {sg['GroupId']}")

    if len(sgs) > 1:
        logger.warning(
            "  Multiple CloudHSM SGs found — using the first match. "
            "Use --cloudhsm-sg-id to specify exactly which one."
        )

    sg_id = sgs[0]["GroupId"]
    logger.info(f"  ✓ Using CloudHSM SG ID: {sg_id}")
    return sg_id


def step4_attach(ec2, instance_id: str, sg_ids: list[str],
                 dry_run: bool, logger: logging.Logger) -> None:
    """Replace the instance's SG list with sg_ids (this is a full replacement, not append)."""
    logger.info("STEP 4 — Attach security groups")
    logger.info(f"  Instance : {instance_id}")
    logger.info(f"  SG IDs   : {sg_ids}")

    if dry_run:
        logger.warning("  [DRY RUN] No changes made. Equivalent AWS CLI command:")
        logger.warning(
            f"  aws ec2 modify-instance-attribute "
            f"--instance-id {instance_id} "
            f"--groups {' '.join(sg_ids)}"
        )
        return

    ec2.modify_instance_attribute(InstanceId=instance_id, Groups=sg_ids)
    logger.info(f"  ✓ SGs successfully applied to {instance_id}")


# ─── CLI ──────────────────────────────────────────────────────────────────────

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Attach the CloudHSM cluster security group (and a base SG) to an EC2 instance.\n"
            "Run this when CloudHSM is unreachable via: nc -zv <HSM_IP> 2223"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Minimal — discover everything automatically
  python attach_cloudhsm_sg.py --private-ip 10.0.1.55 --region ap-south-1

  # Provide credentials explicitly
  python attach_cloudhsm_sg.py \\
      --access-key AKIA... --secret-key wJal... \\
      --private-ip 10.0.1.55 --region ap-south-1

  # Skip SG lookups if you already know the IDs
  python attach_cloudhsm_sg.py \\
      --private-ip 10.0.1.55 \\
      --base-sg-id sg-0aaa111 \\
      --cloudhsm-sg-id sg-0bbb222

  # Dry-run to preview changes
  python attach_cloudhsm_sg.py --private-ip 10.0.1.55 --dry-run
        """,
    )

    # Required
    parser.add_argument(
        "--private-ip", required=True,
        help="Private IP address of the EC2 instance to update",
    )

    # AWS credentials (all optional — boto3 falls back to env/profile)
    creds = parser.add_argument_group("AWS Credentials (optional — uses env/profile if omitted)")
    creds.add_argument("--access-key",    metavar="KEY_ID",     help="AWS Access Key ID")
    creds.add_argument("--secret-key",    metavar="SECRET",     help="AWS Secret Access Key")
    creds.add_argument("--session-token", metavar="TOKEN",      help="AWS Session Token (STS only)")
    creds.add_argument("--region",        default="ap-south-1", help="AWS region (default: ap-south-1)")

    # SG resolution — name-based lookup or direct ID override
    sg_group = parser.add_argument_group("Security Group Resolution")
    sg_group.add_argument(
        "--base-sg-name", default="launch-wizard-1",
        help="Name of the base/default EC2 SG to keep attached (default: launch-wizard-1)",
    )
    sg_group.add_argument(
        "--base-sg-id", default=None,
        help="Override: provide base SG ID directly — skips name lookup",
    )
    sg_group.add_argument(
        "--cloudhsm-sg-id", default=None,
        help="Override: provide CloudHSM cluster SG ID directly — skips auto-discovery",
    )
    sg_group.add_argument(
        "--keep-existing", action="store_true",
        help=(
            "Merge new SGs with currently attached SGs instead of replacing. "
            "Use when the instance has other SGs you want to preserve."
        ),
    )

    parser.add_argument("--dry-run", action="store_true",
                        help="Show what would happen without making changes")
    parser.add_argument(
        "--log-level", default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
    )
    return parser.parse_args()


# ─── Main ─────────────────────────────────────────────────────────────────────

def main():
    args = parse_args()
    logger = setup_logging(args.log_level)

    logger.info("=" * 60)
    logger.info("CloudHSM SG Attachment Script")
    logger.info("=" * 60)
    logger.info(f"Region      : {args.region}")
    logger.info(f"Private IP  : {args.private_ip}")
    logger.info(f"Keep Existing SGs: {args.keep_existing}")
    logger.info(f"Dry Run     : {args.dry_run}")
    logger.info("=" * 60)

    try:
        ec2 = get_ec2_client(args.access_key, args.secret_key, args.session_token, args.region)
        logger.info("✓ EC2 client initialised")

        # Step 1: resolve instance ID and current SGs
        instance_id, current_sg_ids = step1_get_instance_id(ec2, args.private_ip, logger)

        # Step 2: resolve base SG
        if args.base_sg_id:
            base_sg_id = args.base_sg_id
            logger.info(f"STEP 2 — Skipped (using provided base SG ID: {base_sg_id})")
        else:
            base_sg_id = step2_get_base_sg(ec2, args.base_sg_name, logger)

        # Step 3: resolve CloudHSM SG
        if args.cloudhsm_sg_id:
            cloudhsm_sg_id = args.cloudhsm_sg_id
            logger.info(f"STEP 3 — Skipped (using provided CloudHSM SG ID: {cloudhsm_sg_id})")
        else:
            cloudhsm_sg_id = step3_get_cloudhsm_sg(ec2, logger)

        # Build final SG list
        new_sgs = [base_sg_id, cloudhsm_sg_id]
        if args.keep_existing:
            # Merge, preserving order, deduplicating
            merged = list(dict.fromkeys(current_sg_ids + new_sgs))
            logger.info(f"  Merged SG list: {merged}")
            final_sgs = merged
        else:
            final_sgs = new_sgs

        # Step 4: attach
        step4_attach(ec2, instance_id, final_sgs, args.dry_run, logger)

        logger.info("=" * 60)
        logger.info("✓ Done")
        logger.info(f"  Instance : {instance_id}")
        logger.info(f"  SGs      : {final_sgs}")
        logger.info("=" * 60)
        logger.info("")
        logger.info("Next: verify HSM is reachable from EC2:")
        logger.info(f"  nc -zv <HSM_ENI_IP> 2223")

    except (ClientError, BotoCoreError, ValueError) as exc:
        logger.error(f"Failed: {exc}")
        sys.exit(1)


if __name__ == "__main__":
    main()