import boto3
import json
from datetime import datetime


def check_hipaa_style_controls():
    findings = []

    # HIPAA 164.312(b) - Audit controls: CloudTrail must be enabled
    if not boto3.client("cloudtrail").describe_trails().get("trailList", []):
        findings.append(
            {
                "requirement": "HIPAA 164.312(b) Audit Controls",
                "violation": "CloudTrail is not enabled",
                "severity": "CRITICAL",
                "standard": "NIST 800-53 AU-2",
            }
        )

    # HIPAA 164.312(a)(2)(iv) - Encryption: RDS must be encrypted at rest
    rds = boto3.client("rds")
    for db in rds.describe_db_instances().get("DBInstances", []):
        if not db.get("StorageEncrypted"):
            findings.append(
                {
                    "requirement": "HIPAA 164.312(a)(2)(iv) Encryption",
                    "violation": f"RDS {db['DBInstanceIdentifier']} is not encrypted",
                    "severity": "CRITICAL",
                    "standard": "NIST 800-53 SC-28",
                }
            )

    # HIPAA 164.312(e)(1) - Transmission security: VPC flow logs required
    ec2 = boto3.client("ec2")
    logged = {log["ResourceId"] for log in ec2.describe_flow_logs().get("FlowLogs", [])}
    for vpc in ec2.describe_vpcs().get("Vpcs", []):
        if vpc["VpcId"] not in logged:
            findings.append(
                {
                    "requirement": "HIPAA 164.312(e)(1) Transmission Security",
                    "violation": f"VPC {vpc['VpcId']} has no flow logs enabled",
                    "severity": "HIGH",
                    "standard": "NIST 800-53 SC-7",
                }
            )

    return findings


if __name__ == "__main__":
    report = {
        "generated_at": datetime.utcnow().isoformat(),
        "standards": ["HIPAA Security Rule", "NIST 800-53", "PCI-DSS"],
        "findings": check_hipaa_style_controls(),
    }

    with open("healthcare_fintech_compliance_report.json", "w", encoding="utf-8") as file:
        json.dump(report, file, indent=2)

    print(json.dumps(report, indent=2))
