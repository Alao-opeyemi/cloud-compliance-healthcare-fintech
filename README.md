# Cloud Compliance Framework for Healthcare and Financial Systems

## Overview

Compliance-oriented cloud security checks relevant to healthcare and financial systems using AWS audit logging, encryption validation, and network monitoring. It outputs a JSON report with findings mapped to HIPAA and regulatory control themes.

## What This Checks

- CloudTrail audit logging (HIPAA audit controls requirement)
- RDS encryption at rest (HIPAA encryption requirement)
- VPC flow logs for network monitoring (HIPAA transmission security)

## Standards Alignment

- HIPAA Security Rule: 164.312(a)(2)(iv), 164.312(b), 164.312(e)(1)
- NIST 800-53 AU-2, SC-28
- PCI-DSS 3.5, 10.2
- SOC 2 CC6.1, CC7.2

## Disclaimer

This is a reference implementation and not a substitute for a full HIPAA or PCI-DSS compliance assessment.
