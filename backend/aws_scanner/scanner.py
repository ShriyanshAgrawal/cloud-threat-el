from backend.aws_scanner.s3_scanner import scan_s3
from backend.aws_scanner.iam_scanner import scan_iam
from backend.aws_scanner.ec2_scanner import scan_ec2


def run_all_scans():

    findings = []

    findings.extend(scan_s3())
    findings.extend(scan_iam())
    findings.extend(scan_ec2())

    print("\nTOTAL FINDINGS:", len(findings))

    for finding in findings:
        print(finding)

    return findings


if __name__ == "__main__":
    run_all_scans()