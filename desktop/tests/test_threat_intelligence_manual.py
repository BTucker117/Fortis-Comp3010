from core.threat_intelligence import enrich_findings
from core.reports.models import Finding


findings = [
    Finding(
        title="Suspicious PowerShell execution",
        severity="High",
        description="Suspicious PowerShell commands were detected on a Windows endpoint.",
        evidence="PowerShell executed an encoded command.",
        source_file="security_alerts.txt",
        remediation="Investigate the command and establish whether it was authorised."
    ),
    Finding(
        title="Potentially vulnerable Windows system",
        severity="High",
        description="The system may be affected by a known Windows vulnerability.",
        evidence="CVE-2019-0880 was identified during vulnerability assessment.",
        source_file="vulnerability_scan.txt",
        remediation="Verify the affected version and apply the relevant vendor update."
    )
]


results = enrich_findings(findings, top_k=3)


for index, result in enumerate(results, start=1):
    print(f"\n{'=' * 60}")
    print(f"FINDING {index}: {result['finding'].title}")
    print(f"{'=' * 60}")

    print("\nMITRE ATT&CK candidates:")
    for match in result["mitre_attack_candidates"]:
        print(f"- {match['id']}: {match['title']}")

    print("\nCISA KEV candidates:")
    for match in result["cisa_kev_candidates"]:
        print(f"- {match['id']}: {match['title']}")
