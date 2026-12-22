"""
Fill an empty database with a made-up company.

Run:  python -m app.seed
Creates one user for each role, twelve assets and their findings, so that every page has
something to show on the first run.

Accounts, for a trial on your own machine only:
  admin@marsad.local   / MarsadAdmin1
  analyst@marsad.local / MarsadAnalyst1
  viewer@marsad.local  / MarsadViewer1
"""
from __future__ import annotations
import datetime as dt

from .database import SessionLocal, init_db
from . import models
from .auth import hash_password
from .cvss import base_score, severity_band
from .scoring import contextual_risk, sla_due_date

USERS = [
    ("admin@marsad.local", "Administrator", "MarsadAdmin1", models.Role.admin),
    ("analyst@marsad.local", "Security Analyst", "MarsadAnalyst1", models.Role.analyst),
    ("viewer@marsad.local", "Internal Audit", "MarsadViewer1", models.Role.viewer),
]

ASSETS = [
    # name, address, kind, environment, unit, how much it matters (1 to 4), faces the internet
    ("shop-web-1", "203.0.113.10", "Server", "production", "Online shop", 4, True),
    ("shop-web-2", "203.0.113.11", "Server", "production", "Online shop", 4, True),
    ("orders-api", "203.0.113.20", "Application", "production", "Online shop", 4, True),
    ("customers-db", "10.0.5.10", "Database", "production", "Platform", 4, False),
    ("finance", "10.0.5.30", "Application", "production", "Finance", 4, False),
    ("mail-relay", "10.0.6.5", "Server", "production", "IT", 3, True),
    ("vpn-gateway", "203.0.113.40", "Network device", "production", "IT", 3, True),
    ("staff-portal", "203.0.113.60", "Application", "production", "HR", 3, True),
    ("files-1", "10.0.7.20", "Server", "production", "Offices", 3, False),
    ("cluster-node-3", "10.0.8.33", "Server", "production", "Platform", 3, False),
    ("build-server", "10.0.9.12", "Server", "staging", "Development", 2, False),
    ("test-box", "10.0.9.50", "Server", "development", "Development", 1, False),
]

# a short name, then title, CVE, CVSS vector and how to fix it
VULNS = {
    "log4j": ("Log4Shell in Apache Log4j", "CVE-2021-44228",
     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "Update Log4j to 2.17.1 or later"),
    "panos": ("Command injection in PAN-OS GlobalProtect", "CVE-2024-3400",
     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "Install the fixed release and change the passwords stored on the device"),
    "nopass": ("Database that asks for no password", None,
     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Turn on the sign-in and close the port to other networks"),
    "default": ("Default administrator password", None,
     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Change the password and ask for a second factor"),
    "smb1": ("SMBv1 still on", "CVE-2017-0144",
     "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", "Turn SMBv1 off and install MS17-010"),
    "updates": ("Operating system updates missing", None,
     "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "Install the updates of the last cycle"),
    "openssl": ("OpenSSL 3.0 overflow in certificate checks", "CVE-2022-3602",
     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", "Update OpenSSL to 3.0.7 or later"),
    "git": ("Source code readable in a .git folder", None,
     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "Block the folder and change any secret that was in it"),
    "jquery": ("jQuery older than 3.5", "CVE-2020-11022",
     "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "Update jQuery to 3.5.0 or later"),
    "errors": ("Error pages that show the code", None,
     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "Turn debug mode off in production"),
    "ssh": ("Weak SSH ciphers allowed", None,
     "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N", "Allow strong ciphers only"),
    "tls": ("TLS 1.0 and 1.1 still on", None,
     "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", "Allow TLS 1.2 and later only"),
}

# asset, vulnerability, port, state, days since it was first seen, days it took to close, who works on it
FINDINGS = [
    ("orders-api", "log4j", "443", "in_progress", 3, None, "Application security"),
    ("finance", "log4j", "8443", "open", 12, None, ""),
    ("build-server", "log4j", "8080", "remediated", 20, 5, "Application security"),
    ("vpn-gateway", "panos", "443", "triaged", 2, None, "IT operations"),
    ("customers-db", "nopass", "5432", "remediated", 40, 1, "Platform"),
    ("test-box", "nopass", "5432", "open", 25, None, ""),
    ("vpn-gateway", "default", "443", "remediated", 33, 3, "IT operations"),
    ("build-server", "default", "8080", "open", 9, None, ""),
    ("files-1", "smb1", "445", "in_progress", 45, None, "IT operations"),
    ("test-box", "smb1", "445", "open", 60, None, ""),
    ("shop-web-1", "updates", "22", "in_progress", 11, None, "Platform"),
    ("shop-web-2", "updates", "22", "remediated", 15, 8, "Platform"),
    ("mail-relay", "updates", "22", "open", 21, None, "IT operations"),
    ("files-1", "updates", "445", "triaged", 38, None, "IT operations"),
    ("cluster-node-3", "updates", "22", "open", 6, None, "Platform"),
    ("build-server", "updates", "22", "accepted", 50, 10, "Platform"),
    ("customers-db", "updates", "22", "triaged", 27, None, "Platform"),
    ("shop-web-1", "openssl", "443", "remediated", 48, 12, "Platform"),
    ("shop-web-2", "openssl", "443", "in_progress", 34, None, "Platform"),
    ("staff-portal", "openssl", "443", "open", 8, None, ""),
    ("cluster-node-3", "openssl", "443", "open", 8, None, "Platform"),
    ("build-server", "git", "80", "open", 14, None, "Application security"),
    ("staff-portal", "git", "443", "remediated", 25, 2, "Application security"),
    ("staff-portal", "jquery", "443", "open", 70, None, "Application security"),
    ("shop-web-1", "jquery", "443", "accepted", 95, 20, "Application security"),
    ("finance", "jquery", "443", "open", 101, None, ""),
    ("orders-api", "errors", "443", "in_progress", 16, None, "Application security"),
    ("staff-portal", "errors", "443", "triaged", 16, None, "Application security"),
    ("test-box", "errors", "80", "open", 80, None, ""),
    ("mail-relay", "ssh", "22", "open", 52, None, "IT operations"),
    ("vpn-gateway", "ssh", "22", "open", 52, None, "IT operations"),
    ("cluster-node-3", "ssh", "22", "remediated", 60, 25, "Platform"),
    ("mail-relay", "tls", "25", "open", 120, None, "IT operations"),
    ("shop-web-2", "tls", "443", "remediated", 44, 6, "Platform"),
    ("finance", "tls", "443", "false_positive", 30, 1, "IT operations"),
    ("vpn-gateway", "tls", "443", "open", 88, None, "IT operations"),
]


def run():
    init_db()
    db = SessionLocal()
    if db.query(models.User).first():
        print("The database already has data, so nothing was added. Delete marsad.db to start again.")
        db.close()
        return

    for email, name, pw, role in USERS:
        db.add(models.User(email=email, full_name=name, role=role, hashed_password=hash_password(pw)))

    assets = {}
    for name, ip, kind, env, unit, matters, internet in ASSETS:
        assets[name] = models.Asset(name=name, ip_address=ip, hostname=name, asset_type=kind,
                                    environment=env, business_unit=unit, criticality=matters,
                                    internet_facing=internet, owner="IT operations")
    vulns = {}
    for key, (title, cve, vector, fix) in VULNS.items():
        score = base_score(vector)
        vulns[key] = models.Vulnerability(title=title, cve_id=cve, cvss_vector=vector, cvss_score=score,
                                          severity=severity_band(score), remediation=fix)
    db.add_all([*assets.values(), *vulns.values()])
    db.flush()

    now = dt.datetime.now(dt.timezone.utc)
    for asset_name, key, port, state, seen, took, owner in FINDINGS:
        asset, vuln = assets[asset_name], vulns[key]
        first_seen = now - dt.timedelta(days=seen)
        db.add(models.Finding(
            asset_id=asset.id, vulnerability_id=vuln.id, status=models.FindingStatus(state), port=port,
            risk_score=contextual_risk(vuln.cvss_score, asset.criticality, asset.internet_facing),
            first_seen=first_seen, last_seen=now, due_date=sla_due_date(vuln.severity, first_seen),
            resolved_at=None if took is None else first_seen + dt.timedelta(days=took), assigned_to=owner,
        ))

    db.commit()
    print(f"Seeded {len(assets)} assets, {len(vulns)} vulnerabilities, {len(FINDINGS)} findings, {len(USERS)} users.")
    print("Login: admin@marsad.local / MarsadAdmin1")
    db.close()


if __name__ == "__main__":
    run()
