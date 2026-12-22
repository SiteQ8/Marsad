"""End-to-end API tests exercising auth, RBAC, workflow and scanner import."""
import datetime as dt
import os
import tempfile

import pytest
from fastapi.testclient import TestClient

# Isolated temp DB per test session.
_db_fd, _db_path = tempfile.mkstemp(suffix=".db")
os.environ["DATABASE_URL"] = f"sqlite:///{_db_path}"

from app.main import app  # noqa: E402
from app.database import init_db, SessionLocal  # noqa: E402
from app import models  # noqa: E402
from app.auth import hash_password  # noqa: E402

client = TestClient(app)


@pytest.fixture(scope="module", autouse=True)
def setup_users():
    init_db()
    db = SessionLocal()
    db.add_all([
        models.User(email="admin@t.local", full_name="Admin", role=models.Role.admin,
                    hashed_password=hash_password("password123")),
        models.User(email="analyst@t.local", full_name="Analyst", role=models.Role.analyst,
                    hashed_password=hash_password("password123")),
        models.User(email="viewer@t.local", full_name="Viewer", role=models.Role.viewer,
                    hashed_password=hash_password("password123")),
    ])
    db.commit(); db.close()
    yield
    os.close(_db_fd); os.unlink(_db_path)


def tok(email):
    r = client.post("/api/auth/login", data={"username": email, "password": "password123"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_health():
    assert client.get("/api/health").json()["status"] == "ok"


def test_login_bad_password():
    r = client.post("/api/auth/login", data={"username": "admin@t.local", "password": "wrong"})
    assert r.status_code == 401


def test_account_command_adds_and_changes():
    from app.account import save
    assert "added as analyst" in save("new@t.local", "first-password", "New", "analyst")
    assert "new password" in save("new@t.local", "second-password")
    login = lambda pw: client.post("/api/auth/login", data={"username": "new@t.local", "password": pw})
    assert login("first-password").status_code == 401
    assert login("second-password").json()["role"] == "analyst"
    with pytest.raises(ValueError):
        save("new@t.local", "short")


def test_viewer_cannot_create_asset():
    r = client.post("/api/assets", json={"name": "x"}, headers=tok("viewer@t.local"))
    assert r.status_code == 403


def test_analyst_can_create_asset_and_vuln_scores_cvss():
    h = tok("analyst@t.local")
    a = client.post("/api/assets", json={"name": "srv1", "ip_address": "10.0.0.1",
                                         "criticality": 4, "internet_facing": True}, headers=h)
    assert a.status_code == 201
    v = client.post("/api/vulnerabilities", json={
        "title": "Test RCE", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    }, headers=h)
    assert v.status_code == 201
    body = v.json()
    assert body["cvss_score"] == 9.8 and body["severity"] == "Critical"

    f = client.post("/api/findings", json={"asset_id": a.json()["id"],
                                           "vulnerability_id": body["id"]}, headers=h)
    assert f.status_code == 201
    # crit(4) * internet-facing on a 9.8 → capped at 100
    assert f.json()["risk_score"] == 100.0


def test_invalid_cvss_rejected():
    r = client.post("/api/vulnerabilities", json={"title": "bad", "cvss_vector": "AV:Z/x"},
                    headers=tok("analyst@t.local"))
    assert r.status_code == 422


def test_remediation_workflow_and_comment_trail():
    h = tok("analyst@t.local")
    a = client.post("/api/assets", json={"name": "wf-asset"}, headers=h).json()
    v = client.post("/api/vulnerabilities", json={"title": "WF vuln",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}, headers=h).json()
    f = client.post("/api/findings", json={"asset_id": a["id"], "vulnerability_id": v["id"]}, headers=h).json()

    r = client.patch(f"/api/findings/{f['id']}/status",
                     json={"status": "remediated", "assigned_to": "IT Ops"}, headers=h)
    assert r.status_code == 200 and r.json()["status"] == "remediated"

    detail = client.get(f"/api/findings/{f['id']}", headers=h).json()
    assert detail["resolved_at"] is not None
    # status change auto-logged a comment
    assert any("remediated" in c["body"] for c in detail["comments"])


def test_viewer_cannot_change_status():
    h = tok("analyst@t.local")
    a = client.post("/api/assets", json={"name": "ro-asset"}, headers=h).json()
    v = client.post("/api/vulnerabilities", json={"title": "RO vuln",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"}, headers=h).json()
    f = client.post("/api/findings", json={"asset_id": a["id"], "vulnerability_id": v["id"]}, headers=h).json()
    r = client.patch(f"/api/findings/{f['id']}/status", json={"status": "accepted"},
                     headers=tok("viewer@t.local"))
    assert r.status_code == 403


def test_csv_import_dedupes_on_reimport():
    h = tok("analyst@t.local")
    csv = (b"host,ip,cve,name,cvss_vector,port\n"
           b"web-x,192.0.2.9,CVE-2021-44228,Log4Shell,CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H,8080\n")
    r1 = client.post("/api/findings/import", files={"file": ("scan.csv", csv, "text/csv")}, headers=h)
    assert r1.status_code == 200 and r1.json()["findings_created"] == 1
    # same scan again → updated, not duplicated
    r2 = client.post("/api/findings/import", files={"file": ("scan.csv", csv, "text/csv")}, headers=h)
    assert r2.json()["findings_created"] == 0 and r2.json()["findings_updated"] == 1


def test_list_carries_the_names_a_table_needs():
    rows = client.get("/api/findings", headers=tok("viewer@t.local")).json()
    row = next(r for r in rows if r["title"] == "Log4Shell")
    assert row["severity"] == "Critical" and row["cvss_score"] == 10.0
    assert row["asset_name"] == "web-x" and row["cve_id"] == "CVE-2021-44228"
    assert row["overdue"] is False


def test_equal_scores_go_by_cvss_then_by_age():
    h = tok("analyst@t.local")
    asset = client.post("/api/assets", json={"name": "shop", "criticality": 4, "internet_facing": True}, headers=h).json()["id"]
    # each of these reaches 100 on this asset: CVSS 9.8, 7.5 and 10.0
    vulns = [client.post("/api/vulnerabilities", json={"title": f"Tie {i}", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/" + rest}, headers=h).json()["id"]
             for i, rest in enumerate(("S:U/C:H/I:H/A:H", "S:U/C:N/I:N/A:H", "S:C/C:H/I:H/A:H"))]
    seen = {}  # finding: (CVSS, days since it was first seen)
    with SessionLocal() as db:
        for vuln, days in ((0, 2), (1, 90), (0, 30), (2, 1), (2, 9), (0, 14)):
            f = client.post("/api/findings", json={"asset_id": asset, "vulnerability_id": vulns[vuln], "port": str(days)}, headers=h).json()
            assert f["risk_score"] == 100.0
            row = db.get(models.Finding, f["id"])
            row.first_seen -= dt.timedelta(days=days)
            seen[f["id"]] = (row.vulnerability.cvss_score, days)
        db.commit()
    rows = client.get(f"/api/findings?asset_id={asset}", headers=h).json()
    assert [seen[r["id"]] for r in rows] == [(10.0, 9), (10.0, 1), (9.8, 30), (9.8, 14), (9.8, 2), (7.5, 90)]

    # the overview starts with the same ones, and says since when each has been there
    waiting = [r for r in client.get("/api/findings", headers=h).json() if r["status"] in ("open", "triaged", "in_progress")]
    first = client.get("/api/dashboard", headers=h).json()["top_risks"]
    assert [(r["id"], r["first_seen"]) for r in first] == [(r["id"], r["first_seen"]) for r in waiting[:10]]


def test_nessus_import_keeps_the_scores():
    h = tok("analyst@t.local")
    xml = b"""<?xml version="1.0"?><NessusClientData_v2><Report name="r"><ReportHost name="web-9">
      <HostProperties><tag name="host-ip">192.0.2.77</tag></HostProperties>
      <ReportItem port="443" severity="4" pluginName="Has version 3">
        <cvss3_vector>CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H</cvss3_vector>
        <cvss_vector>CVSS2#AV:N/AC:L/Au:N/C:C/I:C/A:C</cvss_vector><cvss_base_score>10.0</cvss_base_score>
      </ReportItem>
      <ReportItem port="80" severity="3" pluginName="Has version 2 only">
        <cvss_vector>CVSS2#AV:N/AC:L/Au:N/C:P/I:P/A:P</cvss_vector><cvss_base_score>7.5</cvss_base_score>
      </ReportItem>
      <ReportItem port="0" severity="0" pluginName="Information"/>
    </ReportHost></Report></NessusClientData_v2>"""
    r = client.post("/api/findings/import", files={"file": ("scan.nessus", xml, "text/xml")}, headers=h)
    assert r.json() == {"source": "nessus", "findings_created": 2, "findings_updated": 0}
    rows = {f["title"]: f for f in client.get("/api/findings", headers=h).json()}
    assert (rows["Has version 3"]["cvss_score"], rows["Has version 3"]["risk_score"]) == (9.8, 98.0)
    assert (rows["Has version 2 only"]["cvss_score"], rows["Has version 2 only"]["severity"]) == (7.5, "High")


def test_dashboard_shape():
    d = client.get("/api/dashboard", headers=tok("viewer@t.local")).json()
    for key in ("totals", "by_severity", "by_status", "top_risks"):
        assert key in d
    assert d["totals"]["assets"] >= 1
