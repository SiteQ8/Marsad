// A made-up company for the project page. Written by backend/app/sample.py, so do not edit the lists by hand.
// It answers like the API, and what a visitor changes is gone when the page closes.
const SAMPLE = {
  days: {"Critical": 7, "High": 30, "Medium": 90, "Low": 180, "Info": 365},
  assets: [
    {"name": "shop-web-1", "ip_address": "203.0.113.10", "asset_type": "Server", "environment": "production", "business_unit": "Online shop", "criticality": 4, "internet_facing": true},
    {"name": "shop-web-2", "ip_address": "203.0.113.11", "asset_type": "Server", "environment": "production", "business_unit": "Online shop", "criticality": 4, "internet_facing": true},
    {"name": "orders-api", "ip_address": "203.0.113.20", "asset_type": "Application", "environment": "production", "business_unit": "Online shop", "criticality": 4, "internet_facing": true},
    {"name": "customers-db", "ip_address": "10.0.5.10", "asset_type": "Database", "environment": "production", "business_unit": "Platform", "criticality": 4, "internet_facing": false},
    {"name": "finance", "ip_address": "10.0.5.30", "asset_type": "Application", "environment": "production", "business_unit": "Finance", "criticality": 4, "internet_facing": false},
    {"name": "mail-relay", "ip_address": "10.0.6.5", "asset_type": "Server", "environment": "production", "business_unit": "IT", "criticality": 3, "internet_facing": true},
    {"name": "vpn-gateway", "ip_address": "203.0.113.40", "asset_type": "Network device", "environment": "production", "business_unit": "IT", "criticality": 3, "internet_facing": true},
    {"name": "staff-portal", "ip_address": "203.0.113.60", "asset_type": "Application", "environment": "production", "business_unit": "HR", "criticality": 3, "internet_facing": true},
    {"name": "files-1", "ip_address": "10.0.7.20", "asset_type": "Server", "environment": "production", "business_unit": "Offices", "criticality": 3, "internet_facing": false},
    {"name": "cluster-node-3", "ip_address": "10.0.8.33", "asset_type": "Server", "environment": "production", "business_unit": "Platform", "criticality": 3, "internet_facing": false},
    {"name": "build-server", "ip_address": "10.0.9.12", "asset_type": "Server", "environment": "staging", "business_unit": "Development", "criticality": 2, "internet_facing": false},
    {"name": "test-box", "ip_address": "10.0.9.50", "asset_type": "Server", "environment": "development", "business_unit": "Development", "criticality": 1, "internet_facing": false},
  ],
  vulnerabilities: [
    {"title": "Log4Shell in Apache Log4j", "cve_id": "CVE-2021-44228", "cvss_score": 10.0, "severity": "Critical"},
    {"title": "Command injection in PAN-OS GlobalProtect", "cve_id": "CVE-2024-3400", "cvss_score": 10.0, "severity": "Critical"},
    {"title": "Database that asks for no password", "cve_id": null, "cvss_score": 9.8, "severity": "Critical"},
    {"title": "Default administrator password", "cve_id": null, "cvss_score": 9.8, "severity": "Critical"},
    {"title": "SMBv1 still on", "cve_id": "CVE-2017-0144", "cvss_score": 8.1, "severity": "High"},
    {"title": "Operating system updates missing", "cve_id": null, "cvss_score": 7.8, "severity": "High"},
    {"title": "OpenSSL 3.0 overflow in certificate checks", "cve_id": "CVE-2022-3602", "cvss_score": 7.5, "severity": "High"},
    {"title": "Source code readable in a .git folder", "cve_id": null, "cvss_score": 7.5, "severity": "High"},
    {"title": "jQuery older than 3.5", "cve_id": "CVE-2020-11022", "cvss_score": 6.1, "severity": "Medium"},
    {"title": "Error pages that show the code", "cve_id": null, "cvss_score": 5.3, "severity": "Medium"},
    {"title": "Weak SSH ciphers allowed", "cve_id": null, "cvss_score": 4.8, "severity": "Medium"},
    {"title": "TLS 1.0 and 1.1 still on", "cve_id": null, "cvss_score": 3.7, "severity": "Low"},
  ],
  findings: [
    {"id": 1, "asset": 2, "vulnerability": 0, "status": "in_progress", "risk_score": 100.0, "assigned_to": "Application security", "seen": 3, "closed": null},
    {"id": 2, "asset": 4, "vulnerability": 0, "status": "open", "risk_score": 100.0, "assigned_to": "", "seen": 12, "closed": null},
    {"id": 3, "asset": 10, "vulnerability": 0, "status": "remediated", "risk_score": 100.0, "assigned_to": "Application security", "seen": 20, "closed": 15},
    {"id": 4, "asset": 6, "vulnerability": 1, "status": "triaged", "risk_score": 100.0, "assigned_to": "IT operations", "seen": 2, "closed": null},
    {"id": 5, "asset": 3, "vulnerability": 2, "status": "remediated", "risk_score": 100.0, "assigned_to": "Platform", "seen": 40, "closed": 39},
    {"id": 6, "asset": 11, "vulnerability": 2, "status": "open", "risk_score": 68.6, "assigned_to": "", "seen": 25, "closed": null},
    {"id": 7, "asset": 6, "vulnerability": 3, "status": "remediated", "risk_score": 100.0, "assigned_to": "IT operations", "seen": 33, "closed": 30},
    {"id": 8, "asset": 10, "vulnerability": 3, "status": "open", "risk_score": 98.0, "assigned_to": "", "seen": 9, "closed": null},
    {"id": 9, "asset": 8, "vulnerability": 4, "status": "in_progress", "risk_score": 100.0, "assigned_to": "IT operations", "seen": 45, "closed": null},
    {"id": 10, "asset": 11, "vulnerability": 4, "status": "open", "risk_score": 56.7, "assigned_to": "", "seen": 60, "closed": null},
    {"id": 11, "asset": 0, "vulnerability": 5, "status": "in_progress", "risk_score": 100.0, "assigned_to": "Platform", "seen": 11, "closed": null},
    {"id": 12, "asset": 1, "vulnerability": 5, "status": "remediated", "risk_score": 100.0, "assigned_to": "Platform", "seen": 15, "closed": 7},
    {"id": 13, "asset": 5, "vulnerability": 5, "status": "open", "risk_score": 100.0, "assigned_to": "IT operations", "seen": 21, "closed": null},
    {"id": 14, "asset": 8, "vulnerability": 5, "status": "triaged", "risk_score": 100.0, "assigned_to": "IT operations", "seen": 38, "closed": null},
    {"id": 15, "asset": 9, "vulnerability": 5, "status": "open", "risk_score": 100.0, "assigned_to": "Platform", "seen": 6, "closed": null},
    {"id": 16, "asset": 10, "vulnerability": 5, "status": "accepted", "risk_score": 78.0, "assigned_to": "Platform", "seen": 50, "closed": 40},
    {"id": 17, "asset": 3, "vulnerability": 5, "status": "triaged", "risk_score": 100.0, "assigned_to": "Platform", "seen": 27, "closed": null},
    {"id": 18, "asset": 0, "vulnerability": 6, "status": "remediated", "risk_score": 100.0, "assigned_to": "Platform", "seen": 48, "closed": 36},
    {"id": 19, "asset": 1, "vulnerability": 6, "status": "in_progress", "risk_score": 100.0, "assigned_to": "Platform", "seen": 34, "closed": null},
    {"id": 20, "asset": 7, "vulnerability": 6, "status": "open", "risk_score": 100.0, "assigned_to": "", "seen": 8, "closed": null},
    {"id": 21, "asset": 9, "vulnerability": 6, "status": "open", "risk_score": 97.5, "assigned_to": "Platform", "seen": 8, "closed": null},
    {"id": 22, "asset": 10, "vulnerability": 7, "status": "open", "risk_score": 75.0, "assigned_to": "Application security", "seen": 14, "closed": null},
    {"id": 23, "asset": 7, "vulnerability": 7, "status": "remediated", "risk_score": 100.0, "assigned_to": "Application security", "seen": 25, "closed": 23},
    {"id": 24, "asset": 7, "vulnerability": 8, "status": "open", "risk_score": 99.1, "assigned_to": "Application security", "seen": 70, "closed": null},
    {"id": 25, "asset": 0, "vulnerability": 8, "status": "accepted", "risk_score": 100.0, "assigned_to": "Application security", "seen": 95, "closed": 75},
    {"id": 26, "asset": 4, "vulnerability": 8, "status": "open", "risk_score": 97.6, "assigned_to": "", "seen": 101, "closed": null},
    {"id": 27, "asset": 2, "vulnerability": 9, "status": "in_progress", "risk_score": 100.0, "assigned_to": "Application security", "seen": 16, "closed": null},
    {"id": 28, "asset": 7, "vulnerability": 9, "status": "triaged", "risk_score": 86.1, "assigned_to": "Application security", "seen": 16, "closed": null},
    {"id": 29, "asset": 11, "vulnerability": 9, "status": "open", "risk_score": 37.1, "assigned_to": "", "seen": 80, "closed": null},
    {"id": 30, "asset": 5, "vulnerability": 10, "status": "open", "risk_score": 78.0, "assigned_to": "IT operations", "seen": 52, "closed": null},
    {"id": 31, "asset": 6, "vulnerability": 10, "status": "open", "risk_score": 78.0, "assigned_to": "IT operations", "seen": 52, "closed": null},
    {"id": 32, "asset": 9, "vulnerability": 10, "status": "remediated", "risk_score": 62.4, "assigned_to": "Platform", "seen": 60, "closed": 35},
    {"id": 33, "asset": 5, "vulnerability": 11, "status": "open", "risk_score": 60.1, "assigned_to": "IT operations", "seen": 120, "closed": null},
    {"id": 34, "asset": 1, "vulnerability": 11, "status": "remediated", "risk_score": 74.0, "assigned_to": "Platform", "seen": 44, "closed": 38},
    {"id": 35, "asset": 4, "vulnerability": 11, "status": "false_positive", "risk_score": 59.2, "assigned_to": "IT operations", "seen": 30, "closed": 29},
    {"id": 36, "asset": 6, "vulnerability": 11, "status": "open", "risk_score": 60.1, "assigned_to": "IT operations", "seen": 88, "closed": null},
  ],
};

window.DEMO = (function () {
  const DAY = 864e5, now = Date.now();
  const WAITING = ['open', 'triaged', 'in_progress'];
  const findings = SAMPLE.findings.map((f) => {
    const a = SAMPLE.assets[f.asset], v = SAMPLE.vulnerabilities[f.vulnerability];
    return { id: f.id, title: v.title, cve_id: v.cve_id, severity: v.severity, cvss_score: v.cvss_score, asset_name: a.name, status: f.status, risk_score: f.risk_score,
      assigned_to: f.assigned_to, first: now - f.seen * DAY, due: now + (SAMPLE.days[v.severity] - f.seen) * DAY, closed: f.closed === null ? null : now - f.closed * DAY };
  });
  const isLate = (f) => WAITING.includes(f.status) && f.due < now;
  const order = (a, b) => b.risk_score - a.risk_score || b.cvss_score - a.cvss_score || a.first - b.first || a.id - b.id;
  const row = (f) => ({ ...f, first_seen: new Date(f.first).toISOString(), due_date: new Date(f.due).toISOString(), overdue: isLate(f) });

  return {
    assets: () => SAMPLE.assets.slice().sort((a, b) => b.criticality - a.criticality || a.name.localeCompare(b.name)),
    findings: () => findings.slice().sort(order).map(row),
    setStatus(id, status) {
      const f = findings.find((x) => x.id === id);
      f.status = status;
      f.closed = WAITING.includes(status) ? null : now;
    },
    overview() {
      const open = findings.filter((f) => WAITING.includes(f.status)).sort(order), closed = findings.filter((f) => f.closed !== null);
      const by = { Critical: 0, High: 0, Medium: 0, Low: 0, Info: 0 };
      open.forEach((f) => { by[f.severity] += 1; });
      return {
        totals: { assets: SAMPLE.assets.length, open_findings: open.length, overdue: open.filter(isLate).length,
          mttr_days: closed.length ? Math.round(closed.reduce((sum, f) => sum + (f.closed - f.first) / DAY, 0) / closed.length * 10) / 10 : null },
        by_severity: by,
        top_risks: open.slice(0, 10).map((f) => ({ risk_score: f.risk_score, title: f.title, cve: f.cve_id, severity: f.severity, cvss_score: f.cvss_score, asset: f.asset_name, first_seen: new Date(f.first).toISOString(), status: f.status, overdue: isLate(f) })),
      };
    },
  };
})();
