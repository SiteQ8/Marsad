# The API

Everything is under `/api` and answers in JSON. A running server documents itself at `/docs`.

## Signing in

`POST /api/auth/login` takes a form with `username` and `password`, and answers with a token:

```json
{ "access_token": "eyJ...", "token_type": "bearer", "role": "analyst", "full_name": "Security Analyst" }
```

Send it with every other request as `Authorization: Bearer <token>`. `GET /api/auth/me` returns the account it belongs to.

| Role | What it may do |
| --- | --- |
| `viewer` | Read everything |
| `analyst` | Also import scans, and change findings, assets and vulnerabilities |
| `admin` | Also manage accounts and delete assets |

A request the role does not allow is answered with `403`.

## Accounts, for an admin

| Request | What it does |
| --- | --- |
| `GET /api/users` | Lists the accounts |
| `POST /api/users` | Adds one: `email`, `full_name`, `password`, `role` |

## Assets

| Request | Who | What it does |
| --- | --- | --- |
| `GET /api/assets?q=` | anyone | Lists or searches |
| `POST /api/assets` | analyst | Adds one |
| `PUT /api/assets/{id}` | analyst | Changes one |
| `DELETE /api/assets/{id}` | admin | Removes one, with its findings |

```json
{ "name": "shop-web-1", "ip_address": "203.0.113.10", "asset_type": "Server",
  "environment": "production", "business_unit": "Online shop",
  "criticality": 4, "internet_facing": true }
```

`criticality` goes from 1, matters little, to 4, matters most.

## Vulnerabilities

`GET /api/vulnerabilities?q=` lists or searches them, highest CVSS first. `POST /api/vulnerabilities` adds one. A `cvss_vector` is checked and scored by the server, and a wrong one is answered with `422`.

```json
{ "title": "Log4Shell in Apache Log4j", "cve_id": "CVE-2021-44228",
  "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H" }
```

## Findings

| Request | Who | What it does |
| --- | --- | --- |
| `GET /api/findings` | anyone | Lists them. Narrow it with `status`, `severity`, `asset_id` and `overdue`, and order it with `sort`: `risk`, `due` or `first_seen`. `risk` puts the highest score first, equal scores by CVSS, and then the oldest first. The other two fall back on it |
| `GET /api/findings/{id}` | anyone | One finding with its asset, vulnerability and comments |
| `POST /api/findings` | analyst | Adds one: `asset_id`, `vulnerability_id`, and optionally `port`, `detail`, `assigned_to` |
| `PATCH /api/findings/{id}/status` | analyst | Changes the state, and optionally `assigned_to`. The change is written down as a comment |
| `POST /api/findings/{id}/comments` | analyst | Adds a comment: `body` |

The states are `open`, `triaged`, `in_progress`, `remediated`, `accepted` and `false_positive`.

## Importing a scan

`POST /api/findings/import`, for an analyst, takes a form with the scan in `file` and tells Nessus from CSV by itself.

```json
{ "source": "nessus", "findings_created": 42, "findings_updated": 8 }
```

The columns of a CSV file can be in any order and any case: `host` or `hostname`, `ip`, `cve`, `name` or `title`, `cvss_vector`, `port`, `severity`, `description`, `remediation`. A row with no `cvss_vector` keeps its severity, and its score is 0.

A host that is new here is added as an asset with `criticality` 2 that does not face the internet. Change it with `PUT /api/assets/{id}`.

## The overview

`GET /api/dashboard` returns the totals, the open findings by severity, all findings by state, and the first ten that are still open, in the order of `risk`.

## Health

`GET /api/health` answers without a sign-in: `{ "status": "ok", "app": "Marsad", "version": "1.0.0" }`.
