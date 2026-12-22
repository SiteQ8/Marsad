# How Marsad is built

Three parts: the console, the API and the database.

```
Browser  ->  nginx  ->  FastAPI  ->  PostgreSQL
             console    /api         or SQLite
```

nginx serves the console and passes `/api` on to the API. The API keeps no session of its own: a signed token carries the person and the role, so several copies of it can run side by side. The database is PostgreSQL under Docker Compose, and an SQLite file when `DATABASE_URL` is not set.

## The backend

| File in `backend/app` | What it holds |
| --- | --- |
| `main.py` | The application and its routes |
| `config.py` | Settings from the environment, and the days each severity is given |
| `models.py` | User, Asset, Vulnerability, Finding, Comment, ScanImport |
| `schemas.py` | What the API accepts and returns |
| `auth.py` | Password hashes, tokens and the check of the role |
| `cvss.py` | The CVSS version 3.1 base score, with no packages |
| `scoring.py` | The score of a finding, its date, and whether it is late |
| `services.py` | Reading Nessus and CSV files, and finding what is already there |
| `account.py` | The command that adds an account or changes a password |
| `seed.py`, `sample.py` | The made-up company, in the database and on the project page |
| `routers/` | Accounts, assets and vulnerabilities, findings, the overview |

## Decisions behind it

**A finding is a vulnerability on an asset.** The vulnerability is stored and scored once. The finding is the piece of work: its state, its date, its owner and its score. That is what lets the next scan update a finding, and what lets one CVE be followed over every machine that has it.

**The score is about this place.** CVSS describes a flaw in general. Multiplying it by the weight of the asset, and by 1.25 when the asset faces the internet, puts a CVSS 7.5 on the server that takes the orders above a 9.8 on a test machine. The score stops at 100, so `RANK` in `services.py` puts equal scores in order by CVSS and then by age.

**Late is worked out, never stored.** A finding is late when its date has passed and it is still open, triaged or in progress. It is asked each time, so it is right without a nightly job.

## Security

- Passwords are stored as bcrypt hashes.
- Every change goes through `require_role`, on the server.
- The console takes `?api=` only on the machine it is opened on, so that a link cannot send a password to another server.
- The default secret and the three trial accounts are public. For anything but a trial set `MARSAD_SECRET_KEY` and start with `MARSAD_DEMO=0` on a new database, because an old one keeps the trial accounts.
