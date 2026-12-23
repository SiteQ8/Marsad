# <img src="docs/about/mark.svg" width="36" height="36" alt="" align="center"> Marsad

<!-- film -->
![Ten seconds of Marsad: the findings of a made-up company in order, the late ones marked in red. The first is fixed and the next one moves up](docs/about/flow.gif)

Which vulnerability to fix first, by when, and what is already late.

**[Open it](https://siteq8.github.io/Marsad/)** | [How it works](https://siteq8.github.io/Marsad/about/) | [بالعربية](#بالعربية)
<!-- /film -->

Marsad takes in what your scanner found, weighs each finding by the machine it is on and gives it a date to be fixed by. The film shows the sample it comes with, a made-up company with twelve machines, and what is late is marked in red. It is a FastAPI service with a PostgreSQL database and a console in plain JavaScript. The name is Arabic for an observatory (مرصد).

## Run it

```bash
git clone https://github.com/SiteQ8/Marsad.git
cd Marsad
docker compose up --build
```

The console is then on http://localhost:8080 and the API, with its own documentation, on http://localhost:8000/docs. The first start fills the empty database with the made-up company and three accounts, for a trial on your own machine only:

| Email | Password | Role |
| --- | --- | --- |
| `admin@marsad.local` | `MarsadAdmin1` | admin |
| `analyst@marsad.local` | `MarsadAnalyst1` | analyst |
| `viewer@marsad.local` | `MarsadViewer1` | viewer |

### With your own data

Start with an empty database and a secret of your own, then create the first account:

```bash
export MARSAD_DEMO=0
export MARSAD_SECRET_KEY="$(openssl rand -hex 32)"
docker compose up --build -d
docker compose exec api python -m app.account you@example.com --name "Your Name" --role admin
```

If you tried the made-up company first, run `docker compose down -v` before this. It removes the database of the trial with its three accounts, whose passwords are on this page.

The same command gives an existing account a new password. Put a proxy with TLS in front of the console before anyone else uses it.

### The API alone

```bash
cd backend
pip install -r requirements-dev.txt
python -m app.seed
uvicorn app.main:app --reload
```

It keeps its data in `marsad.db`, an SQLite file. To use the console with it, serve `frontend/` on the same machine and open it with `?api=http://localhost:8000`.

## What it does

**Reads scans.** A Nessus export (`.nessus`) or a CSV file. A finding is one vulnerability on one asset and port. When the next scan has it again it is updated and not added twice, and when it was fixed and came back it is opened again.

**Ranks them.** The score is the CVSS out of 100, multiplied by how much the asset matters (1.6, 1.3, 1.0 or 0.7), and by 1.25 when the asset faces the internet. It stops at 100. A CVSS 7.5 on a critical server that faces the internet scores 100, and the same flaw on a test machine scores 52.5. Many findings reach 100 on the assets that matter most, so equal scores go by CVSS, then by age, the oldest first. The CVSS itself is worked out from the version 3.1 vector.

**Sets a date.** Seven days for a critical finding, 30 for high, 90 for medium and 180 for low, counted from the day it was first seen. The table is in `backend/app/config.py`.

**Follows the work.** Open, triaged, in progress, then fixed, accepted or not real. Each change is written down with the name of the person who made it.

**Separates roles.** A viewer reads. An analyst imports scans and changes findings, assets and vulnerabilities. An admin also manages accounts and deletes assets. The API checks the role on every change.

## Settings

| Variable | Default | What it does |
| --- | --- | --- |
| `DATABASE_URL` | `sqlite:///./marsad.db` | Set by Docker Compose to PostgreSQL |
| `MARSAD_SECRET_KEY` | a known value | Signs the sessions. Set your own, because anyone who knows it can sign in as anyone |
| `MARSAD_TOKEN_TTL_MIN` | `480` | Minutes before a session ends |
| `MARSAD_CORS` | `*` | The addresses a console may call the API from |
| `MARSAD_DEMO` | `1` | `0` leaves an empty database empty, without the made-up company and its accounts |

## Limits

- It does not scan. It reads the file your scanner writes, and only when somebody imports it.
- It does not know which vulnerabilities are being used in attacks, so neither the score nor the order takes that into account.
- Findings that carry only a version 2 vector keep the score Nessus gave them.
- A CSV row with no CVSS vector keeps its severity and its date, but its score is 0, so it comes last.
- An asset that a scan adds counts as medium and not facing the internet, and its findings are ranked by that. You set how much it really matters through the API, because the console has no form for it yet.
- Accounts are added through the API or the command line. The console has no page for them yet.
- There is no single sign-on and no link to a ticketing system.

## Tests

```bash
cd backend
pytest -q
```

They cover the CVSS engine against published scores, the ranking and its order, the dates, the roles, the life of a finding and both kinds of import, and they run on every push.

## Files

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) describes how it is built and [docs/API.md](docs/API.md) lists the API.

The folder `docs/` is also the project page. It shows the console of `frontend/`: after a change there, copy `frontend/assets` over `docs/assets`. The made-up company comes from the backend, with `python -m app.sample > ../docs/assets/demo-data.js`.

## Reporting a problem

If you find a security problem in Marsad, write to site@hotmail.com and please do not open a public issue.

<!-- about -->
## In my textbook

<a href="https://cyberingulf.3li.info/"><img src="docs/about/books-en.webp" width="280" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

The chapter on risk in my textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/), puts one flaw on two machines and gets two scores. The chapter on security operations has an exercise with this company: what gets fixed this week?

Marsad is the work of [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait. [My other tools](https://github.3li.info/)

<br clear="both">

<div dir="rtl">

## بالعربية

<!-- film-ar -->
أي ثغرة تصلح أولا، ومتى ينتهي وقتها، وأيها تأخر بالفعل.

**[افتحها](https://siteq8.github.io/Marsad/)** | [شرحها](https://siteq8.github.io/Marsad/about/ar/)
<!-- /film-ar -->

<a href="https://gulfcyber.3li.info/"><img src="docs/about/books-ar.webp" width="280" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

في فصل إدارة المخاطر من كتابي [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/) ثغرة واحدة على جهازين ودرجتان مختلفتان، وفي فصل أمن الأنظمة ونقاط النهاية مهل الإصلاح وتمرين على هذه الشركة: ما الذي يصلح هذا الأسبوع؟

مرصد من عمل [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات في الكويت، و[هذه بقية أدواتي](https://github.3li.info/ar/).

<br clear="both">

</div>
<!-- /about -->

## License

MIT, see [LICENSE](LICENSE).
