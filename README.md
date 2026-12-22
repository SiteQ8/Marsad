<!-- logo -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/about/logo-dark.svg">
    <img src="docs/about/logo.svg" height="84" alt="Marsad">
  </picture>
</p>
<!-- /logo -->

# Marsad

Marsad (مرصد is Arabic for an observatory) helps a team decide which vulnerability to fix first. It takes in what your scanner found, weighs each finding by the asset it is on, gives it a date to be fixed by, and shows what is late.

**[Open the console with a made-up company](https://siteq8.github.io/Marsad/)**

![The overview: open findings, what is late and what to fix first](docs/screenshots/overview.png)

It is a FastAPI service with a PostgreSQL database and a console in plain JavaScript.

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

![The findings, with their dates and states](docs/screenshots/findings.png)

## Settings

| Variable | Default | |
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

If you find a security problem in Marsad, write to Site@hotmail.com and please do not open a public issue.

<!-- about -->
## The author and the book

<a href="https://cyberingulf.3li.info/"><img src="docs/about/books-en.webp" width="360" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

Marsad is by [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait who leads security architecture at one of the largest financial institutions in the country and chairs cybersecurity risk committees in the financial sector in Kuwait and the Arabian Gulf.

Its information is used to update his textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). The time limits and the ranking are tested by practice. What proves wrong is corrected in the tool, and in the pages of the book on managing findings to closure. It adds:

- One vulnerability on two machines: why it scores 100 on the shop server and 52.5 on a test machine (chapter 5, Principles of Security Engineering and Risk)
- An exercise with a made-up company and 36 findings: what gets fixed this week (chapter 19, Security Operations, Threat Intelligence and Incident Response)
- How long a fix may take, from 7 days for a critical vulnerability to 180 for a low one (chapter 20, Offensive Security and Assurance)
- The life of a finding from the day it is seen to the day it is closed, and who may accept the risk (chapter 20, Offensive Security and Assurance)

The [About page](https://siteq8.github.io/Marsad/about/) shows where each of these lands in the book.

<br clear="both">

<div dir="rtl">

## عن الأداة والكتاب

<a href="https://gulfcyber.3li.info/"><img src="docs/about/books-ar.webp" width="360" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

مرصد أداة لفريق إدارة الثغرات في المؤسسة، تأخذ نتائج الفحص وترتبها بحسب أهمية الجهاز الذي وجدت عليه، وتحدد لكل ثغرة موعدا لإصلاحها وتظهر ما تأخر منها.

الأداة من إعداد [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات يقود هندسة الأمن في إحدى كبرى المؤسسات المالية في الكويت، ويرأس لجانا لمخاطر الأمن السيبراني في القطاع المالي في الكويت والخليج العربي.

تستخدم معلومات الأداة في تحديث كتابه [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/).

مهل الإصلاح وطريقة حساب الأولوية تختبرهما التجربة، فما لا يناسب الواقع منهما يعدل في الأداة وفي قسم إدارة الثغرات والتحديثات في الكتاب.

- ثغرة واحدة على جهازين: لماذا تأخذ 100 على خادم المتجر و52.5 على جهاز التجارب (الفصل 3، إدارة المخاطر)
- مهل الإصلاح بحسب الخطورة، من 7 أيام للثغرة الحرجة إلى 180 يوما للمنخفضة (الفصل 8، أمن الأنظمة ونقاط النهاية)
- مراحل الثغرة من يوم اكتشافها إلى يوم إغلاقها، ومن يحق له قبول خطرها (الفصل 8، أمن الأنظمة ونقاط النهاية)
- تمرين على شركة متخيلة فيها 36 نتيجة: ما الذي يصلح هذا الأسبوع (الفصل 8، أمن الأنظمة ونقاط النهاية)

في [صفحة عن الأداة](https://siteq8.github.io/Marsad/about/ar/) موضع كل إضافة من فصول الكتاب.

<br clear="both">

</div>
<!-- /about -->

## License

MIT, see [LICENSE](LICENSE).
