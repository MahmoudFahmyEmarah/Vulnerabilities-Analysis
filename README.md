# Security Posture Dashboard

One place to track three security checks for the platform's servers, with AI help to fix them:

- **Vulnerabilities** — open Qualys findings, SLA status, split into OS issues and application issues
- **MBSS** — failed Minimum Baseline Security Standard controls
- **CS Controls** — cybersecurity control gaps per server: obsolete OS, vulnerability scan, EDR, antivirus, SIEM,
  Attivo and the Qualys agent
- **Application view** — one application server by server: what is open on each server in all three checks,
  similar findings grouped by the fix that closes them, with the schedule and the email one click away
- **Trends** — what changed since last week (new, fixed, still open, not rescanned) and the weekly trend
- **Fix Schedule** — a per-application plan in 2 to 4 waves: development first, production only outside Saudi
  working hours
- **AI recommendations** — step-by-step fixes from a self-hosted model, stored and reused, downloadable as an
  Ansible playbook
- **Run on servers** — sign in over SSH for the browser session and run one command on one or many servers
- **Email report** — email the numbers and main findings of one platform, several applications or all of them,
  with the Excel export attached
- **Sign-in** — admins see every page; platform owners see every page except Settings and Users
- **Excel export** — *Export to Excel* on the Overview page: one workbook for the sidebar scope with a summary and
  charts, one row per application, and every open finding, failed MBSS check and server with a CS gap

## Run it locally

Step by step for another machine or CML, and every setting in one place: [DEPLOYMENT.md](DEPLOYMENT.md).

```bash
python -m venv .venv
.venv/Scripts/python.exe -m pip install -r requirements.txt
.venv/Scripts/python.exe -m tools.auth add <name> --role admin   # the first account; asks for its password
.venv/Scripts/python.exe -m streamlit run app.py
```

Python 3.11 or newer is required (pandas 3). On Linux or macOS use `.venv/bin/python`.

Put the three Excel reports in `latest_Data/` (or upload them on the Settings page). The newest file of each
kind is used. The first read of a new file takes about half a minute; after that it is cached in `.cache/`.

Uploading on the Settings page checks each file before the pages see it: it shows the report type, the date
found in the file and which week the file will join, refuses files that are not one of the three reports, and
lets you change the week before saving. *Report weeks* on the same page moves a file that is already there to
another week. Those choices are kept in `latest_Data/report_dates.json` with each file's size, so they travel
with a copy of the folder and are dropped when a different file of the same name replaces one.

Keep last week's files next to this week's: the **Trends** page compares two weeks and plots every week present.
A file's week comes from its data (latest *Last Scan Date Time* or *Evaluation Date*), not from when it was
copied; the CS report has no date column, so it uses the date the workbook was saved (correct it under
*Report weeks* on the Settings page when it was saved days after the scans). Files dated within three
days of each other form one weekly set, and a second file of the same kind starts the next set, so two weekly
reports are never merged whichever weekday their scans ended on. Because the reports only
list open findings, a finding that disappears counts as *Fixed* only if its server is still in this week's
reports; otherwise it is *Not rescanned*. The rules live in `tools/history.py`.

## Connect the model

Admins list the model endpoints on the **Settings** page (*Model endpoints*): add, edit, reorder, switch off or
delete them, and test the selected ones with a tiny prompt that carries no project data. They are tried in
order: when one does not answer (time-out, connection error, 429 or 5xx) the next one does. Two styles:

- **OpenAI-compatible**: `POST …/v1/chat/completions` (GPT-OSS, Gemma, MiniMax, Qwen on vLLM). No `model`
  field is sent unless you give one, because internal gateways pick the model per deployment.
- **Command A / TGI**: `POST …/command/chat`.

No API key is needed unless an endpoint asks for one; a key can be saved with the endpoint or, better, read from
a variable such as `LITELLM_API_KEY` in `.env` or the environment (*API key from variable*). LiteLLM routes by
model name, so its endpoints set *Model name to send*. Internal hosts are called without the inherited
HTTP(S) proxy (switch it on per endpoint if needed); for internal TLS certificates give a CA bundle file, or as
a temporary workaround switch the certificate check off for that endpoint. Each endpoint can have its own
answer budget (*Max tokens*); otherwise `llm.max_tokens` (8000) applies, and a cut-off answer is retried once
with twice the budget. The list is saved in `reference/llm_endpoints.json`, which is git-ignored (it holds
internal host names) and travels with the CML zip.

`LLM_BASE_URL` (in `.env` or the environment) still works: it is tried after the listed endpoints, and its model
name is read from the endpoint when `LLM_MODEL` is blank.

Without an endpoint everything except the AI buttons works, and the Fix Schedule shows its rule-based draft.

## Host it as a CML Application

No Dockerfile is needed; CML runs the app in one of its ML Runtimes.

1. Create a CML project from this repository (or upload the folder). Use a **Python 3.11+** runtime.
2. Open a session and install the libraries once into the project's own environment: `python -m venv .venv`, then `.venv/bin/pip install -r requirements.txt` (`cml_app.py` uses `.venv` when it exists, and the CML runtime's own packages stay untouched)
3. Copy the report files into `latest_Data/` in the project (or upload them later on the Settings page).
4. **Applications → New Application**
   - Script: `cml_app.py`
   - Model endpoints: add them on the Settings page after the first sign-in (or set `LLM_BASE_URL`)
   - Resource profile: 2 vCPU / 8 GB is enough for the current report sizes
5. Start it and open the application link.

Check before going live:

- **Access.** Everyone signs in (see *Sign-in and roles*); create the first admin in a session terminal with
  `python -m tools.auth add <name> --role admin`. The app shows server names and IPs, so keep the application
  restricted to authenticated CML users as well.
- **Network.** The application pod must reach the model endpoint and, for step 2, PyPI or your package mirror.
  *Run on servers* also needs SSH (port 22) from the pod to the servers, and *Email report* needs the SMTP relay.
  Without them those two pages still load; the playbook and `.eml` downloads work everywhere.
- **Uploads.** If uploading a report on the Settings page fails with a 403 behind the CML proxy, add the
  environment variables `STREAMLIT_SERVER_ENABLE_XSRF_PROTECTION=false` and `STREAMLIT_SERVER_ENABLE_CORS=false`
  to the application, or copy the files into `latest_Data/` instead.
- **Shared state.** The knowledge base (`memory/store/knowledge_base.sqlite`), the environment mapping and the
  cache live in the project folder, so all users of the application share them. SQLite is fine for a small
  team; it is not built for heavy concurrent writes. On CML the project folder is often network storage,
  where SQLite's file locking is unreliable: keep a copy of `memory/store/` if the stored recommendations matter.

`cml_app.py` listens on `127.0.0.1:$CDSW_APP_PORT`, which is what CML expects.

## Things to configure

| What | Where |
|---|---|
| Data folder, team name, SLA days, model options | `config.yaml` |
| Working days and hours, production windows, holiday freeze, soak time, canary size, waves | `guardrails/policies.yaml` |
| Run on servers: session length, time-outs, servers per run, known_hosts | `guardrails/policies.yaml` → `remote_run` |
| Email relay (`SMTP_*`), subject, allowed recipient domains | `.env` / environment, `config.yaml` → `email` |
| Which servers are production or development | Settings page → *Environment mapping* (saved to `reference/environment_overrides.csv`) |
| AI Platforms Inventory file and platform names | `config.yaml` → `app.ai_inventory`, `app.ai_inventory_names` |
| OS / application rules | `tools/classifier.py`, checked by `evals/golden_set.jsonl`; your own rules under `config.yaml` → `classification.custom_rules`; single titles on Settings → *OS / application classification* |
| Prompts | `prompts/` (log changes in `prompts/CHANGELOG.md`) |

How the environment of a server is decided, strongest first: the override file, the AI Platforms Inventory,
the application name in the latest reports (Prod / DR / NonProd / Dev ...), then the team server list
(`MS_All_servers.xlsx`). If nothing is known, the server is treated as **production**.

### Company logo and the sign-in page

The sign-in page shows the company logo over the sign-in form, beside an animated picture of what the dashboard
does: servers are scanned, their findings turn from red to amber to green, and the shield closes. After sign-in
the logo sits at the top of the sidebar on every page.

The logo is a file you add, because the app never redraws it: put the official one at **`assets/stc_logo.svg`**
(or `.png`, `.jpg`, `.webp`), or name another file under `app.logo` in `config.yaml`. Use the version made for a
light background. Until a file is there, both places show the company name (`app.company`) as text. Details:
`assets/README.md`.

The animation is one small picture moved by CSS only: no script, nothing loaded from the internet (it works on an
airgapped CML), nothing from the reports in it, and it stands still for people whose system asks for reduced
motion. It lives in `ui/brand.py`.

### Who fixes a finding: OS team or application team

Each finding title is given an owner and a confidence:

1. A label set on the Settings page (by a person, or by the model as a second opinion) wins.
2. Otherwise the title rules decide: your `classification.custom_rules` first, then the built-in rules.
3. The scan result checks the rule and places titles no rule matches: a table of OS packages means the package
   manager fixes it (OS team), a Windows update points to the OS team, a file under an application folder to the
   application team.

Confidence is **High** for a person's label, a custom rule, a vendor OS advisory, or a rule the scan result
confirms; **Medium** for a rule with nothing to confirm it, or a model label; **Low** when no rule matches and the
scan result gives no hint, or when the scan result contradicts the rule. Low-confidence titles are listed on the
Settings page to label by hand or to send to the model. For titles that return every month, add a custom rule.

### What counts as a CS control gap

A server has a gap when the CS Controls report says one of these, and only then (`CS_GAP_VALUES` in
`tools/data_loader.py`):

| Report column | A gap when it says | Name in the app |
|---|---|---|
| Obsolete OS | Yes | Supported OS |
| VM Integration | Not Reachable, Scanned without Authentication | Vulnerability scan |
| EDR Server | Not Implemented | EDR |
| Antivirus | Not Implemented | Antivirus |
| SIEM | Not Implemented | SIEM |
| Attivo | Not Implemented | Attivo |
| Qualys Agent | Not Implemented, or a blank cell | Qualys agent |

Wording is compared without regard to case, and "Not Rechable" (as the report spells it) counts as Not Reachable.
Everything else is shown with its own state and is not counted: *Implemented*, *Exception* ("Open with
Exception"), *Not supported* ("Not supported and No Alternative Control Implemented"), *Not in scope* ("Not
Applicable", "Out of Scope") and *Unknown* for wording the app has not seen, which the CS Controls page lists.
A gap whose score is between 0 and 1 is shown as *Partial* and still counts.

- **PAM-NIAM-ISE** and its score are shown in every table but are not a gap. To count a control again, add it to
  `CS_CONTROLS` and `CS_GAP_VALUES`.
- **Obsolete OS** and **Attivo** are not in every report. A control whose column is missing is left out of the
  counts and charts, and is counted from the first report that has the column. The Trends page marks its gaps
  "Control not in last week's report" in that first week.
- Changing the list re-reads the report files once (about half a minute for the vulnerability report).

The CS Controls page has a *What counts as a gap* panel with these rules and the number of servers behind each.

### Every field of the reports in the tables

- **CS Controls › Servers**: where the server is, its gaps, then what the report says for every control and its
  score (AV Score, EDR Score, SIEM Score, VM Score, PAM Score), EDR Source and PAM-NIAM-ISE. *Columns to show*
  adds the state worked out per control and the remaining fields.
- **MBSS › All rows**: every field, including MBSS Score, Source Check ID, Policy ID, Config Scan ID, Tracking
  Method, VM Integration, VM Authentication, the scan dates, Posture Evidence, Expected Configuration,
  Remediation and Rationale. Long text is cut to 200 characters in the table and complete in the download.
  *Controls (grouped)* and *By server* count the failed checks per value of MBSS Score; the report does not say
  what the score means, so it is counted as it stands and never added up.
- Names of people can be shown in a table but are left out of its download, as in Export to Excel.
- The Excel export's detail sheets carry the same fields (statuses and scores for CS, MBSS Score and the scan
  fields for MBSS).

### Exploring the data: filter by any column

The **Explore data** page filters any of the three reports the way a spreadsheet filter does, across the whole
report at once:

- pick a report, then the columns to filter by;
- for each column choose one or several values (each value shows how many rows hold it), or switch the condition
  to *is none of*, *contains* or *does not contain*; measures and dates take a range;
- *Rows must match* says whether a row has to meet **every filter** or **any filter**; within a column any
  picked value counts. With *every filter*, the values offered for a column follow the other columns' filters;
- the **CS Controls** report opens already filtered on what counts as a gap: one filter per control column with
  its gap values picked, combined with *any filter*, so the rows are the servers with at least one gap. *Gap
  filters* brings these back after a change; *Clear filters* shows every server;
- **Rows** shows the result with the columns you choose and downloads it as CSV or Excel; **Count by** counts the
  result by one or two columns.

The sidebar scope and the user's own application groups apply first. Names of people are left out of the
downloads, as in Export to Excel. The filter rules are in `tools/explore.py`.

### One application, server by server

The **Application view** page takes one application and shows it from the server's side:

- **By server**: one row per server (address, host name, environment, open vulnerabilities, past SLA, failed MBSS
  checks, CS controls missing, whether a restart is needed). Select a server to see everything open on it.
- **By issue group**: findings that one fix closes are one group. All kernel advisories are one group (one kernel
  update and a reboot), all other Linux package advisories are one, the monthly Windows updates are one, and the
  rest go by product (Log4j, Java, Tomcat ...). Failed MBSS checks are grouped by control family (SSH settings,
  mount options, audit and logging ...) and CS gaps by control.
- For a group the page gives a short analysis, **the fix the report itself gives** (the packages and the version
  each needs, the missing Windows patches, the paths where a product was found, the solution text, and for Linux
  the package-manager commands built from those packages) and an **AI recommendation for the whole group**,
  stored and reused like the per-finding ones.
- **Recommended schedule**: how much work the application is, when it may happen in each environment, and the
  waves.

*Plan the fixes* opens the Fix Schedule page with this application and a schedule already built. *Email this
analysis* opens the Email report page with this application, its findings by kind, its servers and its schedule.

### Does the fix need a reboot?

Every vulnerability and every failed MBSS check carries a **Reboot** flag (Yes / No) with the reason, and every
server one flag for all its fixes. The reports almost never say it in words, so the flag comes from what the fix
is (`tools/reboot.py`):

- **Vulnerabilities**: a kernel update, an operating system or hypervisor upgrade, a Windows update; a scan result
  that lists the kernel or a package Red Hat's own `needs-restarting -r` treats as needing a reboot (glibc,
  systemd, dbus, linux-firmware, microcode); the report's description or solution saying so in words; or a stored
  AI recommendation for the finding that says a host reboot is needed.
- **MBSS**: a separate partition that has to be created, SELinux that is disabled today, a boot-time setting, a
  Windows setting that takes effect at start-up, or the baseline's remediation text saying so.
- **CS controls**: no reboot (an agent is installed or a setting changed), except an obsolete operating system:
  the upgrade ends in a reboot.

Everything else is "No": at most a service restart. The flag is a filter and a column on the Vulnerabilities and
MBSS pages, a column of the Application view's server table and of the Excel export, and it drives the schedule:
*Servers to plan* on the Fix Schedule page plans all servers, only the servers that need a reboot, or only those
that need none, and every wave lists the servers that reboot in it.

The Vulnerabilities, MBSS and CS Controls pages show two columns, right after the server and its environment:

- **Reboot**: about the row itself. Does this finding, this failed check, or closing this server's CS gaps end in a
  reboot?
- **Server reboot**: about the server. Does it reboot for any of its open findings in the sidebar scope, whichever
  of the three reports they are in? It is the same on every row of a server.

The per-server tables add **Reboot because** (the reasons), and the CS Controls page has a *Server reboot* filter
and a *Reboot from* column (the reports the need comes from) in its column list.

### When the report's server list is wrong: an application's own inventory

The reports sometimes file a server under the wrong application, leave one out or still list one that has left.
On the Application view page, *Application server inventory* takes the application's own server list: an Excel
or CSV sheet (a column of IP addresses; Host name, Environment and Role are read when present) or pasted
addresses. It is stored in `reference/application_inventories.csv` (`config.yaml` →
`app.application_inventories`), one file for all applications, and stays the reference until it is replaced.

**Servers from** then decides, per application, where its servers come from: the **Report**, the **Application
inventory** (whatever application the reports give those servers) or **Both**. The Application view, Fix Schedule
and Email report pages share the choice. The panel also shows which servers both sources list and which only one
does. An environment given in the inventory wins for those servers.

**Editing the list.** The stored list is a table on the same panel: change a cell, add a server in the empty row
at the bottom, or tick rows and delete them, then *Save the changes*. Nothing is stored before that. Uploading a
new sheet still replaces the whole list. A server an admin already confirmed stays confirmed when the list is
edited or replaced.

**Source of truth.** By default the reports decide which servers an application has, and the inventory is a choice
on the three pages above. An admin can press *Make it the source of truth* on the panel. From then on every page
(Overview, Vulnerabilities, MBSS, CS Controls, Explore data, Trends, the schedule, the email and the export) takes
that application's servers from its list:

- a server of the list counts as the application, whatever application the reports give it (the reports' own label
  stays in the *Report Application* column);
- a server the reports file under the application that the list leaves out is shown as
  *“<application> (not in its inventory)”*. It stays visible with its findings; it no longer counts as the
  application;
- an environment given in the list wins for the application's servers;
- *Servers from* is fixed to the inventory for that application.

*Stop using it as the source of truth* puts the reports back in charge. Switching it on is the admin's statement
that the list is right, so the rows nobody had confirmed become confirmed by that admin. After that, a user limited
to some applications can still edit the list, but a server the reports file under another application waits for an
admin before it moves. The setting is the *Source of truth* column of `reference/application_inventories.csv`, and
switching it is written to the audit log.

A user whose account is limited to some applications can upload an inventory for them. A server the reports file
under an application outside that limit is stored as *Waiting for an admin* and counts only after an admin
confirms it on the same panel, so an upload cannot be used to read another application's findings.
The grouping rules are in `tools/grouping.py`; a title no rule matches goes to its product, or to *Other
findings*.

### Finding a server

The Vulnerabilities, MBSS and CS Controls pages have a *Server* search box. A complete address finds that server
only; the start of an address (`10.8.174.`) finds the whole range; other text is looked for in the host name.
Separate several terms with commas.

### AI Platforms Inventory (reference for AI servers)

Put the inventory workbook in `reference/` and point `config.yaml` → `app.ai_inventory` at it. For every server
it lists:

- its **platform name** replaces the application name from the reports (the report's label stays visible as
  *Report Application*);
- its **environment** (from the Environment column, or the sheet name such as "Dev-..." / "... - Prod") is used;
- its **role** and **cluster** are shown next to the server.

`app.ai_inventory_names` renames sheets to application names. By default the development lake (*Advance*) and the
production lake (*Accelerate*) are both "AI Data Lake", so they are scheduled together: development first.
*All AI platforms* at the top of the sidebar's Applications filter picks every platform in the inventory at
once, and can be combined with other applications.
Only IP, host name, platform,
role, cluster, project, environment and status are read from the workbook; licence keys and credentials in it
are ignored. The workbook itself is not committed (`*.xlsx` is in `.gitignore`).

## How the fix schedule stays safe

A **wave** is one group of servers changed together, so one change to approve and run. The Fix Schedule page
offers three choices (`guardrails/policies.yaml` → `scheduling.waves`):

- **One per environment** (the default): one development wave, then one production wave;
- **Automatic**: production also gets a small first wave (a canary, `canary_fraction` of its servers) when it has
  more than `automatic_split_production_above` servers, or when its work adds up to more than
  `automatic_split_production_work_hours` on three or more servers;
- **Custom**: pick the waves per environment, at least one each and **4 at most** in total (`max_total`).

A wave whose servers do not fit in one change window continues in the next free windows of its environment;
the timeline shows one row per wave and one bar per window, and the CSV has one row per window.

The time a server needs follows the work on it, not the number of findings (`scheduling.minutes_per_server` and
`scheduling.complexity`): OS patching is one update run however many advisories are open, plus a restart when the
kernel or a core library changes; application fixes grow with the number of different products to upgrade, MBSS
hardening with the number of failed checks and control onboarding with the number of missing controls.

**Approve this schedule** keeps the plan for the session as the agreed one. The email for that application then
shows it as approved; without an approval the email shows the same windows as a recommendation. An approval ends
when the application's servers change or the plan has finished, and it is not stored on disk.

The model never writes dates. It picks the window each wave starts in by id, from a list the Saudi calendar
produces, and `guardrails/output_checks.enforce_schedule` re-checks every wave: extra waves are merged, a
production window that is not valid is replaced, unknown servers are dropped and forgotten servers are added to
the last wave of their environment. The guardrail works out each window's workload itself (minutes per server,
servers in parallel), so no window holds more work than it has time for, and production starts only after
development has finished and soaked. A weekend day that falls inside a holiday break (for example the Saturday
between Eid and its observed day off) is frozen like the holiday itself. Eid dates in the holiday calendar are
astronomical estimates; correct them with `extra_dates` / `remove_dates` in `guardrails/policies.yaml`.

*Download Ansible inventory* on the Fix Schedule page writes one group per wave (`wave_1`, ...) and per window
(`wave_1_window_2`, ...), so a finding's playbook can be run one wave at a time.

## Ansible playbooks

Every AI recommendation has *Download Ansible playbook*: a zip with `playbook.yml` (the steps as tasks, the
verification commands as tasks that change nothing, and rollback tasks that only run with `--tags rollback`)
and `inventory.ini` (the affected servers in `development` / `production` and `linux` / `windows` groups).
The play targets `development` unless you pass `-e target=production` (or `-e target=wave_1` with the schedule's
inventory), works one server at a time when a restart is needed, and stops when a host fails. Commands the
guardrail flags as risky, and commands that still hold a placeholder such as `<package>`, are not turned into
tasks; they are listed at the end of the playbook as comments. No credentials are written to either file. The
dashboard does not run Ansible itself: run the playbook from your Ansible control node.

## Run on servers

The *Run on servers* page runs one command, as one script, on one or many servers over SSH:

1. pick the servers (those in the sidebar scope; *Run on servers…* under an AI recommendation fills in its
   commands and the affected servers);
2. sign in with a user name and a password or a pasted private key, plus an optional sudo password;
3. accept any new host key after comparing its fingerprint (for this session only; a changed key is refused);
4. run, optionally with sudo, *set -e* and a time-out. Results show the exit code and output per server.

The credentials stay in the browser session's memory only: they are never written to disk, logged or sent to the
model, and they are forgotten after `remote_run.session_minutes` (30) minutes without use, on *Disconnect*, or
when the page is closed. Commands the guardrail flags as risky, or that still hold a placeholder, are refused.
Production servers need a confirmation, with a warning during Saudi working hours. Every run adds a line to
`observability/logs/remote_runs.jsonl`: who, which servers, the command and the exit codes, never passwords or
output. Only servers in the reports can be picked unless `remote_run.allow_other_hosts` is true. Windows servers
need OpenSSH; the command then runs in their default shell without sudo.

## Email report

The *Email report* page emails the posture of one platform, several applications or all of them. The email
has the headline numbers (servers, open vulnerabilities, past SLA, due soon, severity, OS and application
issues, MBSS failures, CS gaps, and new / fixed since the previous report), a table per application, and for
each application its top findings, failed MBSS controls and CS controls with gaps. The Excel export for those
applications is attached. Staff names are never written in the email body.

When a single application is chosen, three switches add its analysis:

- **Findings by kind of fix**: vulnerabilities grouped by the fix that closes them, failed MBSS checks by control
  family and CS gaps, each with what closes it. No server is named.
- **Server by server**: one row per server with what is open on it in each check, and the servers of each
  schedule wave. This is the only part that writes server addresses and host names in the body, and it is off
  unless you switch it on or come from the Application view. `email.max_servers_listed` caps the table.
- **Fix schedule**: the schedule approved on the Fix Schedule page. When none is approved, the recommended fix and
  restart windows for each environment, marked as not yet approved: development at any time, production outside
  working hours.

Sending needs your organisation's SMTP relay in `.env` or in the CML Application's environment variables:
`SMTP_HOST`, `SMTP_PORT` (587), `SMTP_STARTTLS` (true), `SMTP_SSL` (false), `SMTP_USERNAME`, `SMTP_PASSWORD`
and `SMTP_FROM` (see `.env.example`). Without them the page can still download the email as an `.eml` file,
which Outlook opens as a new message ready to send. `email:` in `config.yaml` sets the subject, the allowed
recipient domains, how many applications get their own section and the attachment size limit.

## Sign-in and roles

Every page needs a sign-in. **Admins** see every page, including **Settings** and **Users**; **platform owners**
see every page except those two. Admins manage accounts on the Users page, and everyone can change their own
password from the sidebar. Accounts live in `memory/store/users.json` (git-ignored); passwords are stored only as
salted PBKDF2-SHA256 hashes, five wrong passwords lock an account for 15 minutes, and sign-ins and account changes
are logged to `observability/logs/auth.jsonl` without passwords. A sign-in lasts 12 hours or until the page is
closed or reloaded. `python -m tools.auth` (add, list, password, role, remove) manages accounts from a terminal;
`auth` in `config.yaml` holds the settings, and `enabled: false` switches sign-in off. Details: DEPLOYMENT.md.

### Application groups: limiting a user to their applications

On the **Users** page an admin can limit a platform owner to some applications:

- **When adding an account**, pick existing groups, or pick one or more applications and give them a group name
  (with a single application the name can be left empty and the group takes the application's name).
- **For an existing account**, change *Application groups this user sees* and save.
- **Application groups** at the bottom of the page lists the groups, who has them, and lets you create, change or
  remove one. A group that a user still has cannot be removed.

A limited user sees only the applications of their groups, on every page: Overview, Vulnerabilities, MBSS,
CS Controls, Trends, Fix Schedule, Run on servers, Email report and the Excel export. The limit is applied where
the reports are loaded, not only in the tables, and it takes effect on the user's next click. The sidebar says
what the account is limited to. A user with no group sees every application, and admins always see everything.

Groups are also a filter: every group a user may see appears in the sidebar's *Applications* filter as
*Group: name*. Groups are stored in `memory/store/app_groups.json` (git-ignored, `auth.groups_file`).

## Project layout

```
app.py              Streamlit entry point (pages and sidebar)
cml_app.py          launcher for a CML Application
config.yaml         application settings
agents/             model gateway (endpoints, OpenAI and Command A styles, failover) and the agents
prompts/            system prompts, templates, few-shot examples, changelog
tools/              report loaders, OS/application rules, fix groups, reboot flag, application inventories,
                    environment resolver, Saudi calendar, SSH runner
memory/             knowledge base (SQLite): stored recommendations and labels
workflows/          recommendation flow, fix-schedule flow, Excel export, email report, Ansible files
guardrails/         what may be sent to the model, checks on what comes back, change-window policy
evals/              tests, classifier golden set, mock model endpoint
observability/      one log line per model call (no prompt text) and per remote run (no output)
ui/                 theme, logo and sign-in animation (brand.py), charts, shared state, the pages
assets/             the company logo file (you add it: see assets/README.md)
```

## Tests

```bash
.venv/Scripts/python.exe -m pytest
```

The tests cover the classifier golden set, environment rules, the Saudi calendar, the recommendation flow and
the schedule guardrail. Model calls in tests go to `evals/mock_llm.py`, a small stand-in server that returns
canned answers; run `python -m evals.mock_llm` to demo the app without a real model.

## Data handling

Report files, `.env`, the knowledge base, the cache, the environment mapping and the uploaded application
inventories are in `.gitignore`.
Only whitelisted finding fields are sent to the model; names of people never are, and IP addresses can be
masked (`guardrails/policies.yaml` → `llm_input`).

The Excel export contains server IPs and host names, like the reports. It leaves out the staff-name columns
listed in `llm_input.never_send` and says so on its Summary sheet.
