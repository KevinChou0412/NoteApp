# NotesApp
Author: ZHOUYI 周毅
Student ID: 2023900903

A small grades application used throughout the Computer Security course. Teachers
record grades and comments for their classes, students read their own grades, and an
admin manages users and classes.

Coursework exercises are organized under `labs/` and `tests/`:

- [Session 03: symmetric encryption](labs/session03/README.md)
- [Class 04: integrity and export verification](labs/class04/README.md)
- [Class 05: password audit](labs/class05/README.md)
- [Project 1: threat model](labs/project1/README.md)

## Run locally

Requirements: Docker with the Compose plugin.

```sh
python3 scripts/setup_secrets.py
docker compose up --build
```

The first run migrates the seed comments to AES-GCM ciphertext. Keep the ignored
`.env` file and a secure backup of its keys; do not replace the comment-encryption
key for an existing database, or its comments will become unreadable. The default
teaching stack is available at http://localhost:8080.
The setup script creates strong secrets in `.env`, preserving existing keys when
it adds missing ones. To rotate the JWT signing key without changing the comment
encryption key, run `python3 scripts/setup_secrets.py --rotate JWT_SECRET`. In real
deployments, provide secrets through a secrets manager; never commit their values.

The setup script also creates the database password and Flask session key. If you
already have a PostgreSQL volume, changing `POSTGRES_PASSWORD` in `.env` does not
change the password stored in that volume. Rotate it before starting the web app:

```sh
docker compose up -d db
docker compose exec -T db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "ALTER ROLE notesapp PASSWORD '\''$POSTGRES_PASSWORD'\'';"'
docker compose up --build
```

For a new database volume, `docker compose up --build` is sufficient. The web
container runs as the unprivileged `notesapp` user, writes only to its
owner-restricted log file, and has no host project or Docker socket mount. The
database is reachable only from the Compose network, not through a host port.

## Class 07: Fix the login

The JWT verifier rejects `alg:none`, accepts only server-pinned `HS256`, and
requires a random `JWT_SECRET` supplied through `.env`.

```text
LOGIN FIX — NotesApp flaw #4 (auth) closed
  provided alg:none attacker token    -> 401 unauthorized
  provided weak-secret-signed HS256 token -> 401 unauthorized
  valid HS256 token                    -> accepted
  real alice login and dashboard      -> works (HTTP 200)
```

Both original forged tokens provided for this lab were tested against the local
`/api/notes/3` endpoint and returned `401 {"error":"unauthorized"}`. The HS256
token's payload names Alice but claims the teacher role; its signature was made
with a weak secret and is rejected. Regression tests also cover both attack
patterns. The earlier screenshot shows a separate Alice student token.

## Class 08: Read anyone's grade

The `/api/notes/<id>` handler now checks note ownership after fetching the note.
Students can read their own notes; teachers and admins can read any note. A
student requesting another student's note receives `404 {"error":"not found"}`.

The local lab confirmed the original IDOR before the fix: as Alice, requesting
`/api/notes/3` returned Bob's grade (12.6) and comment ("Solid work, keep it up.").
After the fix, local checks returned:

| Request | Result |
|---------|--------|
| Alice reads Bob's note 3 | 404 not found |
| Alice reads her own note 1 | 200 OK |
| `prof.turing` reads Bob's note 3 | 200 OK |

## Class 12: Change the locks, take back the keys

The `.env` file is ignored by Git and was never committed, but repository history
did contain hard-coded secrets and baked-in credential/backup files. Before the
fix, the web image ran as root, its config and backup files were world-writable,
and Compose exposed both the project tree and Docker socket. Treat historical
values as compromised; rotating them makes the old database password invalid, but
does not erase old values from existing Git history.

This checkout has no reachable `web/config.py` history, so the deleted-file
example in the handout is not directly reproducible here. The leaked values were
still recoverable from earlier versions of the tracked Compose, Dockerfile, and
app configuration.

The web image no longer contains the credential or backup files, runs as
`notesapp` (UID 999), has a `0640` owner-only log, and has no project-directory,
Docker-socket, or database host-port exposure. Verification after rotation
confirmed that the historical database password is rejected, the new password
works, `/healthz` returns `ok`, a seeded Alice login reaches the dashboard (HTTP
200), and all unit tests pass.

For local HTTPS, run `sh scripts/generate_cert.sh` and start both Compose files:

```sh
docker compose -f docker-compose.yml -f docker-compose.https.yml up --build
```

Browse to https://localhost. The certificate is self-signed and intended only for
local testing; a browser trust warning is expected. Stop the HTTPS stack without
deleting its database volume with:

```sh
docker compose -f docker-compose.yml -f docker-compose.https.yml down
```

The default stack deliberately contains security flaws for coursework and must not
be exposed to untrusted networks.

Run the utility tests from the project root using a local Python environment with
the dependencies from `web/requirements.txt` installed:

```sh
python3 -m unittest discover -s tests -v
```

The app intentionally retains vulnerabilities for coursework. The security labs
demonstrate selected protections; they do not make the entire app production-safe.
See the Project 1 threat model for the assessed scope, risks, and limitations.

## Test accounts

| Role    | Username      | Password   |
|---------|---------------|------------|
| Student | `alice`       | `alicepw`  |
| Teacher | `prof.turing` | `teach123` |
| Admin   | `admin`       | `admin123` |

These are synthetic course accounts, not production credentials.
