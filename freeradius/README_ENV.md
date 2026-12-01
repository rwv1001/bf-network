# FreeRADIUS container configuration

FreeRADIUS is the `freeradius` service in the top-level
[docker-compose.yml](../docker-compose.yml). It has no configuration of its
own to edit: its secrets and addresses come from the stack's single `.env`
file at the repository root (loaded with `env_file`), and
[entrypoint.sh](entrypoint.sh) writes the real config files from templates
each time the container starts. What it does with requests is described in
[COA_SETUP.md](COA_SETUP.md).

## What the entrypoint generates

| Generated file | From | Variables used |
|---|---|---|
| `/etc/freeradius/clients.conf` | `raddb/clients.conf.template`, plus one client block per switch | `RADIUS_SECRET`, `PORTAL_IP`, `SWITCH_HOSTS`, `SWITCH_RADIUS_REQUIRE_MA` |
| `/etc/freeradius/mods-enabled/sql` | `raddb/sql.template` | `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD` |
| `/etc/freeradius/proxy.conf` | `raddb/proxy.conf.template` | `RADIUS_SECRET`, first address in `SWITCH_HOSTS` |

Every address in `SWITCH_HOSTS` (space-separated) becomes a RADIUS client
`hp5130-sw<n>` with the shared secret `RADIUS_SECRET`. Adding a switch
therefore needs only the `.env` change and a restart of this container; the
installer's `--add-switch` does both.

Also mounted read-only: `raddb/sites-enabled/default` (the MAC-authentication
policy), `raddb/sites-enabled/coa`, the SQL queries file, and
`raddb/mods-config/files/authorize`. The `authorize` file and any hand-made
`raddb/clients.conf` are not in git.

The entrypoint checks the generated configuration with `freeradius -C` before
starting. If the check fails it prints the errors and the generated
`clients.conf` with secrets redacted, and exits, rather than restarting in a
loop without explanation. The server runs in debug mode (`-X`), so
`docker logs freeradius` shows every request and reply.

## `SWITCH_RADIUS_REQUIRE_MA`

Default `false`. The 5130's MAC-authentication requests carry no
Message-Authenticator attribute, so requiring it would stop MAC
authentication. Proxy-State is still limited. Set it to `yes` only when the
switches run firmware that sends the attribute. The portal and localhost
clients always require it.

## Changing the RADIUS secret

`RADIUS_SECRET` is used in three places and must match in all of them:

1. FreeRADIUS, for the switch clients — from `.env`.
2. The portal, for Change-of-Authorization to the switches — from `.env`.
3. Each switch's RADIUS scheme and its dynamic-author client entry —
   configured on the switch.

To change it: update the switches, change `RADIUS_SECRET` in `.env`, then

```bash
docker compose up -d freeradius web
```

## Checks

```bash
docker logs freeradius --tail 50                 # start-up: "clients.conf generated (N switch(es))"
docker exec freeradius sed -E 's/(secret *= *).*/\1<redacted>/' /etc/freeradius/clients.conf
```

| Symptom | Cause |
|---|---|
| Container exits with "configuration check failed" | A template or `.env` value produced invalid config; the message shows the offending lines |
| Switch requests are ignored ("unknown client") | The switch's address is not in `SWITCH_HOSTS` |
| Requests rejected after a secret change | The switch still has the old secret |

`freeradius/.env.example` is left from when this service had its own compose
project; the container no longer reads a `.env` file in this directory.
