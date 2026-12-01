# Security Checklist for Git Repository

## ✅ Completed Actions

### Files Removed from Git Tracking
- [x] `freeradius/raddb/clients.conf` - Contains RADIUS shared secrets

### .gitignore Updated
- [x] Environment files (`.env`) - All variations protected
- [x] Python virtual environments (`venv-*`)
- [x] Database data directories
- [x] Kea DHCP leases and sockets
- [x] FreeRADIUS client configuration
- [x] NPM keys and data
- [x] SSL certificates and private keys

## 🔒 Protected Sensitive Data

### Credentials & Secrets
- ✅ `.env` (repository root) - every secret the stack uses; the one file `docker-compose.yml` reads
- ✅ `kea/config/dhcp4.json` - generated at container start; contains the database password
- ✅ `freeradius/raddb/clients.conf` - NAS client secrets (the running copy is generated inside the container)
- ✅ `npm/data/` (including `keys.json`) and `npm/letsencrypt/` - NPM database, keys and certificates
- ✅ `backups/` - encrypted backup bundles
- ✅ `shared/`, `scripts/scriptdata/hp5130-policy.json`, `scripts/scriptdata/hp5130-current-config.json` - runtime state, switch policy and switch config snapshots

### Passwords & Keys
- ✅ Database passwords (in .env files)
- ✅ Flask SECRET_KEY (in .env files)
- ✅ RADIUS secrets
- ✅ Microsoft Graph Client Secret

### Personal Information
- ✅ Email addresses (in .env - ADMIN_EMAIL, GRAPH_FROM_EMAIL)
- ✅ MAC addresses (in Kea leases)
- ✅ User data (in PostgreSQL data directory)

### System Data
- ✅ DHCP leases (IP to MAC mappings)
- ✅ SSL certificates and private keys
- ✅ Session data

## ⚠️ Still in Repository (Safe)

### Configuration Templates (No Secrets)
- ✅ `.env.example` files - Templates with placeholder values
- ✅ `clients.conf.example` - Template configuration
- ✅ `clients.conf.template` - Template configuration

### Public Configuration
- ✅ `docker-compose.yml` - Uses environment variables, no hardcoded secrets
- ✅ Documentation files (*.md)

### Tracked files to review before publishing
- ⚠️ `tftp-inbox/5130-startup*.cfg` and `installer/HP5130-1.cfg` - switch configurations. They contain keys and password hashes in the switch's `cipher`/`hash` form, plus the site's addressing. Treat them as sensitive: replace the values with placeholders, or stop tracking the files.

## 🚨 BEFORE PUSHING TO GITHUB

### 1. Verify No Secrets in Git History
```bash
# Check if any .env files were previously committed
git log --all --full-history -- "**/.env"

# Check for clients.conf in history
git log --all --full-history -- "freeradius/raddb/clients.conf"
```

If any secrets were previously committed, you MUST either:
- **Option A**: Create a new repository from scratch (safest)
- **Option B**: Use git filter-branch or BFG Repo-Cleaner to rewrite history

### 2. Double-Check Current Status
```bash
# From the repository root

# Verify .gitignore is working
git check-ignore -v .env kea/config/dhcp4.json freeradius/raddb/clients.conf npm/data

# Check what will be committed
git status

# Verify no secrets in tracked files: search for the first few characters of
# each real secret (RADIUS secret, Graph client secret, database password)
git grep -n "<start of a real secret>"

# Switch credentials in tracked configuration files
git grep -n -E "cipher|password hash" -- '*.cfg'
```

### 3. Update .env.example Files
Ensure example files have placeholder values:
```bash
# captive-portal/.env.example should have:
GRAPH_CLIENT_SECRET=your_client_secret_here

# freeradius/.env.example should have:
RADIUS_SECRET=your_radius_secret_here
```

### 4. Where credentials come from
The repository contains no credentials. `installer/installer.sh` asks for or
generates them and writes the single `.env` at the repository root (mode 600).
The installer's own saved answers are in an encrypted state file outside the
repository (`/var/lib/bf-network-installer/state.gpg` by default). Never
commit `.env`, `clients.conf` or `kea/config/dhcp4.json`.

## 📋 What's Safe to Commit

### Code & Scripts
- ✅ Python scripts (app.py, models.py, etc.)
- ✅ Shell scripts (without embedded credentials)
- ✅ Switch scripts (`scripts/hp5130-*.sh`); they read addresses and key paths from the environment

### Documentation
- ✅ All Markdown files (*.md)
- ✅ README files
- ✅ Implementation guides

### Configuration Templates
- ✅ docker-compose.yml (uses env vars)
- ✅ .example files
- ✅ .template files

### Network Configuration
- ✅ Kea config generator (`scripts/generate-kea-config.py`); the generated `dhcp4.json` is not committed
- ✅ FreeRADIUS templates and module configs (except clients.conf)

## 🔐 Rotation Required After Push

If you accidentally pushed secrets, IMMEDIATELY rotate:

1. **Microsoft Graph API**
   - Create new client secret in Azure Portal
   - Update local `.env` file
   - Revoke old secret

2. **RADIUS Secrets**
   - Generate new secret: `openssl rand -base64 32`
   - Update on each HP5130 switch (RADIUS scheme and dynamic-author client)
   - Update `RADIUS_SECRET` in `.env`, then `docker compose up -d freeradius web`
   - See [freeradius/README_ENV.md](freeradius/README_ENV.md)

3. **Database Passwords**
   - Change PostgreSQL password
   - Update `.env` file
   - Restart containers

4. **Flask SECRET_KEY**
   - Generate new: `python -c 'import secrets; print(secrets.token_hex(32))'`
   - Update `.env` file
   - Invalidates all sessions

## 📝 Current Secrets Inventory

### In `.env` at the repository root (NOT in git)
- `DB_PASSWORD`
- `SECRET_KEY`
- `PORTAL_ADMIN_PASSWORD`
- `GRAPH_TENANT_ID`, `GRAPH_CLIENT_ID` (sensitive), `GRAPH_CLIENT_SECRET` (CRITICAL)
- `RADIUS_SECRET`
- `CENTRAL_API_KEY`, `CENTRAL_PUSH_SECRET`
- `PIHOLE_WEBPASSWORD`, `NPM_ADMIN_PASSWORD`

### On the server, outside the repository
- Switch SSH private key and the tunnel VPS key (the host user's `~/.ssh`, mounted read-only into containers as `/keys`)
- Installer state (`/var/lib/bf-network-installer/state.gpg`, encrypted)
- `/root/.bunny_api_key` - the DNS API key acme.sh uses to issue certificates

### Never on any server
- The backup recovery private key (`bf-recovery-private.asc`); see [docs/RECOVERY.md](docs/RECOVERY.md)

### Generated at run time (NOT in git)
- `kea/config/dhcp4.json` - contains `DB_PASSWORD`
- `/etc/freeradius/clients.conf` inside the `freeradius` container - contains `RADIUS_SECRET`
- `npm/data/keys.json` - NPM encryption keys

## ✅ Safe to Push Checklist

Before running `git push`:

- [ ] Verified `.gitignore` is comprehensive
- [ ] Removed `freeradius/raddb/clients.conf` from tracking
- [ ] Confirmed no `.env` files are tracked
- [ ] Checked git history for leaked secrets
- [ ] Updated `.env.example` files with placeholders
- [ ] Tested `git check-ignore` on sensitive files
- [ ] Reviewed `git status` output
- [ ] Added security warning to README
- [ ] Documented secret rotation procedures

## 🆘 If Secrets Are Leaked

1. **Immediately** rotate ALL credentials
2. Consider repository as compromised
3. Create new repository from clean state
4. Never force-push to remove secrets (doesn't work - forks exist)
5. Report to security team if organizational repo

## 📞 Emergency Contacts

If credentials are exposed:
- Azure Admin Portal: https://portal.azure.com
- Revoke Microsoft Graph secrets immediately
- Change network device passwords
- Rotate database credentials

---

**Last Updated**: 2026-12-01
