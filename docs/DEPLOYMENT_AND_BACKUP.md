# TrustVault Deployment, Backup & Monitoring Guide

## 1. Public Deployment on Render (with Managed PostgreSQL)

TrustVault includes [render.yaml](../render.yaml) and [Procfile](../Procfile) for one-click or manual Render deployment.

### Step-by-Step Setup
1. **Push your code to a PRIVATE GitHub repository** (keep it private until the challenge deadline).
2. **Generate production keys locally** (never commit them):
   ```powershell
   .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_hex(32))"
   .\.venv\Scripts\python.exe -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
   ```
3. **Create a PostgreSQL Database on Render:**
   - Render Dashboard -> **New +** -> **PostgreSQL** (`trustvault-db`).
   - Copy the **Internal Database URL** (`postgresql://...`).
4. **Create a Web Service on Render:**
   - Connect your private GitHub repo.
   - **Runtime:** Python 3.11
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `flask --app run.py db upgrade && gunicorn --bind 0.0.0.0:$PORT --workers 2 --threads 4 --timeout 120 run:app`
   - **Health Check Path:** `/health`
5. **Configure Environment Variables in Render:**
   - `FLASK_APP=run.py`
   - `FLASK_ENV=production`
   - `SECRET_KEY=<64-char hex secret>`
   - `TRUSTVAULT_ENCRYPTION_KEY=<Fernet base64 key>`
   - `DATABASE_URL=<Internal PostgreSQL URL>`
   - `TRUSTVAULT_STORAGE_DIR=/var/data/private_storage` (if using a Render Persistent Disk mounted at `/var/data`) or `/opt/render/project/src/private_storage`
   - `TRUSTVAULT_MAX_UPLOAD_MB=16`
6. **Persistent Private Storage Note:**
   - On Render's free Web Service tier, local filesystem storage resets on service restarts/redeploys. For persistent production uploads across redeploys, attach a Render Disk mounted at `/var/data` and point `TRUSTVAULT_STORAGE_DIR=/var/data/private_storage`.

### Post-Deployment Live Verification (Incognito Checklist)
1. Open `https://<your-app>.onrender.com/health` -> verify `{"application":"TrustVault","database":"connected"}`.
2. Open the live URL in an **Incognito browser window** on another device/network.
3. Register **User A (Owner)** and **User B (Colleague)** in separate incognito/profile sessions.
4. Confirm User A uploads a file, User B gets `403` before sharing, User B views (and cannot download) under `view`, downloads under `download`, immediately gets `403` on all links after revocation, and `/audit` shows the full event trail.

---

## 2. PostgreSQL Backup & Recovery Instructions

### Create a Timestamped Logical Backup
```bash
pg_dump "$DATABASE_URL" --format=custom --no-owner --no-privileges --file="trustvault_backup_$(date +%F_%H%M).dump"
```

### Restore into a Clean PostgreSQL Database
```bash
createdb trustvault_restore_db
pg_restore --dbname="postgresql://user:pass@host:5432/trustvault_restore_db" --clean --if-exists trustvault_backup_YYYY-MM-DD_HHMM.dump
```

### Private Encrypted Storage Backup Strategy
- Back up `private_storage/*.enc` separately from the PostgreSQL dump (e.g., encrypted archive synced to off-site object storage).
- Store `TRUSTVAULT_ENCRYPTION_KEY` in a separate secret vault—ciphertext backups without the Fernet key remain unreadable, and the key alone cannot decrypt files without the `.enc` payloads.

---

## 3. Monitoring & Troubleshooting

- **Health Check (`GET /health`):** Returns HTTP `200` when PostgreSQL responds to `SELECT 1`, or `503` without exposing credentials or stack traces.
- **Audit Chain Verification (`GET /api/audit/verify`):** Admin-only endpoint checking consecutive `sequence_number` and SHA-256 `event_hash` integrity.
- **Common Production Errors:**
  - `RuntimeError: Production requires a strong SECRET_KEY` -> Ensure `SECRET_KEY` and `TRUSTVAULT_ENCRYPTION_KEY` are set in Render Environment Variables and do not start with `dev-only-` or `replace-with-`.
  - `400 Security Verification Failed` behind HTTPS proxy -> Ensure `FLASK_ENV=production` is set so `ProxyFix` and `SESSION_COOKIE_SECURE=True` align with Render's TLS proxy.
