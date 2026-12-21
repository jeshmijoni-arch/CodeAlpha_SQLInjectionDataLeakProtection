# CodeAlpha_SQLInjectionDataLeakProtection

Cloud-deployable service that stores user data securely and blocks SQL-injection data leaks using a
**double-layer protocol**, **AES-256-GCM** encryption and a **capability-code** mechanism.

## Architecture
```
Client ─► Layer 1: Input firewall ─► Layer 2: Capability-gated SecureDB ─► Encrypted storage
          (allow-lists + SQLi        (named prepared statements only,        (AES-256-GCM,
           pattern detection,         signed scoped expiring code,            blind-index lookups)
           lockout, audit log)        bound parameters, no raw SQL)
```
- **Layer 1 – Input firewall (`security.py`)**: strict allow-list validation (username/email/phone), SQLi pattern detection, brute-force lockout, every blocked attempt written to `audit_log`.
- **Layer 2 – Capability-gated DB (`db.py`)**: clients never send SQL. The server only runs pre-approved statements, each needing an HMAC-signed **capability code** with the right scope (`users:read`, `users:write`, `users:auth`…), expiry, and for "self" queries a user id baked into the code (prevents reading other users' rows). All values are bound parameters.
- **AES-256-GCM**: username, email, phone and the password hash are encrypted; usernames are looked up through an HMAC blind index. Plain data never touches the disk. Passwords are additionally hashed with scrypt *before* encryption (never store reversible passwords).
- Lightweight: Flask + SQLite, runs on a small free-tier VM/container.

## Run
```bash
pip install -r requirements.txt
export APP_MASTER_KEY=$(python -c "import os,base64;print(base64.b64encode(os.urandom(32)).decode())")
python app.py                  # http://localhost:5000
python test_security.py        # 8 tests incl. attack payloads
python demo_attack.py          # vulnerable vs secure comparison (great for your video)
```
Keep `APP_MASTER_KEY` in a secret manager (AWS Secrets Manager / Azure Key Vault / GCP Secret Manager); losing it makes data unreadable.

## API
```bash
curl -X POST :5000/register -H "Content-Type: application/json" -d '{"username":"alice","password":"S3cret!pass","email":"alice@corp.in","phone":"+919876543210"}'
curl -X POST :5000/login    -H "Content-Type: application/json" -d '{"username":"alice","password":"S3cret!pass"}'   # returns capability_code
curl :5000/profile -H "Authorization: Bearer <capability_code>"
curl -X POST :5000/login -H "Content-Type: application/json" -d "{\"username\":\"admin' OR '1'='1\",\"password\":\"x12345678\"}"   # 400 blocked
```

## Deploy
`docker build -t secure-sql . && docker run -p 8080:8080 -e APP_MASTER_KEY=... secure-sql`, then host on AWS (Elastic Beanstalk / App Runner), Azure App Service or Google Cloud Run. Put it behind HTTPS (the cloud load balancer does this) and mount a volume for `secure.db`.
