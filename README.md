# tbag Guard — Requirements & Setup Guide

## Dependencies

### Python Backend (guard_service.py)
```
pyodbc==4.0.39
Flask==3.0.0
flask-cors==4.0.0
bcrypt==4.1.2
PyJWT==2.8.0
cryptography==41.0.7
schedule==1.2.1
requests==2.31.0
```

Install:
```bash
pip install pyodbc flask flask-cors bcrypt PyJWT cryptography schedule requests
```

### System Requirements
- Python 3.11+
- ODBC Driver 17 for SQL Server (msodbcsql17)
  - Windows: Download from Microsoft
  - Linux: `curl https://packages.microsoft.com/keys/microsoft.asc | apt-key add -`
- SQL Server 2017+ or compatible (game server is typically MSSQL)

---

## Setup Instructions

### Step 1 — Install the tbag Guard database
Run the schema file against your SQL server:
```
sqlcmd -S YOUR_SERVER,1433 -U sa -P yourpassword -i database/tbag_guard_schema.sql
```

### Step 2 — Configure the backend service
Edit `backend/guard_service.py` Config class or set environment variables:
```bash
export GUARD_SQL_HOST=127.0.0.1
export GUARD_SQL_PORT=1433
export GUARD_SQL_USER=sa
export GUARD_SQL_PASS=YourPassword
export GUARD_SQL_DB=tbag_guard
export JWT_SECRET=change_this_to_a_random_secret
export ENCRYPTION_KEY=base64_fernet_key_here  # optional (if omitted, a local key file is created)
export ENCRYPTION_KEY_FILE=.tbag_guard_fernet.key  # optional
```


### Step 2.5 — Create the tbag_guard database (SQL Server)
Run the included SQL Server schema:

- `tbag_guard_schema_mssql.sql` (recommended / matches `guard_service.py`)

> Note: `tbag_guard_schema.sql` is a MySQL/MariaDB version kept for reference. Do not run it on SQL Server.


### Step 3 — Start the backend
```bash
python guard_service.py
```
This starts:
- Admin REST API on port 7850
- Guard Agent TCP listener on port 7851

### Step 4 — Open the Admin Dashboard
Open `dashboard.html` in a browser.

On the connection screen:
1. Enter your tbag Guard license key
2. Enter your game server's SQL IP, port (typically 1433), username, password
3. Enter your database names (SRO_VT_GAMEDB, SRO_VT_SHARDDB, SRO_VT_ACCOUNTDB)
4. Click "Test Connection & Enter Dashboard"

### Step 5 — Deploy the guard client agent
The guard client agent (separate C++ DLL, injected or distributed with client)
reports to your backend via HTTP POST to:
  `http://YOUR_SERVER_IP:7851/api/v1/agent/report`

Configure the agent with your license key and server IP.

---

## Database Tables Summary

| Table | Purpose |
|---|---|
| tbl_subscriptions | License keys and plan info |
| tbl_subscription_feature_flags | Per-subscription feature on/off |
| tbl_server_connections | Game server SQL credentials (encrypted) |
| tbl_admin_users | Dashboard staff accounts |
| tbl_admin_sessions | Active admin login sessions |
| tbl_admin_audit_log | All GM actions logged |
| tbl_tracked_players | All tracked player records + trust scores |
| tbl_player_sessions | Every play session with IP/HWID |
| tbl_hardware_fingerprints | HWID fingerprint registry |
| tbl_bans | All ban records (account/HWID/IP) |
| tbl_ban_appeals | Player appeal submissions |
| tbl_ban_strikes | Strike history per player |
| tbl_detection_events | All detection events with evidence |
| tbl_cheat_signatures | Signature database (process/memory/dll) |
| tbl_captcha_challenges | CAPTCHA issuance and results |
| tbl_behavioral_profiles | AI behavioral analysis per player |
| tbl_input_samples | Raw input timing data for bot analysis |
| tbl_economy_snapshots | Server economy state snapshots |
| tbl_economy_anomalies | Gold/item anomaly flags |
| tbl_trade_logs | Player trade transaction history |
| tbl_movement_violations | Speed hack violation records |
| tbl_damage_violations | Damage hack violation records |
| tbl_packet_violations | Invalid packet records |
| tbl_file_hash_registry | Expected file hashes |
| tbl_file_hash_violations | File integrity violation records |
| tbl_ip_blacklist | Blocked IPs and CIDR ranges |
| tbl_ip_whitelist | Whitelisted IPs |
| tbl_vpn_datacenter_ranges | Known VPN/proxy IP ranges |
| tbl_concurrent_sessions | Multi-client detection |
| tbl_gm_spectate_sessions | GM spectator session log |
| tbl_gm_action_log | All GM in-game actions |
| tbl_honeypot_accounts | Honeypot character config |
| tbl_honeypot_triggers | Honeypot interaction events |
| tbl_player_reports | Community cheat reports |
| tbl_shared_blacklist | Cross-server shared ban network |
| tbl_alert_config | Discord/email notification settings |
| tbl_alert_dispatch_log | Sent alert history |
| tbl_detection_config | Per-server threshold tuning |
| tbl_stats_cache | Dashboard stats cache |
| tbl_guard_agent_log | Backend service logs |
| tbl_signature_update_history | Signature update audit trail |

---

## File Structure
```
tbag-guard/
├── database/
│   └── tbag_guard_schema.sql    ← Run this first
├── backend/
│   ├── guard_service.py         ← Python backend + API
│   └── requirements.txt
└── frontend/
    └── dashboard.html           ← Full admin dashboard (open in browser)
```
