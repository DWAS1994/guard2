"""
tbag Guard â€” Backend Service
============================
TCP/SQL connection manager, guard event processor, and admin API server.
Language: Python 3.11+
Dependencies: pip install pyodbc flask flask-cors bcrypt PyJWT cryptography schedule requests

This module handles:
  - TCP/SQL connections to game server databases (SRO_VT_GAMEDB, ShardDB, AccountDB)
  - tbag_guard database management
  - Real-time detection event processing
  - Admin panel REST API
  - License verification
  - Signature update distribution
"""

import os
import json
import time
import hashlib
import hmac
import logging
try:
    import schedule  # type: ignore
except Exception:  # pragma: no cover
    schedule = None
import threading
import datetime
from functools import wraps
from typing import Optional, Dict, Any, List

import pyodbc
import bcrypt
import jwt
from flask import Flask, request, jsonify, g, send_from_directory, redirect
from flask_cors import CORS
from cryptography.fernet import Fernet


def load_fernet_key() -> bytes:
    """Load Fernet key from ENCRYPTION_KEY env var or a local key file.

    This prevents encrypted SQL passwords from becoming undecryptable after a restart.
    """
    env_key = os.getenv("ENCRYPTION_KEY")
    if env_key:
        return env_key.encode() if isinstance(env_key, str) else env_key

    key_file = os.getenv("ENCRYPTION_KEY_FILE", ".tbag_guard_fernet.key")
    if os.path.exists(key_file):
        with open(key_file, "rb") as f:
            data = f.read().strip()
            if data:
                return data

    key = Fernet.generate_key()
    try:
        with open(key_file, "wb") as f:
            f.write(key)
    except OSError:
        # If we can't write the key file, we still return a generated key
        # (but persistence will not be guaranteed).
        pass
    return key


# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# CONFIGURATION
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

class Config:
    """All tbag Guard backend configuration. Edit before deployment."""

    # tbag Guard's own database (stores all guard data)
    GUARD_SQL_HOST    = os.getenv("GUARD_SQL_HOST", "127.0.0.1")
    GUARD_SQL_PORT    = int(os.getenv("GUARD_SQL_PORT", "1433"))
    GUARD_SQL_USER    = os.getenv("GUARD_SQL_USER", "sa")
    GUARD_SQL_PASS    = os.getenv("GUARD_SQL_PASS", "")
    GUARD_SQL_DB      = os.getenv("GUARD_SQL_DB", "tbag_guard")


    GUARD_SQL_DRIVER  = os.getenv("GUARD_SQL_DRIVER", "ODBC Driver 17 for SQL Server")
    GUARD_SQL_ENCRYPT = os.getenv("GUARD_SQL_ENCRYPT", "yes")
    GUARD_SQL_TRUST_CERT = os.getenv("GUARD_SQL_TRUST_CERT", "yes")
    # Admin panel API server
    API_HOST          = os.getenv("API_HOST", "0.0.0.0")
    API_PORT          = int(os.getenv("API_PORT", "7850"))

    # JWT secret for admin sessions
    JWT_SECRET        = os.getenv("JWT_SECRET", "CHANGE_THIS_TO_RANDOM_SECRET_IN_PROD")
    JWT_EXPIRY_HOURS  = 8

    # If true, subscription owners can execute any stored procedure (still audited).
    # Admin/GMs must use allowlist.
    ALLOW_OWNER_ANY_PROC = os.getenv("ALLOW_OWNER_ANY_PROC", "true").lower() in ("1","true","yes","y")

    # Encryption key for stored SQL passwords (Fernet symmetric)
    ENCRYPTION_KEY    = os.getenv("ENCRYPTION_KEY", "")
    ENCRYPTION_KEY_FILE = os.getenv("ENCRYPTION_KEY_FILE", ".tbag_guard_fernet.key")# tbag CDN for signature updates
    SIGNATURE_CDN_URL = None  # disabled (no CDN URL)  # disabled: cdn.tbagguard.com does not resolve
    LICENSE_API_URL   = "https://api.tbagguard.com/v1/license/verify"

    # Guard agent TCP listener (clients connect here)
    AGENT_TCP_HOST    = os.getenv("AGENT_TCP_HOST", "0.0.0.0")
    AGENT_TCP_PORT    = int(os.getenv("AGENT_TCP_PORT", "7851"))

    # Logging
    LOG_LEVEL         = os.getenv("LOG_LEVEL", "INFO")
    LOG_FILE          = os.getenv("LOG_FILE", "tbag_guard.log")


# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# LOGGING
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

logging.basicConfig(
    level=getattr(logging, Config.LOG_LEVEL),
    format="[%(asctime)s] %(levelname)s [%(name)s] %(message)s",
    handlers=[
        logging.FileHandler(Config.LOG_FILE),
        logging.StreamHandler()
    ]
)
log = logging.getLogger("tbag_guard")


# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# DATABASE CONNECTION MANAGER
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

class ConnectionPool:
    """
    Thread-safe SQL Server connection pool.
    Manages connections to both the tbag_guard database and game server databases.
    All connections are TCP/IP via pyodbc with MSSQL ODBC driver.
    """

    def __init__(self):
        self._local = threading.local()  # per-thread connection cache
        self._lock = threading.Lock()
        self._fernet = Fernet(load_fernet_key())

    def _cache(self) -> Dict[str, pyodbc.Connection]:
        if not hasattr(self._local, "connections"):
            self._local.connections = {}
        return self._local.connections


    def _build_conn_str(self, host: str, port: int, user: str, password: str, database: str) -> str:
        """Build ODBC connection string for SQL Server over TCP."""
        driver = getattr(Config, "GUARD_SQL_DRIVER", "ODBC Driver 17 for SQL Server")
        encrypt = str(getattr(Config, "GUARD_SQL_ENCRYPT", "yes")).lower() in ("1", "true", "yes", "y")
        trust = str(getattr(Config, "GUARD_SQL_TRUST_CERT", "yes")).lower() in ("1", "true", "yes", "y")
        enc_val = "yes" if encrypt else "no"
        trust_val = "yes" if trust else "no"
        return (
            f"DRIVER={{{driver}}};"
            f"SERVER=tcp:{host},{port};"
            f"DATABASE={database};"
            f"UID={user};"
            f"PWD={password};"
            f"Connection Timeout=10;"
            f"Encrypt={enc_val};"
            f"TrustServerCertificate={trust_val};"
        )

    def get_guard_connection(self) -> pyodbc.Connection:
        """Get or create connection to tbag_guard database."""
        cache = self._cache()
        key = "guard"
        with self._lock:
            if key not in cache or not self._is_alive(cache[key]):
                conn_str = self._build_conn_str(
                    Config.GUARD_SQL_HOST, Config.GUARD_SQL_PORT,
                    Config.GUARD_SQL_USER, Config.GUARD_SQL_PASS,
                    Config.GUARD_SQL_DB
                )
                cache[key] = pyodbc.connect(conn_str, autocommit=False)
                log.info(f"Guard DB connection established [{Config.GUARD_SQL_HOST}:{Config.GUARD_SQL_PORT}]")
            return cache[key]

    def get_game_connection(self, subscription_id: int, db_type: str = "game") -> Optional[pyodbc.Connection]:
        """
        Get connection to a game server database.
        db_type: 'game' | 'shard' | 'account' | 'log'
        Credentials are fetched from tbl_server_connections and password decrypted.
        """
        cache = self._cache()
        key = f"game_{subscription_id}_{db_type}"
        with self._lock:
            if key not in cache or not self._is_alive(cache[key]):
                config = self._fetch_server_config(subscription_id)
                if not config:
                    log.error(f"No server connection config found for subscription {subscription_id}")
                    return None
                db_map = {
                    "game": config["game_db_name"],
                    "shard": config["shard_db_name"],
                    "account": config["account_db_name"],
                    "log": config.get("log_db_name", config["game_db_name"])
                }
                password = self._decrypt_password(config["sql_password_enc"])
                conn_str = self._build_conn_str(
                    config["sql_host"], config["sql_port"],
                    config["sql_username"], password,
                    db_map.get(db_type, config["game_db_name"])
                )
                try:
                    conn = pyodbc.connect(conn_str, autocommit=False)
                    cache[key] = conn
                    self._update_connection_status(subscription_id, "connected")
                    log.info(f"Game DB connected: sub={subscription_id} db={db_type} host={config['sql_host']}")
                except pyodbc.Error as e:
                    self._update_connection_status(subscription_id, "error", str(e))
                    log.error(f"Game DB connection failed: sub={subscription_id} error={e}")
                    return None
            return cache[key]

    def test_connection(self, host: str, port: int, user: str, password: str, database: str) -> Dict[str, Any]:
        """Test a connection without persisting it. Returns success/error dict."""
        conn_str = self._build_conn_str(host, port, user, password, database)
        try:
            conn = pyodbc.connect(conn_str, timeout=5)
            cursor = conn.cursor()
            cursor.execute("SELECT @@VERSION")
            version = cursor.fetchone()[0]
            conn.close()
            return {"success": True, "version": version[:60]}
        except pyodbc.Error as e:
            return {"success": False, "error": str(e)}

    def encrypt_password(self, password: str) -> str:
        return self._fernet.encrypt(password.encode()).decode()

    def _decrypt_password(self, encrypted: str) -> str:
        return self._fernet.decrypt(encrypted.encode()).decode()

    def _is_alive(self, conn: pyodbc.Connection) -> bool:
        try:
            conn.cursor().execute("SELECT 1")
            return True
        except:
            return False

    def _fetch_server_config(self, subscription_id: int) -> Optional[Dict]:
        try:
            conn = self.get_guard_connection()
            cursor = conn.cursor()
            cursor.execute(
                "SELECT * FROM tbl_server_connections WHERE subscription_id=? AND connection_status != 'disconnected'",
                subscription_id
            )
            row = cursor.fetchone()
            if row:
                cols = [d[0] for d in cursor.description]
                return dict(zip(cols, row))
        except Exception as e:
            log.error(f"Failed to fetch server config: {e}")
        return None

    def _update_connection_status(self, subscription_id: int, status: str, error: str = None):
        try:
            conn = self.get_guard_connection()
            cursor = conn.cursor()
            cursor.execute(
                "UPDATE tbl_server_connections SET connection_status=?, last_connected_at=GETDATE(), last_error=? WHERE subscription_id=?",
                status, error, subscription_id
            )
            conn.commit()
        except Exception as e:
            log.warning(f"Could not update connection status: {e}")


pool = ConnectionPool()


# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# GUARD REPOSITORY â€” Database operations
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

class GuardRepository:
    """All tbag_guard database operations."""

    def __init__(self, pool: ConnectionPool):
        self.pool = pool

    def _conn(self):
        return self.pool.get_guard_connection()

    # â”€â”€ Subscription & License â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

    def verify_license(self, license_key: str) -> Optional[Dict]:
        c = self._conn().cursor()
        c.execute("SELECT * FROM tbl_subscriptions WHERE license_key=? AND status='active'", license_key)
        row = c.fetchone()
        if row:
            cols = [d[0] for d in c.description]
            return dict(zip(cols, row))
        return None

    def get_subscription(self, sub_id: int) -> Optional[Dict]:
        c = self._conn().cursor()
        c.execute("SELECT * FROM tbl_subscriptions WHERE id=?", sub_id)
        row = c.fetchone()
        if row:
            cols = [d[0] for d in c.description]
            return dict(zip(cols, row))
        return None

    # â”€â”€ Admin Users â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

    def get_admin_user(self, sub_id: int, username: str) -> Optional[Dict]:
        c = self._conn().cursor()
        c.execute("SELECT * FROM tbl_admin_users WHERE subscription_id=? AND username=? AND is_active=1", sub_id, username)
        row = c.fetchone()
        if row:
            cols = [d[0] for d in c.description]
            return dict(zip(cols, row))
        return None

    def create_admin_user(self, sub_id: int, username: str, email: str, password: str, role: str) -> bool:
        pw_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
        try:
            conn = self._conn()
            conn.cursor().execute(
                "INSERT INTO tbl_admin_users (subscription_id,username,email,password_hash,role) VALUES (?,?,?,?,?)",
                sub_id, username, email, pw_hash, role
            )
            conn.commit()
            return True
        except Exception as e:
            log.error(f"Create admin user failed: {e}")
            return False

    def update_last_login(self, user_id: int, ip: str):
        conn = self._conn()
        conn.cursor().execute(
            "UPDATE tbl_admin_users SET last_login_at=GETDATE(), last_login_ip=? WHERE id=?", ip, user_id
        )
        conn.commit()

    # â”€â”€ Detection Events â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

    def log_detection(self, sub_id: int, session_id: int, player_id: int,
                      detection_type: str, severity: str, confidence: int,
                      description: str, raw_data: dict = None,
                      auto_actioned: bool = False, action_taken: str = None) -> int:
        conn = self._conn()
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO tbl_detection_events
              (subscription_id, session_id, tracked_player_id, detection_type,
               severity, confidence, description, raw_data_json, auto_actioned, action_taken)
            VALUES (?,?,?,?,?,?,?,?,?,?)
        """, sub_id, session_id, player_id, detection_type,
             severity, confidence, description,
             json.dumps(raw_data) if raw_data else None,
             1 if auto_actioned else 0, action_taken)
        conn.commit()
        cursor.execute("SELECT @@IDENTITY")
        return cursor.fetchone()[0]

    def get_recent_detections(self, sub_id: int, limit: int = 50, severity: str = None) -> List[Dict]:
        c = self._conn().cursor()
        query = """
            SELECT TOP(?) de.*, tp.char_name, tp.account_name
            FROM tbl_detection_events de
            LEFT JOIN tbl_tracked_players tp ON de.tracked_player_id = tp.id
            WHERE de.subscription_id=?
        """
        params = [limit, sub_id]
        if severity:
            query += " AND de.severity=?"
            params.append(severity)
        query += " ORDER BY de.detected_at DESC"
        c.execute(query, params)
        cols = [d[0] for d in c.description]
        return [dict(zip(cols, row)) for row in c.fetchall()]

    # â”€â”€ Bans â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

    def issue_ban(self, sub_id: int, ban_type: str, target: str, reason: str,
                  category: str, severity: str, issued_by: int = None,
                  is_automated: bool = False, evidence: dict = None,
                  expires_hours: int = None, char_name: str = None,
                  account_name: str = None) -> int:
        conn = self._conn()
        cursor = conn.cursor()
        expires_at = None
        if expires_hours and expires_hours > 0:
            expires_at = datetime.datetime.utcnow() + datetime.timedelta(hours=expires_hours)
        cursor.execute("""
            INSERT INTO tbl_bans
              (subscription_id, ban_type, target_value, reason, category, severity,
               issued_by, is_automated, evidence_json, expires_at, char_name, account_name)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
        """, sub_id, ban_type, target, reason, category, severity,
             issued_by, 1 if is_automated else 0,
             json.dumps(evidence) if evidence else None,
             expires_at, char_name, account_name)
        conn.commit()
        cursor.execute("SELECT @@IDENTITY")
        ban_id = cursor.fetchone()[0]
        log.info(f"Ban issued: id={ban_id} type={ban_type} target={target} category={category}")
        return ban_id

    def get_active_bans(self, sub_id: int, ban_type: str = None) -> List[Dict]:
        c = self._conn().cursor()
        query = "SELECT * FROM tbl_bans WHERE subscription_id=? AND is_active=1 AND (expires_at IS NULL OR expires_at > GETDATE())"
        params = [sub_id]
        if ban_type:
            query += " AND ban_type=?"
            params.append(ban_type)
        query += " ORDER BY issued_at DESC"
        c.execute(query, params)
        cols = [d[0] for d in c.description]
        return [dict(zip(cols, row)) for row in c.fetchall()]

    def lift_ban(self, ban_id: int, lifted_by: int, reason: str) -> bool:
        conn = self._conn()
        conn.cursor().execute(
            "UPDATE tbl_bans SET is_active=0, lifted_at=GETDATE(), lifted_by=?, lift_reason=? WHERE id=?",
            lifted_by, reason, ban_id
        )
        conn.commit()
        return True

    def is_banned(self, sub_id: int, hwid_hash: str = None, ip: str = None,
                  account: str = None) -> Optional[Dict]:
        """Check if any value matches an active ban."""
        c = self._conn().cursor()
        checks = []
        params = [sub_id]
        if hwid_hash:
            checks.append("(ban_type IN ('hwid','temp_hwid') AND target_value=?)")
            params.append(hwid_hash)
        if ip:
            checks.append("(ban_type IN ('ip') AND target_value=?)")
            params.append(ip)
        if account:
            checks.append("(ban_type IN ('account','temp_account') AND target_value=?)")
            params.append(account)
        if not checks:
            return None
        query = f"""
            SELECT TOP 1 * FROM tbl_bans
            WHERE subscription_id=? AND is_active=1
            AND (expires_at IS NULL OR expires_at > GETDATE())
            AND ({' OR '.join(checks)})
        """
        c.execute(query, params)
        row = c.fetchone()
        if row:
            cols = [d[0] for d in c.description]
            return dict(zip(cols, row))
        return None

    # â”€â”€ Players â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

    def get_or_create_player(self, sub_id: int, char_id: int, char_name: str,
                              account_name: str, hwid_hash: str = None) -> Dict:
        conn = self._conn()
        c = conn.cursor()
        c.execute("SELECT * FROM tbl_tracked_players WHERE subscription_id=? AND game_char_id=?", sub_id, char_id)
        row = c.fetchone()
        if row:
            cols = [d[0] for d in c.description]
            return dict(zip(cols, row))
        c.execute("""
            INSERT INTO tbl_tracked_players
              (subscription_id, game_char_id, char_name, account_name, hwid_hash)
            VALUES (?,?,?,?,?)
        """, sub_id, char_id, char_name, account_name, hwid_hash)
        conn.commit()
        c.execute("SELECT * FROM tbl_tracked_players WHERE subscription_id=? AND game_char_id=?", sub_id, char_id)
        row = c.fetchone()
        cols = [d[0] for d in c.description]
        return dict(zip(cols, row))

    def update_trust_score(self, player_id: int, delta: int):
        conn = self._conn()
        conn.cursor().execute("""
            UPDATE tbl_tracked_players
            SET trust_score = CASE
                WHEN trust_score + ? > 100 THEN 100
                WHEN trust_score + ? < 0 THEN 0
                ELSE trust_score + ?
            END
            WHERE id=?
        """, delta, delta, delta, player_id)
        conn.commit()

    def get_players(self, sub_id: int, flagged_only: bool = False, limit: int = 100) -> List[Dict]:
        c = self._conn().cursor()
        query = f"SELECT TOP({limit}) * FROM tbl_tracked_players WHERE subscription_id=?"
        params = [sub_id]
        if flagged_only:
            query += " AND is_flagged=1"
        query += " ORDER BY last_seen_at DESC"
        c.execute(query, params)
        cols = [d[0] for d in c.description]
        return [dict(zip(cols, row)) for row in c.fetchall()]

    # â”€â”€ Sessions â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

    def start_session(self, player_id: int, ip: str, hwid: str,
                      client_version: str, guard_version: str) -> int:
        import uuid
        token = hashlib.sha256(f"{player_id}{ip}{time.time()}{uuid.uuid4()}".encode()).hexdigest()
        conn = self._conn()
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO tbl_player_sessions
              (tracked_player_id, session_token, ip_address, hwid_hash, client_version, guard_version)
            VALUES (?,?,?,?,?,?)
        """, player_id, token, ip, hwid, client_version, guard_version)
        conn.commit()
        cursor.execute("SELECT @@IDENTITY")
        return cursor.fetchone()[0]

    def end_session(self, session_id: int, reason: str = "normal"):
        conn = self._conn()
        conn.cursor().execute("""
            UPDATE tbl_player_sessions
            SET ended_at=GETDATE(),
                duration_s=DATEDIFF(SECOND, started_at, GETDATE()),
                disconnect_reason=?
            WHERE id=?
        """, reason, session_id)
        conn.commit()

    # â”€â”€ Economy â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

    def log_economy_anomaly(self, sub_id: int, player_id: int, anomaly_type: str,
                             description: str, gold_before: int = None,
                             gold_after: int = None) -> int:
        conn = self._conn()
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO tbl_economy_anomalies
              (subscription_id, tracked_player_id, anomaly_type, description, gold_before, gold_after)
            VALUES (?,?,?,?,?,?)
        """, sub_id, player_id, anomaly_type, description, gold_before, gold_after)
        conn.commit()
        cursor.execute("SELECT @@IDENTITY")
        return cursor.fetchone()[0]

    # â”€â”€ Signatures â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

    def get_active_signatures(self) -> List[Dict]:
        c = self._conn().cursor()
        c.execute("SELECT * FROM tbl_cheat_signatures WHERE is_active=1")
        cols = [d[0] for d in c.description]
        return [dict(zip(cols, row)) for row in c.fetchall()]

    def upsert_signature(self, name: str, category: str, data: str,
                          severity: str, version: str) -> bool:
        conn = self._conn()
        c = conn.cursor()
        c.execute("SELECT id FROM tbl_cheat_signatures WHERE name=?", name)
        existing = c.fetchone()
        if existing:
            c.execute(
                "UPDATE tbl_cheat_signatures SET signature_data=?, severity=?, version=?, updated_at=GETDATE() WHERE name=?",
                data, severity, version, name
            )
        else:
            c.execute(
                "INSERT INTO tbl_cheat_signatures (name, category, signature_data, severity, version) VALUES (?,?,?,?,?)",
                name, category, data, severity, version
            )
        conn.commit()
        return True

    # â”€â”€ Stats â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

    def get_dashboard_stats(self, sub_id: int) -> Dict:
        """High-level metrics for dashboard cards.

        - Uses guard DB for bans/detections.
        - Attempts shard DB online count (best-effort) when connection config exists.
        """
        c = self._conn().cursor()
        stats: Dict[str, Any] = {}

        c.execute("SELECT COUNT(*) FROM tbl_bans WHERE subscription_id=? AND is_active=1", sub_id)
        stats["active_bans"] = int((c.fetchone() or [0])[0] or 0)

        c.execute(
            """
            SELECT COUNT(*) FROM tbl_detection_events
            WHERE subscription_id=? AND detected_at >= DATEADD(HOUR, -24, SYSUTCDATETIME())
            """,
            sub_id,
        )
        stats["detections_24h"] = int((c.fetchone() or [0])[0] or 0)

        c.execute(
            """
            SELECT COUNT(*) FROM tbl_detection_events
            WHERE subscription_id=? AND severity='critical'
              AND detected_at >= DATEADD(HOUR, -24, SYSUTCDATETIME())
            """,
            sub_id,
        )
        stats["critical_24h"] = int((c.fetchone() or [0])[0] or 0)

        c.execute("SELECT COUNT(*) FROM tbl_tracked_players WHERE subscription_id=? AND is_flagged=1", sub_id)
        stats["flagged_players"] = int((c.fetchone() or [0])[0] or 0)

        c.execute("SELECT AVG(CAST(trust_score AS FLOAT)) FROM tbl_tracked_players WHERE subscription_id=?", sub_id)
        row = c.fetchone()
        stats["avg_trust_score"] = round(float(row[0]), 1) if row and row[0] is not None else 0

        c.execute("SELECT COUNT(*) FROM tbl_economy_anomalies WHERE subscription_id=? AND status='pending'", sub_id)
        stats["pending_economy_anomalies"] = int((c.fetchone() or [0])[0] or 0)

        # Guard-side online (sessions not ended)
        c.execute("SELECT COUNT(*) FROM tbl_player_sessions WHERE ended_at IS NULL")
        stats["guard_sessions_online"] = int((c.fetchone() or [0])[0] or 0)

        # Live online from shard DB (best-effort)
        online = self.get_live_online_count(sub_id)
        if online is not None:
            stats["online_players"] = online
        else:
            stats["online_players"] = stats["guard_sessions_online"]

        return stats

    def get_live_online_count(self, sub_id: int) -> Optional[int]:
        """Best-effort online count from the shard DB.

        Tries common SRO tables: _ShardCurrentUser, _PlayerOnline.
        Returns None if shard DB isn't configured/reachable or table isn't found.
        """
        try:
            shard_conn = pool.get_game_connection(sub_id, "shard")
            if not shard_conn:
                return None
            cur = shard_conn.cursor()
            if _table_exists(shard_conn, "_ShardCurrentUser"):
                cur.execute("SELECT COUNT(*) FROM [_ShardCurrentUser]")
                return int((cur.fetchone() or [0])[0] or 0)
            if _table_exists(shard_conn, "_PlayerOnline"):
                cur.execute("SELECT COUNT(*) FROM [_PlayerOnline]")
                return int((cur.fetchone() or [0])[0] or 0)
            return None
        except Exception:
            return None


repo = GuardRepository(pool)


# ──────────────────────────────────────────────
# OPTIONAL: GAME DB COLUMN MAPPING + BAN SYNC
#
# Some Silkroad server file-sets customize table/column names.
# To keep the admin panel functional across variants, we store a per-subscription
# mapping JSON in tbl_subscription_feature_flags (feature_key='db_mapping').
#
# The mapping is OPTIONAL. If not present, code will try safe auto-detection.
#
# Example mapping JSON:
# {
#   "account": {
#     "user_table": "TB_User",
#     "user_login_col": "StrUserID",
#     "user_jid_col": "JID",
#     "ban_table": "_Punishment",
#     "ban_userid_col": "StrUserID",
#     "ban_reason_col": "Description",
#     "ban_start_col": "StartTime",
#     "ban_end_col": "EndTime"
#   }
# }
# ──────────────────────────────────────────────

def _safe_json_loads(s: Optional[str]) -> Dict[str, Any]:
    try:
        if not s:
            return {}
        return json.loads(s)
    except Exception:
        return {}


def _table_exists(conn: pyodbc.Connection, table_name: str) -> bool:
    if not table_name:
        return False
    c = conn.cursor()
    c.execute("SELECT 1 FROM sys.objects WHERE object_id = OBJECT_ID(?) AND type='U'", table_name)
    return c.fetchone() is not None


def _get_table_columns(conn: pyodbc.Connection, table_name: str) -> Dict[str, str]:
    """Return mapping of lowercase->original column name for a table."""
    c = conn.cursor()
    c.execute(
        """
        SELECT c.name
        FROM sys.columns c
        JOIN sys.objects o ON o.object_id = c.object_id
        WHERE o.object_id = OBJECT_ID(?)
        """,
        table_name,
    )
    cols = {}
    for (name,) in c.fetchall():
        cols[str(name).lower()] = str(name)
    return cols


def _pick_first(cols_lc_to_real: Dict[str, str], candidates: List[str]) -> Optional[str]:
    for c in candidates:
        k = c.lower()
        if k in cols_lc_to_real:
            return cols_lc_to_real[k]
    return None


def _get_db_mapping(sub_id: int) -> Dict[str, Any]:
    """Fetch per-subscription mapping JSON."""
    try:
        c = pool.get_guard_connection().cursor()
        c.execute(
            """
            SELECT config_json
            FROM tbl_subscription_feature_flags
            WHERE subscription_id=? AND feature_key='db_mapping'
            """,
            sub_id,
        )
        row = c.fetchone()
        return _safe_json_loads(row[0] if row else None)
    except Exception:
        return {}


def _resolve_account_jid(account_conn: pyodbc.Connection, mapping: Dict[str, Any], account_name: str) -> Optional[int]:
    """Best-effort resolve of account JID/UserJID from the account database."""
    if not account_name:
        return None

    acct = mapping.get("account", {}) if isinstance(mapping, dict) else {}
    user_table = acct.get("user_table") or "TB_User"
    if not _table_exists(account_conn, user_table):
        # Try common alternates
        for t in ("_Account", "Account", "Users", "User", "TB_Users"):
            if _table_exists(account_conn, t):
                user_table = t
                break
        else:
            return None

    cols = _get_table_columns(account_conn, user_table)
    login_col = acct.get("user_login_col") or _pick_first(cols, ["StrUserID", "UserID", "Username", "ID", "Email"])
    jid_col = acct.get("user_jid_col") or _pick_first(cols, ["JID", "UserJID", "ID", "UserID"])
    if not login_col or not jid_col:
        return None

    q = f"SELECT TOP 1 {_quote_ident(jid_col)} FROM {_quote_ident(user_table)} WHERE {_quote_ident(login_col)} = ?"
    cur = account_conn.cursor()
    try:
        cur.execute(q, account_name)
        r = cur.fetchone()
        return int(r[0]) if r and r[0] is not None else None
    except Exception:
        return None


def _sync_account_ban_to_sro(sub_id: int, ban_type: str, account_name: str, reason: str, expires_at: Optional[datetime.datetime]):
    """Best-effort: write an account/temp_account ban into the game ACCOUNT DB tables."""
    account_conn = pool.get_game_connection(sub_id, "account")
    if not account_conn:
        return

    mapping = _get_db_mapping(sub_id)
    acct = mapping.get("account", {}) if isinstance(mapping, dict) else {}

    # Prefer _Punishment when present; fallback to _BlockedUser.
    ban_table = acct.get("ban_table") or ("_Punishment" if _table_exists(account_conn, "_Punishment") else "_BlockedUser")
    if not _table_exists(account_conn, ban_table):
        return

    cols = _get_table_columns(account_conn, ban_table)

    # Candidate columns across common SRO file-sets
    ban_userid_col = acct.get("ban_userid_col") or _pick_first(cols, ["StrUserID", "UserID", "Username", "ID"])
    ban_userjid_col = acct.get("ban_userjid_col") or _pick_first(cols, ["UserJID", "JID"])
    ban_reason_col = acct.get("ban_reason_col") or _pick_first(cols, ["Description", "Reason", "Desc", "Cause"])
    ban_start_col = acct.get("ban_start_col") or _pick_first(cols, ["StartTime", "StartDate", "BlockedDate", "CreatedAt", "InsertedAt"])
    ban_end_col = acct.get("ban_end_col") or _pick_first(cols, ["EndTime", "EndDate", "ExpireDate", "ExpiresAt"])

    # Times
    now = datetime.datetime.utcnow()
    end = expires_at

    # Resolve JID if needed/possible
    jid_val = None
    if ban_userjid_col:
        jid_val = _resolve_account_jid(account_conn, mapping, account_name)

    # Build insert columns dynamically (only include columns that exist)
    insert_cols = []
    insert_vals = []

    def add(col: Optional[str], val):
        if col:
            insert_cols.append(_quote_ident(col))
            insert_vals.append(val)

    add(ban_userid_col, account_name)
    add(ban_userjid_col, jid_val)
    add(ban_reason_col, reason)
    add(ban_start_col, now)
    add(ban_end_col, end)

    if not insert_cols:
        return

    placeholders = ",".join(["?"] * len(insert_cols))
    sql = f"INSERT INTO {_quote_ident(ban_table)} ({','.join(insert_cols)}) VALUES ({placeholders})"
    try:
        account_conn.cursor().execute(sql, *insert_vals)
        account_conn.commit()
    except Exception as e:
        log.warning(f"Account ban sync skipped/failed (table={ban_table}): {e}")



# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# DETECTION ENGINE
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

class DetectionEngine:
    """
    Core detection logic. Processes events from guard agents and
    applies rules to determine if action should be taken.
    """

    def __init__(self, repo: GuardRepository):
        self.repo = repo
        self._signatures = []
        self._sig_refresh_time = 0

    def _load_signatures(self):
        """Refresh signature cache every 5 minutes."""
        if time.time() - self._sig_refresh_time > 300:
            self._signatures = self.repo.get_active_signatures()
            self._sig_refresh_time = time.time()

    def process_session_start(self, sub_id: int, char_id: int, char_name: str,
                               account_name: str, ip: str, hwid_hash: str,
                               client_version: str, guard_version: str) -> Dict[str, Any]:
        """
        Called when a player connects. Checks bans, shared blacklist, VPN, etc.
        Returns dict with 'allow': True/False and 'reason' if rejected.
        """
        # Check active bans
        ban = self.repo.is_banned(sub_id, hwid_hash=hwid_hash, ip=ip, account=account_name)
        if ban:
            log.info(f"Blocked banned player: {char_name} | ban_type={ban['ban_type']}")
            return {"allow": False, "reason": f"You are banned: {ban['reason']}"}

        # Get/create player record
        player = self.repo.get_or_create_player(sub_id, char_id, char_name, account_name, hwid_hash)
        session_id = self.repo.start_session(player["id"], ip, hwid_hash, client_version, guard_version)

        return {
            "allow": True,
            "player_id": player["id"],
            "session_id": session_id,
            "trust_score": player["trust_score"]
        }

    def process_movement(self, sub_id: int, session_id: int, player_id: int,
                          from_x: float, from_y: float, to_x: float, to_y: float,
                          elapsed_ms: int, max_speed: float) -> Optional[Dict]:
        """
        Validate movement for speed hacking.
        max_speed: max units/ms for this character (calculated from stats + buffs by caller).
        """
        import math
        dist = math.sqrt((to_x - from_x)**2 + (to_y - from_y)**2)
        max_possible = max_speed * elapsed_ms
        if max_possible < 1:
            max_possible = 1
        overshoot = dist / max_possible

        if overshoot > 1.15:  # configurable threshold
            event_id = self.repo.log_detection(
                sub_id, session_id, player_id, "speed_hack",
                "critical" if overshoot > 5 else "warning",
                min(100, int(overshoot * 10)),
                f"Speed violation: {overshoot:.2f}Ã— max speed",
                raw_data={"from": [from_x, from_y], "to": [to_x, to_y],
                          "dist": dist, "max": max_possible, "overshoot": overshoot,
                          "elapsed_ms": elapsed_ms}
            )
            self.repo.update_trust_score(player_id, -10)
            return {"flagged": True, "event_id": event_id, "overshoot": overshoot}
        return None

    def process_damage(self, sub_id: int, session_id: int, player_id: int,
                        damage: int, max_damage: int, skill_id: int = None) -> Optional[Dict]:
        """Validate combat damage against theoretical maximum."""
        if damage > max_damage:
            overshoot = damage / max_damage
            event_id = self.repo.log_detection(
                sub_id, session_id, player_id, "damage_invalid",
                "critical", min(100, int(overshoot * 20)),
                f"Damage hack: dealt {damage}, max possible {max_damage} ({overshoot:.2f}Ã—)",
                raw_data={"damage": damage, "max_damage": max_damage,
                          "overshoot": overshoot, "skill_id": skill_id},
                auto_actioned=True, action_taken="kick"
            )
            return {"flagged": True, "event_id": event_id}
        return None

    def process_client_scan(self, sub_id: int, session_id: int, player_id: int,
                             process_list: List[str], loaded_dlls: List[str],
                             file_hashes: Dict[str, str]) -> List[Dict]:
        """
        Process client-side scan results from the guard agent.
        Returns list of violations found.
        """
        self._load_signatures()
        violations = []

        # Check process list against signatures
        for proc in process_list:
            for sig in self._signatures:
                if sig["category"] == "process" and sig["signature_data"].lower() in proc.lower():
                    event_id = self.repo.log_detection(
                        sub_id, session_id, player_id, "cheat_process",
                        "critical", 98,
                        f"Cheat process detected: {sig['name']} ({proc})",
                        auto_actioned=True, action_taken="kick"
                    )
                    self.repo.update_trust_score(player_id, -30)
                    violations.append({"type": "cheat_process", "match": sig["name"], "event_id": event_id})

        # Check loaded DLLs against memory signatures
        for dll in loaded_dlls:
            for sig in self._signatures:
                if sig["category"] == "dll" and sig["signature_data"].lower() in dll.lower():
                    event_id = self.repo.log_detection(
                        sub_id, session_id, player_id, "dll_injection",
                        "critical", 95,
                        f"Unauthorized DLL detected: {dll}",
                        auto_actioned=True, action_taken="kick"
                    )
                    violations.append({"type": "dll_injection", "dll": dll, "event_id": event_id})

        return violations

    def process_input_sample(self, sub_id: int, session_id: int, player_id: int,
                              intervals: List[int]) -> Optional[Dict]:
        """Analyze attack interval distribution for bot-like regularity."""
        if len(intervals) < 10:
            return None
        import statistics
        stddev = statistics.stdev(intervals) if len(intervals) > 1 else 0
        if stddev < 8.0 and sum(intervals) > 0:
            event_id = self.repo.log_detection(
                sub_id, session_id, player_id, "bot_packet_rate",
                "warning", min(95, max(50, int(100 - stddev * 5))),
                f"Suspiciously uniform attack intervals (Ïƒ={stddev:.1f}ms)",
                raw_data={"stddev": stddev, "sample_size": len(intervals),
                          "mean": statistics.mean(intervals)}
            )
            self.repo.update_trust_score(player_id, -5)
            return {"flagged": True, "stddev": stddev, "event_id": event_id}
        return None


engine = DetectionEngine(repo)


# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# SIGNATURE UPDATER
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

class SignatureUpdater:
    """Periodically fetches signature updates from tbag CDN."""

    def __init__(self, repo: GuardRepository):
        self.repo = repo

    def update(self, sub_id: int = None):
        try:
            import requests
            url = Config.SIGNATURE_CDN_URL
            if not url or not str(url).startswith(("http://", "https://")):
                log.warning("Signature update skipped: SIGNATURE_CDN_URL is not set/invalid.")
                return
            resp = requests.get(Config.SIGNATURE_CDN_URL, timeout=10)
            if resp.status_code != 200:
                log.warning(f"Signature CDN returned {resp.status_code}")
                return
            data = resp.json()
            added = 0
            for sig in data.get("signatures", []):
                if self.repo.upsert_signature(
                    sig["name"], sig["category"],
                    sig["data"], sig["severity"], data.get("version", "latest")
                ):
                    added += 1
            log.info(f"Signature update complete: {added} signatures processed, version={data.get('version')}")
        except Exception as e:
            log.error(f"Signature update failed: {e}")


updater = SignatureUpdater(repo)


# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# REST API â€” Admin Panel Backend
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

app = Flask("tbag_guard_api")

@app.route("/", methods=["GET"])
def index():
    # Serve the dashboard by default for convenience.
    # (Users often browse to the root URL.)
    return redirect("/dashboard", code=302)


@app.route("/health", methods=["GET"])
def health():
    return {"ok": True, "service": "tbag_guard"}, 200

@app.route("/api/health", methods=["GET"])
def api_health():
    return jsonify({"ok": True, "service": "tbag_guard"}), 200

CORS(app, resources={r"/api/*": {"origins": "*"}})


def require_auth(f):
    """JWT auth decorator for all protected endpoints."""
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get("Authorization", "").replace("Bearer ", "")
        if not token:
            return jsonify({"error": "No authorization token"}), 401
        try:
            payload = jwt.decode(token, Config.JWT_SECRET, algorithms=["HS256"])
            g.sub_id = payload["sub_id"]
            g.admin_id = payload["admin_id"]
            g.role = payload["role"]
        except jwt.ExpiredSignatureError:
            return jsonify({"error": "Token expired"}), 401
        except jwt.InvalidTokenError:
            return jsonify({"error": "Invalid token"}), 401
        return f(*args, **kwargs)
    return decorated


def require_role(*roles):
    """Role-check decorator."""
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if g.get("role") not in roles:
                return jsonify({"error": "Insufficient permissions"}), 403
            return f(*args, **kwargs)
        return decorated
    return decorator


# â”€â”€ AUTH â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

@app.route("/api/v1/auth/login", methods=["POST"])
def login():
    data = request.json or {}
    license_key = data.get("license_key", "").strip()
    username = data.get("username", "").strip()
    password = data.get("password", "").strip()

    if not all([license_key, username, password]):
        return jsonify({"error": "Missing credentials"}), 400

    sub = repo.verify_license(license_key)
    if not sub:
        return jsonify({"error": "Invalid or expired license key"}), 401

    user = repo.get_admin_user(sub["id"], username)
    if not user:
        return jsonify({"error": "User not found"}), 401

    if not bcrypt.checkpw(password.encode(), user["password_hash"].encode()):
        return jsonify({"error": "Invalid password"}), 401

    repo.update_last_login(user["id"], request.remote_addr)

    token = jwt.encode({
        "sub_id": sub["id"],
        "admin_id": user["id"],
        "role": user["role"],
        "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=Config.JWT_EXPIRY_HOURS)
    }, Config.JWT_SECRET, algorithm="HS256")

    return jsonify({
        "token": token,
        "role": user["role"],
        "username": username,
        "subscription": {
            "plan": sub["plan"],
            "server_name": sub["server_name"],
            "max_slots": sub["max_online_slots"]
        }
    })


@app.route("/api/v1/auth/test-connection", methods=["POST"])
def test_connection_endpoint():
    """Test SQL connection from the dashboard connection page."""
    data = request.json or {}
    result = pool.test_connection(
        data.get("host", ""), int(data.get("port", 1433)),
        data.get("user", ""), data.get("password", ""),
        data.get("database", "master")
    )
    return jsonify(result)


@app.route("/api/v1/auth/save-connection", methods=["POST"])
@require_auth
@require_role("owner", "admin")
def save_connection():
    """
    Save one or more SQL connection profiles for a subscription.

    Supports multiple connections per subscription:
      - If `connection_id` is provided, updates that record.
      - Otherwise inserts a new record.

    Users may name their databases anything; we store the DB names per category:
      - game_db, shard_db, account_db, log_db (optional)
    """
    data = request.json or {}

    # Required fields
    host = (data.get("host") or "").strip()
    port = int(data.get("port") or 1433)
    user = (data.get("user") or "").strip()
    password_plain = data.get("password") or ""

    # DB names are user-defined; we do NOT enforce any naming convention.
    game_db = (data.get("game_db") or "").strip()
    shard_db = (data.get("shard_db") or "").strip()
    account_db = (data.get("account_db") or "").strip()
    log_db = (data.get("log_db") or data.get("shardlog_db") or "").strip() or None

    # Optional UI label and connection id
    label = (data.get("label") or "Main Server").strip()
    connection_id = data.get("connection_id")

    if not host or not user or not game_db or not shard_db or not account_db:
        return jsonify({
            "error": "Missing required fields",
            "required": ["host", "user", "game_db", "shard_db", "account_db"],
        }), 400

    enc_pass = pool.encrypt_password(password_plain)

    conn = pool.get_guard_connection()
    cursor = conn.cursor()

    if connection_id:
        # Update an existing connection profile
        cursor.execute("""
            UPDATE tbl_server_connections
               SET label=?,
                   sql_host=?, sql_port=?, sql_username=?, sql_password_enc=?,
                   game_db_name=?, shard_db_name=?, account_db_name=?, log_db_name=?,
                   connection_status='testing',
                   updated_at=GETDATE()
             WHERE id=? AND subscription_id=?;
        """,
        label,
        host, port, user, enc_pass,
        game_db, shard_db, account_db, log_db,
        int(connection_id), g.sub_id)
    else:
        # Insert a new connection profile
        cursor.execute("""
            INSERT INTO tbl_server_connections
                (subscription_id, label, sql_host, sql_port, sql_username, sql_password_enc,
                 game_db_name, shard_db_name, account_db_name, log_db_name,
                 connection_status, created_at, updated_at)
            VALUES
                (?, ?, ?, ?, ?, ?,
                 ?, ?, ?, ?,
                 'testing', GETDATE(), GETDATE());
        """,
        g.sub_id, label, host, port, user, enc_pass,
        game_db, shard_db, account_db, log_db)

        # Return the new ID for UI convenience
        cursor.execute("SELECT SCOPE_IDENTITY();")
        connection_id = int(cursor.fetchone()[0])

    conn.commit()

    return jsonify({"success": True, "connection_id": int(connection_id)})

@app.route("/api/v1/auth/connections", methods=["GET"])
@require_auth
@require_role("owner", "admin", "gm", "viewer")
def list_connections():
    """List saved SQL connection profiles for this subscription."""
    conn = pool.get_guard_connection()
    c = conn.cursor()
    c.execute("""
        SELECT id, label, sql_host, sql_port, sql_username,
               game_db_name, shard_db_name, account_db_name, log_db_name,
               connection_status, last_connected_at, last_error, created_at, updated_at
          FROM tbl_server_connections
         WHERE subscription_id=?
         ORDER BY updated_at DESC;
    """, g.sub_id)
    rows = c.fetchall()
    cols = [d[0] for d in c.description]
    return jsonify([dict(zip(cols, r)) for r in rows])




#

# â”€â”€ DASHBOARD â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

@app.route("/api/v1/dashboard/stats", methods=["GET"])
@require_auth
def dashboard_stats():
    return jsonify(repo.get_dashboard_stats(g.sub_id))


# ------------------------------------------------------------
# Health + live server status (dashboard realtime)
# ------------------------------------------------------------

@app.route("/api/health", methods=["GET"])
def api_health_legacy():
    # Some builds ping /api/health.
    return jsonify({"ok": True, "service": "tbag_guard", "time_utc": datetime.datetime.utcnow().isoformat() + "Z"})


@app.route("/api/v1/health", methods=["GET"])
def api_health():
    return jsonify({"ok": True, "service": "tbag_guard", "time_utc": datetime.datetime.utcnow().isoformat() + "Z"})


@app.route("/api/v1/server/status", methods=["GET"])
@require_auth
def server_status():
    """Live status used by the dashboard for realtime counters."""
    sub_id = g.sub_id
    out: Dict[str, Any] = {
        "time_utc": datetime.datetime.utcnow().isoformat() + "Z",
        "subscription_id": sub_id,
        "guard_db": True,
    }

    # Last saved server connection row (best effort)
    try:
        gc = pool.get_guard_connection().cursor()
        gc.execute(
            """
            SELECT TOP 1 id, sql_host, sql_port, game_db_name, shard_db_name, account_db_name, log_db_name,
                   connection_status, last_error, updated_at
            FROM tbl_server_connections
            WHERE subscription_id=?
            ORDER BY updated_at DESC
            """,
            sub_id,
        )
        row = gc.fetchone()
        if row:
            out["server_connection"] = {
                "id": int(row[0]),
                "sql_host": row[1],
                "sql_port": int(row[2]),
                "game_db_name": row[3],
                "shard_db_name": row[4],
                "account_db_name": row[5],
                "log_db_name": row[6],
                "status": row[7],
                "last_error": row[8],
                "updated_at": str(row[9]) if row[9] is not None else None,
            }
        else:
            out["server_connection"] = None
    except Exception as e:
        out["server_connection"] = None
        out["guard_db"] = False
        out["guard_db_error"] = str(e)

    # Live online count from shard DB (if configured)
    try:
        out["online_players"] = repo.get_live_online_count(sub_id)
    except Exception:
        out["online_players"] = None

    return jsonify(out)


@app.route("/api/v1/dashboard/feed", methods=["GET"])
@require_auth
def threat_feed():
    limit = request.args.get("limit", 50, type=int)
    severity = request.args.get("severity")
    events = repo.get_recent_detections(g.sub_id, limit, severity)
    return jsonify({"events": events})


# â”€â”€ BANS â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

@app.route("/api/v1/bans", methods=["GET"])
@require_auth
def get_bans():
    ban_type = request.args.get("type")
    bans = repo.get_active_bans(g.sub_id, ban_type)
    return jsonify({"bans": bans})


@app.route("/api/v1/bans", methods=["POST"])
@require_auth
@require_role("owner", "admin", "gm")
def issue_ban():
    data = request.json or {}
    ban_id = repo.issue_ban(
        sub_id=g.sub_id,
        ban_type=data["ban_type"],
        target=data["target"],
        reason=data["reason"],
        category=data.get("category", "manual"),
        severity=data.get("severity", "temp_ban"),
        issued_by=g.admin_id,
        expires_hours=data.get("expires_hours"),
        char_name=data.get("char_name"),
        account_name=data.get("account_name")
    )

    # Optional: sync bans to the game ACCOUNT database if possible.
    # This is best-effort and will not fail the API call if sync fails.
    try:
        if data.get("sync_game", True) and data.get("ban_type") in ("account", "temp_account"):
            expires_hours = data.get("expires_hours")
            expires_at = None
            if expires_hours:
                try:
                    expires_at = datetime.datetime.utcnow() + datetime.timedelta(hours=int(expires_hours))
                except Exception:
                    expires_at = None
            _sync_account_ban_to_sro(g.sub_id, data.get("ban_type"), data.get("target"), data.get("reason"), expires_at)
    except Exception as _e:
        log.warning(f"Ban sync failed/skipped: {_e}")

    return jsonify({"success": True, "ban_id": ban_id})


@app.route("/api/v1/bans/<int:ban_id>/lift", methods=["POST"])
@require_auth
@require_role("owner", "admin")
def lift_ban(ban_id: int):
    data = request.json or {}
    repo.lift_ban(ban_id, g.admin_id, data.get("reason", "Manual lift"))
    return jsonify({"success": True})


# â”€â”€ PLAYERS â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

@app.route("/api/v1/players", methods=["GET"])
@require_auth
def get_players():
    flagged = request.args.get("flagged", "false").lower() == "true"
    players = repo.get_players(g.sub_id, flagged_only=flagged)
    return jsonify({"players": players})


# â”€â”€ DETECTION CONFIG â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

@app.route("/api/v1/config/detection", methods=["GET"])
@require_auth
def get_detection_config():
    c = pool.get_guard_connection().cursor()
    c.execute("SELECT * FROM tbl_detection_config WHERE subscription_id=?", g.sub_id)
    row = c.fetchone()
    if row:
        cols = [d[0] for d in c.description]
        return jsonify(dict(zip(cols, row)))
    return jsonify({})


@app.route("/api/v1/config/detection", methods=["PUT"])
@require_auth
@require_role("owner", "admin")
def update_detection_config():
    data = request.json or {}
    conn = pool.get_guard_connection()
    fields = ", ".join([f"{k}=?" for k in data.keys()])
    values = list(data.values()) + [g.sub_id]
    conn.cursor().execute(f"UPDATE tbl_detection_config SET {fields} WHERE subscription_id=?", *values)
    conn.commit()
    return jsonify({"success": True})


# ──────────────────────────────────────────────
# DB Mapping Config (optional)
# Stores JSON in tbl_subscription_feature_flags with feature_key='db_mapping'
# ──────────────────────────────────────────────

@app.route("/api/v1/config/db-mapping", methods=["GET"])
@require_auth
@require_role("owner", "admin")
def get_db_mapping():
    conn = pool.get_guard_connection()
    c = conn.cursor()
    c.execute(
        "SELECT config_json FROM tbl_subscription_feature_flags WHERE subscription_id=? AND feature_key='db_mapping'",
        g.sub_id,
    )
    row = c.fetchone()
    return jsonify(_safe_json_loads(row[0] if row else None))


@app.route("/api/v1/config/db-mapping", methods=["PUT"])
@require_auth
@require_role("owner", "admin")
def put_db_mapping():
    mapping = request.json or {}
    # Store as JSON text
    mapping_json = json.dumps(mapping, ensure_ascii=False)
    conn = pool.get_guard_connection()
    conn.cursor().execute(
        """
        MERGE tbl_subscription_feature_flags AS target
        USING (SELECT ? AS subscription_id, 'db_mapping' AS feature_key) AS source
        ON (target.subscription_id=source.subscription_id AND target.feature_key=source.feature_key)
        WHEN MATCHED THEN UPDATE SET enabled=1, config_json=?
        WHEN NOT MATCHED THEN INSERT (subscription_id, feature_key, enabled, config_json)
            VALUES (?,?,1,?);
        """,
        g.sub_id, mapping_json,
        g.sub_id, "db_mapping", mapping_json,
    )
    conn.commit()
    _audit("DB_MAPPING_UPDATE", "db_mapping", mapping)
    return jsonify({"success": True})


# â”€â”€ ECONOMY â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

@app.route("/api/v1/economy/anomalies", methods=["GET"])
@require_auth
def get_economy_anomalies():
    c = pool.get_guard_connection().cursor()
    c.execute("""
        SELECT ea.*, tp.char_name FROM tbl_economy_anomalies ea
        LEFT JOIN tbl_tracked_players tp ON ea.tracked_player_id = tp.id
        WHERE ea.subscription_id=? ORDER BY ea.detected_at DESC
    """, g.sub_id)
    cols = [d[0] for d in c.description]
    return jsonify({"anomalies": [dict(zip(cols, r)) for r in c.fetchall()]})


# â”€â”€ SIGNATURES â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

@app.route("/api/v1/signatures", methods=["GET"])
@require_auth
def get_signatures():
    sigs = repo.get_active_signatures()
    return jsonify({"signatures": sigs})


@app.route("/api/v1/signatures/update", methods=["POST"])
@require_auth
@require_role("owner", "admin")
def force_signature_update():
    threading.Thread(target=updater.update, args=(g.sub_id,), daemon=True).start()
    return jsonify({"success": True, "message": "Update initiated in background"})


# â”€â”€ GUARD AGENT ENDPOINT â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

@app.route("/api/v1/agent/report", methods=["POST"])
def agent_report():
    """
    Called by the guard client agent to report scan results.
    Authenticated via license_key + HMAC.
    """
    data = request.json or {}
    license_key = data.get("license_key", "")
    sub = repo.verify_license(license_key)
    if not sub:
        return jsonify({"action": "disconnect", "reason": "Invalid license"}), 401

    report_type = data.get("type")
    result = {"action": "none"}

    if report_type == "session_start":
        result = engine.process_session_start(
            sub["id"], data["char_id"], data["char_name"],
            data["account_name"], request.remote_addr,
            data.get("hwid_hash"), data.get("client_version"),
            data.get("guard_version")
        )
        if not result["allow"]:
            result["action"] = "disconnect"

    elif report_type == "scan_result":
        violations = engine.process_client_scan(
            sub["id"], data["session_id"], data["player_id"],
            data.get("processes", []), data.get("loaded_dlls", []),
            data.get("file_hashes", {})
        )
        if violations:
            result = {"action": "kick", "violations": violations}

    elif report_type == "movement":
        violation = engine.process_movement(
            sub["id"], data["session_id"], data["player_id"],
            data["from_x"], data["from_y"], data["to_x"], data["to_y"],
            data["elapsed_ms"], data["max_speed"]
        )
        if violation:
            result = {"action": "flag", "violation": violation}

    elif report_type == "damage":
        violation = engine.process_damage(
            sub["id"], data["session_id"], data["player_id"],
            data["damage"], data["max_damage"], data.get("skill_id")
        )
        if violation:
            result = {"action": "kick"}

    elif report_type == "input_sample":
        flag = engine.process_input_sample(
            sub["id"], data["session_id"], data["player_id"],
            data.get("intervals", [])
        )
        if flag:
            result = {"action": "flag"}

    elif report_type == "session_end":
        repo.end_session(data["session_id"], data.get("reason", "normal"))

    return jsonify(result)


# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€


# ──────────────────────────────────────────────
# DASHBOARD STATIC FILE HOSTING (recommended)
# Serve the dashboard from the same origin as the API to avoid CORS/file:// issues.
# ──────────────────────────────────────────────

_DASH_DIR = os.path.dirname(os.path.abspath(__file__))

@app.route("/dashboard", methods=["GET"])
def serve_dashboard():
    return send_from_directory(_DASH_DIR, "dashboard.html")

@app.route("/dashboard.html", methods=["GET"])
def serve_dashboard_alias():
    return send_from_directory(_DASH_DIR, "dashboard.html")


# ──────────────────────────────────────────────
# AUTH BOOTSTRAP (first-time setup)
# Allows creating the initial OWNER user for a subscription (once).
# ──────────────────────────────────────────────

@app.route("/api/v1/auth/bootstrap", methods=["POST"])
def bootstrap_owner():
    data = request.json or {}
    license_key = (data.get("license_key") or "").strip()
    username = (data.get("username") or "").strip()
    password = (data.get("password") or "").strip()
    email = (data.get("email") or "").strip() or "owner@local"
    if not all([license_key, username, password]):
        return jsonify({"error": "Missing license_key/username/password"}), 400

    sub = repo.verify_license(license_key)
    if not sub:
        return jsonify({"error": "Invalid or expired license key"}), 401

    c = pool.get_guard_connection().cursor()
    c.execute("SELECT COUNT(1) FROM tbl_admin_users WHERE subscription_id=? AND is_active=1", sub["id"])
    count = int(c.fetchone()[0] or 0)
    if count > 0:
        return jsonify({"error": "Bootstrap already completed"}), 409

    ok = repo.create_admin_user(sub["id"], username=username, email=email, password=password, role="owner")
    if not ok:
        return jsonify({"error": "Failed to create owner user"}), 500

    return jsonify({"success": True, "message": "Owner user created. You can now login."}), 200


# ──────────────────────────────────────────────
# DB COMMAND EXECUTION (Stored Procedure Runner)
# Lets admins run whitelisted stored procedures in connected DBs (game/shard/account/log/guard).
# For safety, ad-hoc SQL is intentionally not supported here.
# ──────────────────────────────────────────────

def _ensure_command_tables():
    conn = pool.get_guard_connection()
    c = conn.cursor()
    c.execute("""
    IF OBJECT_ID('dbo.tbl_proc_allowlist', 'U') IS NULL
    BEGIN
        CREATE TABLE dbo.tbl_proc_allowlist (
            id INT IDENTITY(1,1) PRIMARY KEY,
            subscription_id INT NOT NULL,
            db_type VARCHAR(20) NOT NULL,
            proc_schema SYSNAME NOT NULL DEFAULT('dbo'),
            proc_name SYSNAME NOT NULL,
            is_enabled BIT NOT NULL DEFAULT(1),
            allowed_roles VARCHAR(100) NULL,
            created_at DATETIME NOT NULL DEFAULT(GETDATE()),
            updated_at DATETIME NULL,
            CONSTRAINT UQ_tbl_proc_allowlist UNIQUE (subscription_id, db_type, proc_schema, proc_name)
        );
    END
    """)
    c.execute("""
    IF OBJECT_ID('dbo.tbl_guard_audit_log', 'U') IS NULL
    BEGIN
        CREATE TABLE dbo.tbl_guard_audit_log (
            id INT IDENTITY(1,1) PRIMARY KEY,
            subscription_id INT NOT NULL,
            admin_id INT NULL,
            role VARCHAR(20) NULL,
            ip VARCHAR(64) NULL,
            action VARCHAR(64) NOT NULL,
            target VARCHAR(256) NULL,
            details_json NVARCHAR(MAX) NULL,
            created_at DATETIME NOT NULL DEFAULT(GETDATE())
        );
    END
    """)
    conn.commit()

def _audit(action: str, target: str = None, details: dict = None):
    try:
        conn = pool.get_guard_connection()
        conn.cursor().execute(
            "INSERT INTO tbl_guard_audit_log (subscription_id, admin_id, role, ip, action, target, details_json) VALUES (?,?,?,?,?,?,?)",
            getattr(g, "sub_id", None),
            getattr(g, "admin_id", None),
            getattr(g, "role", None),
            request.remote_addr,
            action,
            target,
            json.dumps(details) if details else None
        )
        conn.commit()
    except Exception as e:
        log.warning(f"Audit log write failed: {e}")

def _normalize_proc(full_name: str) -> Dict[str, str]:
    n = (full_name or "").strip().replace("[", "").replace("]", "")
    if not n:
        return {"schema": "dbo", "name": ""}
    if "." in n:
        s, p = n.split(".", 1)
        return {"schema": s, "name": p}
    return {"schema": "dbo", "name": n}

def _get_db_connection_for(db_type: str):
    dbt = (db_type or "guard").lower()
    if dbt == "guard":
        return pool.get_guard_connection()
    return pool.get_game_connection(getattr(g, "sub_id", 0), dbt)

def _is_proc_allowed(sub_id: int, db_type: str, schema: str, name: str, role: str) -> bool:
    if role == "owner" and Config.ALLOW_OWNER_ANY_PROC:
        return True
    conn = pool.get_guard_connection()
    c = conn.cursor()
    c.execute(
        "SELECT TOP 1 is_enabled, allowed_roles FROM tbl_proc_allowlist WHERE subscription_id=? AND db_type=? AND proc_schema=? AND proc_name=?",
        sub_id, db_type, schema, name
    )
    row = c.fetchone()
    if not row:
        return False
    if not bool(row[0]):
        return False
    allowed_roles = (row[1] or "").lower().strip()
    if not allowed_roles:
        return role in ("owner", "admin")
    roles = [r.strip() for r in allowed_roles.split(",") if r.strip()]
    return role in roles

def _quote_ident(name: str) -> str:
    name = (name or "").replace("]", "]]")
    return f"[{name}]"

def _exec_stored_proc(conn: pyodbc.Connection, schema: str, name: str, params: dict) -> Dict[str, Any]:
    params = params or {}
    parts = []
    values = []
    for k, v in params.items():
        key = k if str(k).startswith("@") else f"@{k}"
        parts.append(f"{key}=?")
        values.append(v)
    sql = f"EXEC {_quote_ident(schema)}.{_quote_ident(name)} " + (", ".join(parts) if parts else "")
    cur = conn.cursor()
    cur.execute(sql, *values)
    rows = []
    cols = []
    try:
        if cur.description:
            cols = [d[0] for d in cur.description]
            rows = [dict(zip(cols, r)) for r in cur.fetchall()]
    except Exception:
        rows = []
    try:
        while cur.nextset():
            pass
    except Exception:
        pass
    conn.commit()
    return {"columns": cols, "rows": rows, "rowcount": getattr(cur, "rowcount", -1)}

@app.route("/api/v1/db/procedures", methods=["GET"])
@require_auth
@require_role("owner", "admin", "gm")
def list_procedures():
    db_type = request.args.get("db", "guard").lower()
    conn = _get_db_connection_for(db_type)
    if not conn:
        return jsonify({"error": f"No connection available for db '{db_type}'. Save connection first."}), 400

    cur = conn.cursor()
    cur.execute("""
        SELECT s.name AS proc_schema, p.name AS proc_name, p.create_date, p.modify_date
        FROM sys.procedures p
        JOIN sys.schemas s ON p.schema_id = s.schema_id
        ORDER BY s.name, p.name
    """)
    procs = []
    for r in cur.fetchall():
        schema, name, created, modified = r[0], r[1], r[2], r[3]
        allowed = _is_proc_allowed(g.sub_id, db_type, schema, name, g.role)
        procs.append({
            "schema": schema,
            "name": name,
            "full_name": f"{schema}.{name}",
            "created_at": created.isoformat() if hasattr(created, "isoformat") else str(created),
            "updated_at": modified.isoformat() if hasattr(modified, "isoformat") else str(modified),
            "allowed": bool(allowed)
        })
    return jsonify({"db": db_type, "procedures": procs})

@app.route("/api/v1/db/procedures/params", methods=["GET"])
@require_auth
@require_role("owner", "admin", "gm")
def procedure_params():
    db_type = request.args.get("db", "guard").lower()
    proc = _normalize_proc(request.args.get("proc", ""))
    if not proc["name"]:
        return jsonify({"error": "Missing proc"}), 400
    conn = _get_db_connection_for(db_type)
    if not conn:
        return jsonify({"error": f"No connection available for db '{db_type}'."}), 400

    cur = conn.cursor()
    cur.execute("""
        SELECT
            p.name AS param_name,
            t.name AS type_name,
            p.max_length,
            p.precision,
            p.scale,
            p.is_output
        FROM sys.parameters p
        JOIN sys.types t ON p.user_type_id = t.user_type_id
        JOIN sys.objects o ON p.object_id = o.object_id
        JOIN sys.schemas s ON o.schema_id = s.schema_id
        WHERE o.type = 'P' AND s.name = ? AND o.name = ?
        ORDER BY p.parameter_id
    """, proc["schema"], proc["name"])
    params = []
    for r in cur.fetchall():
        params.append({
            "name": r[0],
            "type": r[1],
            "max_length": int(r[2]),
            "precision": int(r[3]),
            "scale": int(r[4]),
            "is_output": bool(r[5]),
        })
    return jsonify({"db": db_type, "proc": f"{proc['schema']}.{proc['name']}", "params": params})

@app.route("/api/v1/db/allowlist", methods=["POST"])
@require_auth
@require_role("owner", "admin")
def upsert_allowlist():
    data = request.json or {}
    db_type = (data.get("db") or "guard").lower()
    proc = _normalize_proc(data.get("proc") or "")
    enabled = bool(data.get("enabled", True))
    allowed_roles = data.get("allowed_roles")
    if not proc["name"]:
        return jsonify({"error": "Missing proc"}), 400

    _ensure_command_tables()
    conn = pool.get_guard_connection()
    conn.cursor().execute("""
        MERGE tbl_proc_allowlist AS target
        USING (SELECT ? AS subscription_id, ? AS db_type, ? AS proc_schema, ? AS proc_name) AS source
        ON (target.subscription_id=source.subscription_id AND target.db_type=source.db_type AND target.proc_schema=source.proc_schema AND target.proc_name=source.proc_name)
        WHEN MATCHED THEN UPDATE SET is_enabled=?, allowed_roles=?, updated_at=GETDATE()
        WHEN NOT MATCHED THEN INSERT (subscription_id, db_type, proc_schema, proc_name, is_enabled, allowed_roles)
                             VALUES (?,?,?,?,?,?);
    """, g.sub_id, db_type, proc["schema"], proc["name"],
         1 if enabled else 0, allowed_roles,
         g.sub_id, db_type, proc["schema"], proc["name"], 1 if enabled else 0, allowed_roles)
    conn.commit()
    _audit("PROC_ALLOWLIST_UPDATE", f"{db_type}:{proc['schema']}.{proc['name']}", {"enabled": enabled, "allowed_roles": allowed_roles})
    return jsonify({"success": True})

@app.route("/api/v1/db/execute", methods=["POST"])
@require_auth
@require_role("owner", "admin", "gm")
def execute_proc():
    data = request.json or {}
    db_type = (data.get("db") or "guard").lower()
    proc = _normalize_proc(data.get("proc") or "")
    params = data.get("params") or {}
    if not proc["name"]:
        return jsonify({"error": "Missing proc"}), 400

    _ensure_command_tables()

    if not _is_proc_allowed(g.sub_id, db_type, proc["schema"], proc["name"], g.role):
        return jsonify({"error": "Procedure is not allowed for your role. Ask the owner to allowlist it."}), 403

    conn = _get_db_connection_for(db_type)
    if not conn:
        return jsonify({"error": f"No connection available for db '{db_type}'."}), 400

    if isinstance(params, dict) and len(params) > 50:
        return jsonify({"error": "Too many parameters"}), 400

    try:
        _audit("PROC_EXECUTE", f"{db_type}:{proc['schema']}.{proc['name']}", {"params": params})
        out = _exec_stored_proc(conn, proc["schema"], proc["name"], params)
        return jsonify({"success": True, "db": db_type, "proc": f"{proc['schema']}.{proc['name']}", "result": out})
    except pyodbc.Error as e:
        log.error(f"Stored proc execute failed: {e}")
        return jsonify({"error": "Execution failed", "details": str(e)}), 500
    except Exception as e:
        log.error(f"Stored proc execute failed: {e}")
        return jsonify({"error": "Execution failed", "details": str(e)}), 500


# Ensure helper tables exist on startup
try:
    _ensure_command_tables()
except Exception as _e:
    log.warning(f"Command tables init skipped/failed: {_e}")


# SCHEDULED TASKS
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

def run_scheduler():
    if schedule is None:
        log.warning("Scheduler disabled: python package 'schedule' is not installed.")
        return
    schedule.every(6).hours.do(updater.update)
    schedule.every(1).hours.do(expire_temp_bans)
    while True:
        schedule.run_pending()
        time.sleep(30)


def expire_temp_bans():
    """Mark expired temp bans as inactive."""
    conn = pool.get_guard_connection()
    cursor = conn.cursor()
    cursor.execute("""
        UPDATE tbl_bans
        SET is_active=0
        WHERE is_active=1 AND expires_at IS NOT NULL AND expires_at <= GETDATE()
    """)
    affected = cursor.rowcount
    conn.commit()
    if affected:
        log.info(f"Expired {affected} temporary ban(s)")


# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# ENTRY POINT
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

if __name__ == "__main__":
    log.info("=" * 60)
    log.info("  tbag Guard Backend Service v3.1.0")
    log.info("=" * 60)

    # Start scheduler in background thread
    scheduler_thread = threading.Thread(target=run_scheduler, daemon=True)
    scheduler_thread.start()
    log.info("Scheduler started")

    # Run initial signature update
    threading.Thread(target=updater.update, daemon=True).start()

    # Start Flask API
    log.info(f"Admin API starting on {Config.API_HOST}:{Config.API_PORT}")
    app.run(host=Config.API_HOST, port=Config.API_PORT, debug=False, threaded=True)







