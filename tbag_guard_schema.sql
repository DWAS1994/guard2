-- ============================================================
--  tbag Guard Database Schema
--  Full Anti-Cheat & Protection Suite for Silkroad Online
--  Compatible with: MySQL 5.7+ / MariaDB 10.3+
--  Install: Run this file against your SQL server
--  tbag Guard will connect to this DB + your game DBs via TCP
-- ============================================================

CREATE DATABASE IF NOT EXISTS `tbag_guard`
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE `tbag_guard`;

-- ============================================================
--  SECTION 1: SUBSCRIPTION & LICENSING
-- ============================================================

CREATE TABLE IF NOT EXISTS `tbl_subscriptions` (
  `id`                INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `license_key`       VARCHAR(64)  NOT NULL UNIQUE COMMENT 'UUID-format key issued on purchase',
  `owner_email`       VARCHAR(255) NOT NULL,
  `owner_username`    VARCHAR(64)  NOT NULL,
  `plan`              ENUM('basic','professional','enterprise') NOT NULL DEFAULT 'basic',
  `status`            ENUM('active','suspended','expired','cancelled') NOT NULL DEFAULT 'active',
  `server_name`       VARCHAR(128) DEFAULT NULL COMMENT 'Friendly label for the server instance',
  `max_online_slots`  INT UNSIGNED NOT NULL DEFAULT 100,
  `purchased_at`      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `expires_at`        DATETIME DEFAULT NULL,
  `last_verified_at`  DATETIME DEFAULT NULL,
  `white_label_name`  VARCHAR(64)  DEFAULT NULL COMMENT 'Enterprise: custom guard display name',
  `notes`             TEXT         DEFAULT NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS `tbl_subscription_feature_flags` (
  `id`               INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `subscription_id`  INT UNSIGNED NOT NULL,
  `feature_key`      VARCHAR(64)  NOT NULL COMMENT 'e.g. behavioral_ai, economy_engine, shared_blacklist',
  `enabled`          TINYINT(1)   NOT NULL DEFAULT 1,
  `config_json`      JSON         DEFAULT NULL COMMENT 'Per-feature tuning parameters',
  FOREIGN KEY (`subscription_id`) REFERENCES `tbl_subscriptions`(`id`) ON DELETE CASCADE,
  UNIQUE KEY `uq_sub_feature` (`subscription_id`, `feature_key`)
) ENGINE=InnoDB;

-- ============================================================
--  SECTION 2: GAME SERVER CONNECTION CONFIG
-- ============================================================

CREATE TABLE IF NOT EXISTS `tbl_server_connections` (
  `id`               INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `subscription_id`  INT UNSIGNED NOT NULL,
  `label`            VARCHAR(128) NOT NULL DEFAULT 'Main Server',
  `sql_host`         VARCHAR(255) NOT NULL COMMENT 'IP or hostname of the game SQL server',
  `sql_port`         SMALLINT UNSIGNED NOT NULL DEFAULT 1433,
  `sql_username`     VARCHAR(128) NOT NULL,
  `sql_password_enc` VARCHAR(512) NOT NULL COMMENT 'AES-256 encrypted password',
  `game_db_name`     VARCHAR(128) NOT NULL COMMENT 'e.g. SRO_VT_GAMEDB',
  `shard_db_name`    VARCHAR(128) NOT NULL COMMENT 'e.g. SRO_VT_SHARDDB',
  `account_db_name`  VARCHAR(128) NOT NULL COMMENT 'e.g. SRO_VT_ACCOUNTDB',
  `log_db_name`      VARCHAR(128) DEFAULT NULL COMMENT 'e.g. SRO_VT_LOGDB',
  `connection_status` ENUM('connected','disconnected','error','testing') NOT NULL DEFAULT 'disconnected',
  `last_connected_at` DATETIME DEFAULT NULL,
  `last_error`       TEXT DEFAULT NULL,
  `created_at`       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at`       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  FOREIGN KEY (`subscription_id`) REFERENCES `tbl_subscriptions`(`id`) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ============================================================
--  SECTION 3: ADMIN PANEL USERS & ROLES
-- ============================================================

CREATE TABLE IF NOT EXISTS `tbl_admin_users` (
  `id`               INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `subscription_id`  INT UNSIGNED NOT NULL,
  `username`         VARCHAR(64)  NOT NULL,
  `email`            VARCHAR(255) NOT NULL,
  `password_hash`    VARCHAR(255) NOT NULL COMMENT 'bcrypt hash',
  `role`             ENUM('owner','admin','gm','viewer') NOT NULL DEFAULT 'gm',
  `two_fa_secret`    VARCHAR(64)  DEFAULT NULL COMMENT 'TOTP secret if 2FA enabled',
  `two_fa_enabled`   TINYINT(1)  NOT NULL DEFAULT 0,
  `last_login_at`    DATETIME DEFAULT NULL,
  `last_login_ip`    VARCHAR(45)  DEFAULT NULL,
  `is_active`        TINYINT(1)  NOT NULL DEFAULT 1,
  `created_at`       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY `uq_sub_username` (`subscription_id`, `username`),
  FOREIGN KEY (`subscription_id`) REFERENCES `tbl_subscriptions`(`id`) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS `tbl_admin_sessions` (
  `id`               VARCHAR(128) PRIMARY KEY COMMENT 'Session token (SHA-256 hash)',
  `admin_user_id`    INT UNSIGNED NOT NULL,
  `ip_address`       VARCHAR(45)  NOT NULL,
  `user_agent`       VARCHAR(512) DEFAULT NULL,
  `created_at`       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `expires_at`       DATETIME NOT NULL,
  `invalidated`      TINYINT(1)  NOT NULL DEFAULT 0,
  FOREIGN KEY (`admin_user_id`) REFERENCES `tbl_admin_users`(`id`) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS `tbl_admin_audit_log` (
  `id`             BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `admin_user_id`  INT UNSIGNED NOT NULL,
  `action`         VARCHAR(128) NOT NULL COMMENT 'e.g. ban_player, update_config, export_report',
  `target_type`    VARCHAR(64)  DEFAULT NULL COMMENT 'e.g. player, config, ban',
  `target_id`      VARCHAR(64)  DEFAULT NULL,
  `details_json`   JSON         DEFAULT NULL,
  `ip_address`     VARCHAR(45)  DEFAULT NULL,
  `performed_at`   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (`admin_user_id`) REFERENCES `tbl_admin_users`(`id`) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ============================================================
--  SECTION 4: PLAYER TRACKING & SESSIONS
-- ============================================================

CREATE TABLE IF NOT EXISTS `tbl_tracked_players` (
  `id`               BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `subscription_id`  INT UNSIGNED NOT NULL,
  `game_char_id`     BIGINT UNSIGNED NOT NULL COMMENT 'CharID from game DB',
  `game_user_id`     BIGINT UNSIGNED DEFAULT NULL COMMENT 'UserID from account DB',
  `char_name`        VARCHAR(64)  NOT NULL,
  `account_name`     VARCHAR(64)  NOT NULL,
  `hwid_hash`        VARCHAR(64)  DEFAULT NULL COMMENT 'Hardware fingerprint hash',
  `trust_score`      TINYINT UNSIGNED NOT NULL DEFAULT 100 COMMENT '0-100; below threshold triggers challenges',
  `strike_count`     TINYINT UNSIGNED NOT NULL DEFAULT 0,
  `total_sessions`   INT UNSIGNED NOT NULL DEFAULT 0,
  `total_playtime_s` BIGINT UNSIGNED NOT NULL DEFAULT 0 COMMENT 'Accumulated playtime in seconds',
  `first_seen_at`    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `last_seen_at`     DATETIME DEFAULT NULL,
  `is_flagged`       TINYINT(1)  NOT NULL DEFAULT 0,
  `flag_reason`      VARCHAR(255) DEFAULT NULL,
  `notes`            TEXT DEFAULT NULL,
  UNIQUE KEY `uq_sub_char` (`subscription_id`, `game_char_id`),
  FOREIGN KEY (`subscription_id`) REFERENCES `tbl_subscriptions`(`id`) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS `tbl_player_sessions` (
  `id`               BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `tracked_player_id` BIGINT UNSIGNED NOT NULL,
  `session_token`    VARCHAR(64)  NOT NULL UNIQUE,
  `ip_address`       VARCHAR(45)  NOT NULL,
  `ip_country`       VARCHAR(2)   DEFAULT NULL,
  `ip_is_proxy`      TINYINT(1)  NOT NULL DEFAULT 0,
  `ip_is_vpn`        TINYINT(1)  NOT NULL DEFAULT 0,
  `hwid_hash`        VARCHAR(64)  DEFAULT NULL,
  `client_version`   VARCHAR(32)  DEFAULT NULL,
  `guard_version`    VARCHAR(32)  DEFAULT NULL,
  `started_at`       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `ended_at`         DATETIME DEFAULT NULL,
  `duration_s`       INT UNSIGNED DEFAULT NULL,
  `disconnect_reason` VARCHAR(128) DEFAULT NULL COMMENT 'e.g. normal, guard_kick, timeout',
  `zone_id`          INT UNSIGNED DEFAULT NULL COMMENT 'Last known map/zone',
  `pos_x`            FLOAT DEFAULT NULL,
  `pos_y`            FLOAT DEFAULT NULL,
  `anomaly_count`    SMALLINT UNSIGNED NOT NULL DEFAULT 0,
  FOREIGN KEY (`tracked_player_id`) REFERENCES `tbl_tracked_players`(`id`) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS `tbl_hardware_fingerprints` (
  `id`               INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `hwid_hash`        VARCHAR(64)  NOT NULL UNIQUE,
  `components_json`  JSON         DEFAULT NULL COMMENT 'Hashed CPU/MB/GPU/disk components',
  `first_seen_at`    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `last_seen_at`     DATETIME DEFAULT NULL,
  `ban_status`       ENUM('clean','flagged','banned') NOT NULL DEFAULT 'clean',
  `ban_reason`       VARCHAR(255) DEFAULT NULL,
  `banned_at`        DATETIME DEFAULT NULL,
  `shared_blacklist` TINYINT(1)  NOT NULL DEFAULT 0 COMMENT 'Shared across participating servers'
) ENGINE=InnoDB;

-- ============================================================
--  SECTION 5: BAN MANAGEMENT
-- ============================================================

CREATE TABLE IF NOT EXISTS `tbl_bans` (
  `id`               BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `subscription_id`  INT UNSIGNED NOT NULL,
  `ban_type`         ENUM('account','hwid','ip','ip_range','temp_account','temp_hwid') NOT NULL,
  `target_value`     VARCHAR(128) NOT NULL COMMENT 'Account name, HWID hash, IP, CIDR range, etc.',
  `game_char_id`     BIGINT UNSIGNED DEFAULT NULL,
  `game_user_id`     BIGINT UNSIGNED DEFAULT NULL,
  `char_name`        VARCHAR(64)  DEFAULT NULL,
  `account_name`     VARCHAR(64)  DEFAULT NULL,
  `reason`           VARCHAR(512) NOT NULL,
  `category`         ENUM('speed_hack','bot','packet_exploit','duplication','damage_hack','rmt','manual','other') NOT NULL DEFAULT 'other',
  `severity`         ENUM('warning','temp_ban','permanent_ban') NOT NULL DEFAULT 'temp_ban',
  `issued_by`        INT UNSIGNED DEFAULT NULL COMMENT 'Admin user ID, NULL = automated',
  `is_automated`     TINYINT(1)  NOT NULL DEFAULT 0,
  `evidence_json`    JSON         DEFAULT NULL COMMENT 'Snapshot of detection data',
  `appeal_status`    ENUM('none','pending','approved','denied') NOT NULL DEFAULT 'none',
  `issued_at`        DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `expires_at`       DATETIME DEFAULT NULL COMMENT 'NULL = permanent',
  `lifted_at`        DATETIME DEFAULT NULL,
  `lifted_by`        INT UNSIGNED DEFAULT NULL,
  `lift_reason`      TEXT DEFAULT NULL,
  `is_active`        TINYINT(1)  NOT NULL DEFAULT 1,
  FOREIGN KEY (`subscription_id`) REFERENCES `tbl_subscriptions`(`id`) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS `tbl_ban_appeals` (
  `id`               INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `ban_id`           BIGINT UNSIGNED NOT NULL,
  `submitted_by`     VARCHAR(64)  NOT NULL COMMENT 'Account name of appealer',
  `contact_email`    VARCHAR(255) NOT NULL,
  `appeal_text`      TEXT NOT NULL,
  `supporting_info`  TEXT DEFAULT NULL,
  `status`           ENUM('pending','under_review','approved','denied') NOT NULL DEFAULT 'pending',
  `reviewed_by`      INT UNSIGNED DEFAULT NULL COMMENT 'Admin user ID',
  `review_notes`     TEXT DEFAULT NULL,
  `submitted_at`     DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `reviewed_at`      DATETIME DEFAULT NULL,
  FOREIGN KEY (`ban_id`) REFERENCES `tbl_bans`(`id`) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS `tbl_ban_strikes` (
  `id`               INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `subscription_id`  INT UNSIGNED NOT NULL,
  `tracked_player_id` BIGINT UNSIGNED NOT NULL,
  `strike_number`    TINYINT UNSIGNED NOT NULL,
  `trigger_event_id` BIGINT UNSIGNED DEFAULT NULL COMMENT 'Detection event that caused this strike',
  `action_taken`     VARCHAR(128) NOT NULL COMMENT 'e.g. 1hr_ban, 24hr_ban, hwid_ban',
  `issued_at`        DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (`tracked_player_id`) REFERENCES `tbl_tracked_players`(`id`) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ============================================================
--  SECTION 6: DETECTION EVENTS
-- ============================================================

CREATE TABLE IF NOT EXISTS `tbl_detection_events` (
  `id`               BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `subscription_id`  INT UNSIGNED NOT NULL,
  `session_id`       BIGINT UNSIGNED DEFAULT NULL,
  `tracked_player_id` BIGINT UNSIGNED DEFAULT NULL,
  `detection_type`   ENUM(
    'memory_signature','dll_injection','anti_debug','code_integrity',
    'vm_sandbox','packet_manipulation','speed_hack','bot_packet_rate',
    'proxy_vpn','file_hash_mismatch','cheat_process','input_entropy',
    'behavioral_anomaly','captcha_fail','captcha_timeout',
    'auto_loot_pattern','auto_potion_pattern','position_invalid',
    'damage_invalid','economy_anomaly','multi_client','honeypot',
    'rmt_pattern','manual_flag'
  ) NOT NULL,
  `severity`         ENUM('info','warning','critical') NOT NULL DEFAULT 'warning',
  `confidence`       TINYINT UNSIGNED NOT NULL DEFAULT 50 COMMENT '0-100 confidence score',
  `description`      VARCHAR(512) NOT NULL,
  `raw_data_json`    JSON DEFAULT NULL COMMENT 'Full technical evidence snapshot',
  `auto_actioned`    TINYINT(1) NOT NULL DEFAULT 0 COMMENT 'Was automated action taken?',
  `action_taken`     VARCHAR(128) DEFAULT NULL,
  `reviewed`         TINYINT(1) NOT NULL DEFAULT 0,
  `reviewed_by`      INT UNSIGNED DEFAULT NULL,
  `reviewed_at`      DATETIME DEFAULT NULL,
  `review_verdict`   ENUM('confirmed','false_positive','inconclusive') DEFAULT NULL,
  `detected_at`      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (`subscription_id`) REFERENCES `tbl_subscriptions`(`id`) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS `tbl_cheat_signatures` (
  `id`               INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `name`             VARCHAR(128) NOT NULL,
  `category`         ENUM('memory','process','dll','file','packet','behavior') NOT NULL,
  `signature_data`   TEXT NOT NULL COMMENT 'Byte pattern, process name, hash, or rule definition',
  `severity`         ENUM('low','medium','high','critical') NOT NULL DEFAULT 'medium',
  `is_active`        TINYINT(1) NOT NULL DEFAULT 1,
  `added_at`         DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at`       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  `version`          VARCHAR(16) NOT NULL DEFAULT '1.0',
  `notes`            TEXT DEFAULT NULL
) ENGINE=InnoDB;

-- ============================================================
--  SECTION 7: CAPTCHA CHALLENGES
-- ============================================================

CREATE TABLE IF NOT EXISTS `tbl_captcha_challenges` (
  `id`               BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `session_id`       BIGINT UNSIGNED NOT NULL,
  `tracked_player_id` BIGINT UNSIGNED NOT NULL,
  `challenge_type`   ENUM('image_select','math','click_pattern','slider') NOT NULL DEFAULT 'image_select',
  `challenge_data`   JSON NOT NULL COMMENT 'Challenge parameters and correct answer (hashed)',
  `issued_at`        DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `timeout_seconds`  SMALLINT UNSIGNED NOT NULL DEFAULT 30,
  `response_at`      DATETIME DEFAULT NULL,
  `response_data`    JSON DEFAULT NULL,
  `result`           ENUM('pending','passed','failed','timeout') NOT NULL DEFAULT 'pending',
  `attempts`         TINYINT UNSIGNED NOT NULL DEFAULT 0,
  FOREIGN KEY (`session_id`) REFERENCES `tbl_player_sessions`(`id`) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ============================================================
--  SECTION 8: BOT & BEHAVIORAL ANALYSIS
-- ============================================================

CREATE TABLE IF NOT EXISTS `tbl_behavioral_profiles` (
  `id`               BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `tracked_player_id` BIGINT UNSIGNED NOT NULL UNIQUE,
  `avg_session_len_s` INT UNSIGNED DEFAULT NULL,
  `preferred_zones`  JSON DEFAULT NULL COMMENT 'Array of most common zone IDs',
  `typical_play_hours` JSON DEFAULT NULL COMMENT 'Hour-of-day frequency array [24]',
  `avg_attack_interval_ms` INT UNSIGNED DEFAULT NULL,
  `attack_interval_stddev` FLOAT DEFAULT NULL,
  `avg_move_inputs_per_min` FLOAT DEFAULT NULL,
  `input_entropy_score` FLOAT DEFAULT NULL COMMENT '0.0 bot-like to 1.0 human-like',
  `loot_pickup_pattern` JSON DEFAULT NULL,
  `potion_use_pattern` JSON DEFAULT NULL,
  `bot_probability`  FLOAT NOT NULL DEFAULT 0.0 COMMENT '0.0-1.0 ML-derived probability',
  `last_computed_at` DATETIME DEFAULT NULL,
  `sample_sessions`  INT UNSIGNED NOT NULL DEFAULT 0,
  FOREIGN KEY (`tracked_player_id`) REFERENCES `tbl_tracked_players`(`id`) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS `tbl_input_samples` (
  `id`               BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `session_id`       BIGINT UNSIGNED NOT NULL,
  `sample_type`      ENUM('mouse_move','keyboard','attack','skill','loot','potion') NOT NULL,
  `interval_ms`      SMALLINT UNSIGNED NOT NULL COMMENT 'Time since last same-type event',
  `recorded_at`      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (`session_id`) REFERENCES `tbl_player_sessions`(`id`) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ============================================================
--  SECTION 9: ECONOMY ANOMALY MONITORING
-- ============================================================

CREATE TABLE IF NOT EXISTS `tbl_economy_snapshots` (
  `id`               BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `subscription_id`  INT UNSIGNED NOT NULL,
  `snapshot_time`    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `total_gold_in_circulation` BIGINT UNSIGNED DEFAULT NULL,
  `total_silk_in_circulation` BIGINT UNSIGNED DEFAULT NULL,
  `avg_player_gold`  BIGINT UNSIGNED DEFAULT NULL,
  `stddev_player_gold` FLOAT DEFAULT NULL,
  `top_1pct_gold_threshold` BIGINT UNSIGNED DEFAULT NULL,
  `active_players`   INT UNSIGNED DEFAULT NULL,
  FOREIGN KEY (`subscription_id`) REFERENCES `tbl_subscriptions`(`id`) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS `tbl_economy_anomalies` (
  `id`               BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `subscription_id`  INT UNSIGNED NOT NULL,
  `tracked_player_id` BIGINT UNSIGNED DEFAULT NULL,
  `anomaly_type`     ENUM('gold_spike','silk_spike','item_dupe','trade_pattern','negative_balance','rmt_transfer') NOT NULL,
  `description`      VARCHAR(512) NOT NULL,
  `gold_before`      BIGINT DEFAULT NULL,
  `gold_after`       BIGINT DEFAULT NULL,
  `item_code`        INT UNSIGNED DEFAULT NULL,
  `quantity`         INT DEFAULT NULL,
  `transaction_ids`  JSON DEFAULT NULL,
  `status`           ENUM('pending','investigating','confirmed_exploit','false_positive','resolved') NOT NULL DEFAULT 'pending',
  `detected_at`      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `resolved_at`      DATETIME DEFAULT NULL,
  `resolved_by`      INT UNSIGNED DEFAULT NULL,
  FOREIGN KEY (`subscription_id`) REFERENCES `tbl_subscriptions`(`id`) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS `tbl_trade_logs` (
  `id`               BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `subscription_id`  INT UNSIGNED NOT NULL,
  `from_char_id`     BIGINT UNSIGNED NOT NULL,
  `to_char_id`       BIGINT UNSIGNED NOT NULL,
  `gold_transferred` BIGINT UNSIGNED DEFAULT 0,
  `items_json`       JSON DEFAULT NULL COMMENT 'Array of {item_code, quantity, ref_price}',
  `trade_type`       ENUM('player_trade','stall','consignment','drop_pickup','mail') NOT NULL DEFAULT 'player_trade',
  `is_flagged`       TINYINT(1) NOT NULL DEFAULT 0,
  `flag_reason`      VARCHAR(255) DEFAULT NULL,
  `occurred_at`      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (`subscription_id`) REFERENCES `tbl_subscriptions`(`id`) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ============================================================
--  SECTION 10: SPEED HACK & PACKET VALIDATION
-- ============================================================

CREATE TABLE IF NOT EXISTS `tbl_movement_violations` (
  `id`               BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `session_id`       BIGINT UNSIGNED NOT NULL,
  `tracked_player_id` BIGINT UNSIGNED NOT NULL,
  `from_x`           FLOAT NOT NULL,
  `from_y`           FLOAT NOT NULL,
  `to_x`             FLOAT NOT NULL,
  `to_y`             FLOAT NOT NULL,
  `distance_units`   FLOAT NOT NULL,
  `elapsed_ms`       INT UNSIGNED NOT NULL,
  `max_possible_dist` FLOAT NOT NULL COMMENT 'Calculated from char speed + buffs',
  `overshoot_factor` FLOAT NOT NULL COMMENT 'actual/max; >1.0 is violation',
  `zone_id`          INT UNSIGNED DEFAULT NULL,
  `detected_at`      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (`session_id`) REFERENCES `tbl_player_sessions`(`id`) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS `tbl_damage_violations` (
  `id`               BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `session_id`       BIGINT UNSIGNED NOT NULL,
  `tracked_player_id` BIGINT UNSIGNED NOT NULL,
  `skill_id`         INT UNSIGNED DEFAULT NULL,
  `target_char_id`   BIGINT UNSIGNED DEFAULT NULL,
  `target_mob_id`    INT UNSIGNED DEFAULT NULL,
  `damage_dealt`     BIGINT UNSIGNED NOT NULL,
  `max_possible_dmg` BIGINT UNSIGNED NOT NULL,
  `attacker_stats_json` JSON DEFAULT NULL,
  `target_stats_json` JSON DEFAULT NULL,
  `overshoot_factor` FLOAT NOT NULL,
  `detected_at`      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (`session_id`) REFERENCES `tbl_player_sessions`(`id`) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS `tbl_packet_violations` (
  `id`               BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `session_id`       BIGINT UNSIGNED NOT NULL,
  `tracked_player_id` BIGINT UNSIGNED NOT NULL,
  `opcode`           SMALLINT UNSIGNED NOT NULL,
  `violation_type`   ENUM('invalid_sequence','out_of_range','injection_pattern','replay','flood') NOT NULL,
  `description`      VARCHAR(512) NOT NULL,
  `raw_packet_hex`   TEXT DEFAULT NULL COMMENT 'Hex dump of offending packet',
  `detected_at`      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (`session_id`) REFERENCES `tbl_player_sessions`(`id`) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ============================================================
--  SECTION 11: FILE INTEGRITY
-- ============================================================

CREATE TABLE IF NOT EXISTS `tbl_file_hash_registry` (
  `id`               INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `file_path`        VARCHAR(512) NOT NULL COMMENT 'Relative path e.g. media.pk2',
  `expected_sha256`  VARCHAR(64)  NOT NULL,
  `file_size_bytes`  BIGINT UNSIGNED DEFAULT NULL,
  `is_critical`      TINYINT(1)  NOT NULL DEFAULT 1,
  `enforcement`      ENUM('warn','block') NOT NULL DEFAULT 'block',
  `added_at`         DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `version_tag`      VARCHAR(32)  DEFAULT NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS `tbl_file_hash_violations` (
  `id`               BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `session_id`       BIGINT UNSIGNED NOT NULL,
  `tracked_player_id` BIGINT UNSIGNED NOT NULL,
  `file_path`        VARCHAR(512) NOT NULL,
  `expected_sha256`  VARCHAR(64)  NOT NULL,
  `found_sha256`     VARCHAR(64)  NOT NULL,
  `action_taken`     VARCHAR(64)  DEFAULT NULL,
  `detected_at`      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (`session_id`) REFERENCES `tbl_player_sessions`(`id`) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ============================================================
--  SECTION 12: IP & VPN MANAGEMENT
-- ============================================================

CREATE TABLE IF NOT EXISTS `tbl_ip_blacklist` (
  `id`               INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `subscription_id`  INT UNSIGNED NOT NULL,
  `ip_or_cidr`       VARCHAR(50)  NOT NULL,
  `reason`           VARCHAR(255) NOT NULL DEFAULT 'Manual block',
  `added_by`         INT UNSIGNED DEFAULT NULL,
  `is_active`        TINYINT(1)  NOT NULL DEFAULT 1,
  `added_at`         DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `expires_at`       DATETIME DEFAULT NULL,
  FOREIGN KEY (`subscription_id`) REFERENCES `tbl_subscriptions`(`id`) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS `tbl_ip_whitelist` (
  `id`               INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `subscription_id`  INT UNSIGNED NOT NULL,
  `ip_or_cidr`       VARCHAR(50)  NOT NULL,
  `label`            VARCHAR(128) DEFAULT NULL COMMENT 'e.g. GM Office, Test Network',
  `added_by`         INT UNSIGNED DEFAULT NULL,
  `added_at`         DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (`subscription_id`) REFERENCES `tbl_subscriptions`(`id`) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS `tbl_vpn_datacenter_ranges` (
  `id`               INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `cidr`             VARCHAR(50)  NOT NULL UNIQUE,
  `provider_name`    VARCHAR(128) DEFAULT NULL,
  `type`             ENUM('vpn','proxy','datacenter','tor_exit') NOT NULL DEFAULT 'vpn',
  `last_updated`     DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- ============================================================
--  SECTION 13: MULTI-CLIENT DETECTION
-- ============================================================

CREATE TABLE IF NOT EXISTS `tbl_concurrent_sessions` (
  `id`               BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `subscription_id`  INT UNSIGNED NOT NULL,
  `hwid_hash`        VARCHAR(64)  NOT NULL,
  `session_ids`      JSON NOT NULL COMMENT 'Array of concurrent session IDs',
  `client_count`     TINYINT UNSIGNED NOT NULL,
  `max_allowed`      TINYINT UNSIGNED NOT NULL DEFAULT 1,
  `is_violation`     TINYINT(1)  NOT NULL DEFAULT 0,
  `action_taken`     VARCHAR(128) DEFAULT NULL,
  `detected_at`      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- ============================================================
--  SECTION 14: GM TOOLS & SPECTATOR
-- ============================================================

CREATE TABLE IF NOT EXISTS `tbl_gm_spectate_sessions` (
  `id`               INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `admin_user_id`    INT UNSIGNED NOT NULL,
  `tracked_player_id` BIGINT UNSIGNED NOT NULL,
  `target_session_id` BIGINT UNSIGNED DEFAULT NULL,
  `started_at`       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `ended_at`         DATETIME DEFAULT NULL,
  `notes`            TEXT DEFAULT NULL,
  FOREIGN KEY (`admin_user_id`) REFERENCES `tbl_admin_users`(`id`) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS `tbl_gm_action_log` (
  `id`               BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `admin_user_id`    INT UNSIGNED NOT NULL,
  `action_type`      ENUM('freeze_account','unfreeze_account','issue_ban','lift_ban','send_warning','issue_captcha','teleport_inspect','freeze_gold','restore_item','manual_flag','clear_flag') NOT NULL,
  `target_char_id`   BIGINT UNSIGNED DEFAULT NULL,
  `target_account`   VARCHAR(64)  DEFAULT NULL,
  `reason`           TEXT DEFAULT NULL,
  `performed_at`     DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (`admin_user_id`) REFERENCES `tbl_admin_users`(`id`) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS `tbl_honeypot_accounts` (
  `id`               INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `subscription_id`  INT UNSIGNED NOT NULL,
  `char_name`        VARCHAR(64)  NOT NULL,
  `game_char_id`     BIGINT UNSIGNED NOT NULL,
  `zone_id`          INT UNSIGNED NOT NULL,
  `pos_x`            FLOAT NOT NULL,
  `pos_y`            FLOAT NOT NULL,
  `is_active`        TINYINT(1)  NOT NULL DEFAULT 1,
  `trigger_count`    INT UNSIGNED NOT NULL DEFAULT 0,
  `last_triggered_at` DATETIME DEFAULT NULL,
  FOREIGN KEY (`subscription_id`) REFERENCES `tbl_subscriptions`(`id`) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS `tbl_honeypot_triggers` (
  `id`               BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `honeypot_id`      INT UNSIGNED NOT NULL,
  `session_id`       BIGINT UNSIGNED NOT NULL,
  `tracked_player_id` BIGINT UNSIGNED NOT NULL,
  `trigger_type`     ENUM('target_attempt','trade_attempt','attack_attempt','follow_pattern') NOT NULL,
  `raw_data_json`    JSON DEFAULT NULL,
  `triggered_at`     DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (`honeypot_id`) REFERENCES `tbl_honeypot_accounts`(`id`) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ============================================================
--  SECTION 15: CHEAT REPORTS & COMMUNITY REPORTING
-- ============================================================

CREATE TABLE IF NOT EXISTS `tbl_player_reports` (
  `id`               BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `subscription_id`  INT UNSIGNED NOT NULL,
  `reporter_char_id` BIGINT UNSIGNED DEFAULT NULL COMMENT 'NULL = anonymous',
  `reported_char_id` BIGINT UNSIGNED NOT NULL,
  `reported_account` VARCHAR(64)  DEFAULT NULL,
  `cheat_category`   ENUM('speed_hack','bot','packet_exploit','language_abuse','rmt','other') NOT NULL DEFAULT 'other',
  `description`      TEXT NOT NULL,
  `evidence_text`    TEXT DEFAULT NULL,
  `status`           ENUM('new','under_review','actioned','dismissed') NOT NULL DEFAULT 'new',
  `reviewed_by`      INT UNSIGNED DEFAULT NULL,
  `reviewed_at`      DATETIME DEFAULT NULL,
  `submitted_at`     DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (`subscription_id`) REFERENCES `tbl_subscriptions`(`id`) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ============================================================
--  SECTION 16: SHARED BLACKLIST (CROSS-SERVER NETWORK)
-- ============================================================

CREATE TABLE IF NOT EXISTS `tbl_shared_blacklist` (
  `id`               BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `hwid_hash`        VARCHAR(64)  NOT NULL,
  `ip_or_cidr`       VARCHAR(50)  DEFAULT NULL,
  `reported_by_server` VARCHAR(128) DEFAULT NULL COMMENT 'Anonymized server identifier',
  `ban_category`     ENUM('speed_hack','bot','packet_exploit','duplication','damage_hack','rmt','other') NOT NULL DEFAULT 'other',
  `confidence`       TINYINT UNSIGNED NOT NULL DEFAULT 75,
  `cross_server_hits` SMALLINT UNSIGNED NOT NULL DEFAULT 1,
  `first_reported_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `last_reported_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  `is_active`        TINYINT(1)  NOT NULL DEFAULT 1,
  UNIQUE KEY `uq_shared_hwid` (`hwid_hash`)
) ENGINE=InnoDB;

-- ============================================================
--  SECTION 17: ALERT & NOTIFICATION CONFIG
-- ============================================================

CREATE TABLE IF NOT EXISTS `tbl_alert_config` (
  `id`               INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `subscription_id`  INT UNSIGNED NOT NULL UNIQUE,
  `discord_webhook`  VARCHAR(512) DEFAULT NULL,
  `discord_enabled`  TINYINT(1)  NOT NULL DEFAULT 0,
  `email_alerts`     TINYINT(1)  NOT NULL DEFAULT 0,
  `alert_email`      VARCHAR(255) DEFAULT NULL,
  `min_severity`     ENUM('info','warning','critical') NOT NULL DEFAULT 'critical',
  `alert_on_ban`     TINYINT(1)  NOT NULL DEFAULT 1,
  `alert_on_critical` TINYINT(1) NOT NULL DEFAULT 1,
  `alert_on_economy` TINYINT(1) NOT NULL DEFAULT 1,
  `quiet_hours_start` TINYINT UNSIGNED DEFAULT NULL COMMENT '0-23 server hour',
  `quiet_hours_end`  TINYINT UNSIGNED DEFAULT NULL,
  FOREIGN KEY (`subscription_id`) REFERENCES `tbl_subscriptions`(`id`) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS `tbl_alert_dispatch_log` (
  `id`               BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `subscription_id`  INT UNSIGNED NOT NULL,
  `channel`          ENUM('discord','email','in_panel') NOT NULL,
  `severity`         ENUM('info','warning','critical') NOT NULL,
  `title`            VARCHAR(255) NOT NULL,
  `body`             TEXT NOT NULL,
  `related_event_id` BIGINT UNSIGNED DEFAULT NULL,
  `sent_at`          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `delivery_status`  ENUM('sent','failed','queued') NOT NULL DEFAULT 'queued'
) ENGINE=InnoDB;

-- ============================================================
--  SECTION 18: DETECTION THRESHOLDS & TUNING
-- ============================================================

CREATE TABLE IF NOT EXISTS `tbl_detection_config` (
  `id`               INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `subscription_id`  INT UNSIGNED NOT NULL UNIQUE,
  -- Speed Hack
  `speed_overshoot_threshold` FLOAT NOT NULL DEFAULT 1.15 COMMENT 'Trigger if distance/max_distance exceeds this',
  `speed_violations_before_ban` TINYINT UNSIGNED NOT NULL DEFAULT 3,
  -- Bot Detection
  `attack_interval_stddev_threshold` FLOAT NOT NULL DEFAULT 8.0 COMMENT 'ms; below = bot-like',
  `input_entropy_bot_threshold` FLOAT NOT NULL DEFAULT 0.25,
  `bot_probability_flag_threshold` FLOAT NOT NULL DEFAULT 0.75,
  `bot_probability_ban_threshold` FLOAT NOT NULL DEFAULT 0.92,
  -- Trust Score
  `trust_score_captcha_threshold` TINYINT UNSIGNED NOT NULL DEFAULT 60,
  `trust_score_flag_threshold` TINYINT UNSIGNED NOT NULL DEFAULT 40,
  `trust_score_ban_threshold` TINYINT UNSIGNED NOT NULL DEFAULT 20,
  -- Economy
  `gold_spike_multiplier` FLOAT NOT NULL DEFAULT 10.0 COMMENT 'Flag if gold increases > X * avg_for_level in session',
  `rmt_transfer_gold_threshold` BIGINT UNSIGNED NOT NULL DEFAULT 500000000,
  -- Multi-Client
  `max_clients_per_hwid` TINYINT UNSIGNED NOT NULL DEFAULT 1,
  -- Strike System
  `strike_1_ban_hours` SMALLINT UNSIGNED NOT NULL DEFAULT 1,
  `strike_2_ban_hours` SMALLINT UNSIGNED NOT NULL DEFAULT 24,
  `strike_3_action` ENUM('hwid_ban','account_ban','permanent') NOT NULL DEFAULT 'hwid_ban',
  -- VPN
  `block_vpn` TINYINT(1) NOT NULL DEFAULT 0,
  `block_proxy` TINYINT(1) NOT NULL DEFAULT 0,
  -- CAPTCHA
  `captcha_timeout_seconds` SMALLINT UNSIGNED NOT NULL DEFAULT 30,
  `captcha_fail_action` ENUM('kick','flag','strike') NOT NULL DEFAULT 'kick',
  FOREIGN KEY (`subscription_id`) REFERENCES `tbl_subscriptions`(`id`) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ============================================================
--  SECTION 19: DASHBOARD STATISTICS CACHE
-- ============================================================

CREATE TABLE IF NOT EXISTS `tbl_stats_cache` (
  `id`               INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `subscription_id`  INT UNSIGNED NOT NULL,
  `stat_key`         VARCHAR(64)  NOT NULL,
  `stat_value`       JSON NOT NULL,
  `computed_at`      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY `uq_sub_stat` (`subscription_id`, `stat_key`),
  FOREIGN KEY (`subscription_id`) REFERENCES `tbl_subscriptions`(`id`) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ============================================================
--  SECTION 20: SYSTEM / GUARD AGENT LOGS
-- ============================================================

CREATE TABLE IF NOT EXISTS `tbl_guard_agent_log` (
  `id`               BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `subscription_id`  INT UNSIGNED NOT NULL,
  `log_level`        ENUM('DEBUG','INFO','WARN','ERROR','CRITICAL') NOT NULL DEFAULT 'INFO',
  `component`        VARCHAR(64)  NOT NULL COMMENT 'e.g. scanner, packet_monitor, db_connector',
  `message`          TEXT NOT NULL,
  `context_json`     JSON DEFAULT NULL,
  `logged_at`        DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS `tbl_signature_update_history` (
  `id`               INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  `subscription_id`  INT UNSIGNED NOT NULL,
  `update_version`   VARCHAR(32)  NOT NULL,
  `signatures_added` SMALLINT UNSIGNED NOT NULL DEFAULT 0,
  `signatures_removed` SMALLINT UNSIGNED NOT NULL DEFAULT 0,
  `signatures_updated` SMALLINT UNSIGNED NOT NULL DEFAULT 0,
  `applied_at`       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (`subscription_id`) REFERENCES `tbl_subscriptions`(`id`) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ============================================================
--  DEFAULT DATA INSERTS
-- ============================================================

-- Demo subscription (license key must be replaced in production)
INSERT IGNORE INTO `tbl_subscriptions` 
  (`license_key`, `owner_email`, `owner_username`, `plan`, `status`, `server_name`, `max_online_slots`)
VALUES
  ('TBAG-DEMO-0000-0000-000000000000', 'admin@yourserver.com', 'admin', 'professional', 'active', 'My Silkroad Server', 500);

-- Default detection config
INSERT IGNORE INTO `tbl_detection_config` (`subscription_id`) VALUES (1);

-- Default alert config
INSERT IGNORE INTO `tbl_alert_config` (`subscription_id`) VALUES (1);

-- Feature flags for demo subscription
INSERT IGNORE INTO `tbl_subscription_feature_flags` (`subscription_id`, `feature_key`, `enabled`) VALUES
(1, 'memory_scan', 1),
(1, 'packet_monitor', 1),
(1, 'speed_detection', 1),
(1, 'hwid_ban', 1),
(1, 'file_integrity', 1),
(1, 'bot_detection_basic', 1),
(1, 'behavioral_ai', 1),
(1, 'captcha_challenge', 1),
(1, 'economy_engine', 1),
(1, 'vpn_detection', 1),
(1, 'multi_client', 1),
(1, 'honeypot', 1),
(1, 'shared_blacklist', 0),
(1, 'gm_spectator', 1),
(1, 'discord_alerts', 0),
(1, 'white_label', 0);

-- Known cheat process signatures
INSERT IGNORE INTO `tbl_cheat_signatures` (`name`, `category`, `signature_data`, `severity`) VALUES
('Cheat Engine 7.x', 'process', 'cheatengine-x86_64.exe', 'critical'),
('Cheat Engine 6.x', 'process', 'cheatengine-i386.exe', 'critical'),
('WPE Pro', 'process', 'WPE Pro.exe', 'critical'),
('PacketEditor', 'process', 'PacketEditor.exe', 'critical'),
('L2DB Editor', 'process', 'L2DB.exe', 'high'),
('ArtMoney', 'process', 'ArtMoney.exe', 'high'),
('Process Hacker', 'process', 'ProcessHacker.exe', 'medium'),
('OllyDbg', 'process', 'OLLYDBG.exe', 'high'),
('x64dbg', 'process', 'x64dbg.exe', 'high'),
('IDA Pro', 'process', 'idaq.exe', 'high'),
('Wireshark', 'process', 'Wireshark.exe', 'medium'),
('Fiddler', 'process', 'Fiddler.exe', 'medium'),
('Auto-it compiled bot', 'process', 'AutoIt3.exe', 'high'),
('Speed Hack DLL pattern', 'memory', '90 90 90 48 89 5C 24 08 57 48 83 EC 20', 'critical'),
('Teleport Hook pattern', 'memory', 'E8 ?? ?? ?? ?? 48 8B 8B ?? 00 00 00 FF 90', 'critical');

-- Sample file hash registry entries
INSERT IGNORE INTO `tbl_file_hash_registry` (`file_path`, `expected_sha256`, `is_critical`, `enforcement`, `version_tag`) VALUES
('media.pk2', 'REPLACE_WITH_ACTUAL_SHA256_OF_YOUR_MEDIA_PK2', 1, 'block', 'v1.0'),
('navmesh\\00.nvs', 'REPLACE_WITH_ACTUAL_SHA256', 1, 'block', 'v1.0'),
('Silkroad.exe', 'REPLACE_WITH_ACTUAL_SHA256', 1, 'block', 'v1.0'),
('sro_client.exe', 'REPLACE_WITH_ACTUAL_SHA256', 1, 'block', 'v1.0');

-- ============================================================
--  INDEXES FOR PERFORMANCE
-- ============================================================

ALTER TABLE `tbl_detection_events` ADD INDEX `idx_sub_type_date` (`subscription_id`, `detection_type`, `detected_at`);
ALTER TABLE `tbl_detection_events` ADD INDEX `idx_player_detected` (`tracked_player_id`, `detected_at`);
ALTER TABLE `tbl_player_sessions` ADD INDEX `idx_player_started` (`tracked_player_id`, `started_at`);
ALTER TABLE `tbl_bans` ADD INDEX `idx_sub_active` (`subscription_id`, `is_active`);
ALTER TABLE `tbl_bans` ADD INDEX `idx_target_value` (`target_value`);
ALTER TABLE `tbl_economy_anomalies` ADD INDEX `idx_sub_status` (`subscription_id`, `status`);
ALTER TABLE `tbl_trade_logs` ADD INDEX `idx_sub_flagged` (`subscription_id`, `is_flagged`);
ALTER TABLE `tbl_guard_agent_log` ADD INDEX `idx_sub_level_date` (`subscription_id`, `log_level`, `logged_at`);
ALTER TABLE `tbl_tracked_players` ADD INDEX `idx_sub_trust` (`subscription_id`, `trust_score`);
ALTER TABLE `tbl_tracked_players` ADD INDEX `idx_hwid` (`hwid_hash`);

-- ============================================================
-- END OF SCHEMA
-- ============================================================
