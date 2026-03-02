-- ============================================================
--  tbag Guard Database Schema
--  Full Anti-Cheat & Protection Suite for Silkroad Online
--  Compatible with: Microsoft SQL Server 2017+ (T-SQL)
--  Install: Run this file against your SQL Server instance (SSMS/sqlcmd)
--  tbag Guard will connect to this DB + your game DBs via TCP
-- ============================================================

IF DB_ID(N'tbag_guard') IS NULL
BEGIN
    -- Creates database if missing
CREATE DATABASE [tbag_guard];
END
GO

USE [tbag_guard];
GO


-- ============================================================
--  SECTION 1: SUBSCRIPTION & LICENSING
-- ============================================================

IF OBJECT_ID(N'[tbl_subscriptions]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_subscriptions] (
    [id]                INT IDENTITY(1,1) PRIMARY KEY,
    [license_key]       NVARCHAR(64)  NOT NULL UNIQUE,
    [owner_email]       NVARCHAR(255) NOT NULL,
    [owner_username]    NVARCHAR(64)  NOT NULL,
    [plan]              NVARCHAR(16) NOT NULL DEFAULT 'basic' CHECK ([plan] IN (N'basic', N'professional', N'enterprise')),
    [status]            NVARCHAR(16) NOT NULL DEFAULT 'active' CHECK ([status] IN (N'active', N'suspended', N'expired', N'cancelled')),
    [server_name]       NVARCHAR(128) DEFAULT NULL,
    [max_online_slots]  INT NOT NULL DEFAULT 100,
    [purchased_at]      DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    [expires_at]        DATETIME2(0) DEFAULT NULL,
    [last_verified_at]  DATETIME2(0) DEFAULT NULL,
    [white_label_name]  NVARCHAR(64)  DEFAULT NULL,
    [notes]             NVARCHAR(MAX)         DEFAULT NULL
);
END
GO



IF OBJECT_ID(N'[tbl_subscription_feature_flags]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_subscription_feature_flags] (
    [id]               INT IDENTITY(1,1) PRIMARY KEY,
    [subscription_id]  INT NOT NULL,
    [feature_key]      NVARCHAR(64)  NOT NULL,
    [enabled]          BIT   NOT NULL DEFAULT 1,
    [config_json]      NVARCHAR(MAX)         DEFAULT NULL,
    CONSTRAINT [FK_tbl_subscription_feature_flags_1] FOREIGN KEY ([subscription_id]) REFERENCES [tbl_subscriptions]([id]) ON DELETE CASCADE,
    CONSTRAINT [uq_sub_feature] UNIQUE ([subscription_id],[feature_key])
);
END
GO



-- ============================================================
--  SECTION 2: GAME SERVER CONNECTION CONFIG
-- ============================================================

IF OBJECT_ID(N'[tbl_server_connections]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_server_connections] (
    [id]               INT IDENTITY(1,1) PRIMARY KEY,
    [subscription_id]  INT NOT NULL,
    [label]            NVARCHAR(128) NOT NULL DEFAULT 'Main Server',
    [sql_host]         NVARCHAR(255) NOT NULL,
    [sql_port]         SMALLINT NOT NULL DEFAULT 1433,
    [sql_username]     NVARCHAR(128) NOT NULL,
    [sql_password_enc] NVARCHAR(512) NOT NULL,
    [game_db_name]     NVARCHAR(128) NOT NULL,
    [shard_db_name]    NVARCHAR(128) NOT NULL,
    [account_db_name]  NVARCHAR(128) NOT NULL,
    [log_db_name]      NVARCHAR(128) DEFAULT NULL,
    [connection_status] NVARCHAR(16) NOT NULL DEFAULT 'disconnected' CHECK ([connection_status] IN (N'connected', N'disconnected', N'error', N'testing')),
    [last_connected_at] DATETIME2(0) DEFAULT NULL,
    [last_error]       NVARCHAR(MAX) DEFAULT NULL,
    [created_at]       DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    [updated_at]       DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    CONSTRAINT [FK_tbl_server_connections_1] FOREIGN KEY ([subscription_id]) REFERENCES [tbl_subscriptions]([id]) ON DELETE CASCADE
);
END
GO



-- ============================================================
--  SECTION 3: ADMIN PANEL USERS & ROLES
-- ============================================================

IF OBJECT_ID(N'[tbl_admin_users]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_admin_users] (
    [id]               INT IDENTITY(1,1) PRIMARY KEY,
    [subscription_id]  INT NOT NULL,
    [username]         NVARCHAR(64)  NOT NULL,
    [email]            NVARCHAR(255) NOT NULL,
    [password_hash]    NVARCHAR(255) NOT NULL,
    [role]             NVARCHAR(16) NOT NULL DEFAULT 'gm' CHECK ([role] IN (N'owner', N'admin', N'gm', N'viewer')),
    [two_fa_secret]    NVARCHAR(64)  DEFAULT NULL,
    [two_fa_enabled]   BIT  NOT NULL DEFAULT 0,
    [last_login_at]    DATETIME2(0) DEFAULT NULL,
    [last_login_ip]    NVARCHAR(45)  DEFAULT NULL,
    [is_active]        BIT  NOT NULL DEFAULT 1,
    [created_at]       DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    CONSTRAINT [uq_sub_username] UNIQUE ([subscription_id],[username]),
    CONSTRAINT [FK_tbl_admin_users_1] FOREIGN KEY ([subscription_id]) REFERENCES [tbl_subscriptions]([id]) ON DELETE CASCADE
);
END
GO



IF OBJECT_ID(N'[tbl_admin_sessions]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_admin_sessions] (
    [id]               NVARCHAR(128) PRIMARY KEY,
    [admin_user_id]    INT NOT NULL,
    [ip_address]       NVARCHAR(45)  NOT NULL,
    [user_agent]       NVARCHAR(512) DEFAULT NULL,
    [created_at]       DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    [expires_at]       DATETIME2(0) NOT NULL,
    [invalidated]      BIT  NOT NULL DEFAULT 0,
    CONSTRAINT [FK_tbl_admin_sessions_1] FOREIGN KEY ([admin_user_id]) REFERENCES [tbl_admin_users]([id]) ON DELETE CASCADE
);
END
GO



IF OBJECT_ID(N'[tbl_admin_audit_log]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_admin_audit_log] (
    [id]             BIGINT IDENTITY(1,1) PRIMARY KEY,
    [admin_user_id]  INT NOT NULL,
    [action]         NVARCHAR(128) NOT NULL,
    [target_type]    NVARCHAR(64)  DEFAULT NULL,
    [target_id]      NVARCHAR(64)  DEFAULT NULL,
    [details_json]   NVARCHAR(MAX)         DEFAULT NULL,
    [ip_address]     NVARCHAR(45)  DEFAULT NULL,
    [performed_at]   DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    CONSTRAINT [FK_tbl_admin_audit_log_1] FOREIGN KEY ([admin_user_id]) REFERENCES [tbl_admin_users]([id]) ON DELETE CASCADE
);
END
GO



-- ============================================================
--  SECTION 4: PLAYER TRACKING & SESSIONS
-- ============================================================

IF OBJECT_ID(N'[tbl_tracked_players]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_tracked_players] (
    [id]               BIGINT IDENTITY(1,1) PRIMARY KEY,
    [subscription_id]  INT NOT NULL,
    [game_char_id]     BIGINT NOT NULL,
    [game_user_id]     BIGINT DEFAULT NULL,
    [char_name]        NVARCHAR(64)  NOT NULL,
    [account_name]     NVARCHAR(64)  NOT NULL,
    [hwid_hash]        NVARCHAR(64)  DEFAULT NULL,
    [trust_score]      TINYINT NOT NULL DEFAULT 100,
    [strike_count]     TINYINT NOT NULL DEFAULT 0,
    [total_sessions]   INT NOT NULL DEFAULT 0,
    [total_playtime_s] BIGINT NOT NULL DEFAULT 0,
    [first_seen_at]    DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    [last_seen_at]     DATETIME2(0) DEFAULT NULL,
    [is_flagged]       BIT  NOT NULL DEFAULT 0,
    [flag_reason]      NVARCHAR(255) DEFAULT NULL,
    [notes]            NVARCHAR(MAX) DEFAULT NULL,
    CONSTRAINT [uq_sub_char] UNIQUE ([subscription_id],[game_char_id]),
    CONSTRAINT [FK_tbl_tracked_players_1] FOREIGN KEY ([subscription_id]) REFERENCES [tbl_subscriptions]([id]) ON DELETE CASCADE
);
END
GO



IF OBJECT_ID(N'[tbl_player_sessions]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_player_sessions] (
    [id]               BIGINT IDENTITY(1,1) PRIMARY KEY,
    [tracked_player_id] BIGINT NOT NULL,
    [session_token]    NVARCHAR(64)  NOT NULL UNIQUE,
    [ip_address]       NVARCHAR(45)  NOT NULL,
    [ip_country]       NVARCHAR(2)   DEFAULT NULL,
    [ip_is_proxy]      BIT  NOT NULL DEFAULT 0,
    [ip_is_vpn]        BIT  NOT NULL DEFAULT 0,
    [hwid_hash]        NVARCHAR(64)  DEFAULT NULL,
    [client_version]   NVARCHAR(32)  DEFAULT NULL,
    [guard_version]    NVARCHAR(32)  DEFAULT NULL,
    [started_at]       DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    [ended_at]         DATETIME2(0) DEFAULT NULL,
    [duration_s]       INT DEFAULT NULL,
    [disconnect_reason] NVARCHAR(128) DEFAULT NULL,
    [zone_id]          INT DEFAULT NULL,
    [pos_x]            FLOAT DEFAULT NULL,
    [pos_y]            FLOAT DEFAULT NULL,
    [anomaly_count]    SMALLINT NOT NULL DEFAULT 0,
    CONSTRAINT [FK_tbl_player_sessions_1] FOREIGN KEY ([tracked_player_id]) REFERENCES [tbl_tracked_players]([id]) ON DELETE CASCADE
);
END
GO



IF OBJECT_ID(N'[tbl_hardware_fingerprints]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_hardware_fingerprints] (
    [id]               INT IDENTITY(1,1) PRIMARY KEY,
    [hwid_hash]        NVARCHAR(64)  NOT NULL UNIQUE,
    [components_json]  NVARCHAR(MAX)         DEFAULT NULL,
    [first_seen_at]    DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    [last_seen_at]     DATETIME2(0) DEFAULT NULL,
    [ban_status]       NVARCHAR(16) NOT NULL DEFAULT 'clean' CHECK ([ban_status] IN (N'clean', N'flagged', N'banned')),
    [ban_reason]       NVARCHAR(255) DEFAULT NULL,
    [banned_at]        DATETIME2(0) DEFAULT NULL,
    [shared_blacklist] BIT  NOT NULL DEFAULT 0
);
END
GO



-- ============================================================
--  SECTION 5: BAN MANAGEMENT
-- ============================================================

IF OBJECT_ID(N'[tbl_bans]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_bans] (
    [id]               BIGINT IDENTITY(1,1) PRIMARY KEY,
    [subscription_id]  INT NOT NULL,
    [ban_type]         NVARCHAR(16) NOT NULL CHECK ([ban_type] IN (N'account', N'hwid', N'ip', N'ip_range', N'temp_account', N'temp_hwid')),
    [target_value]     NVARCHAR(128) NOT NULL,
    [game_char_id]     BIGINT DEFAULT NULL,
    [game_user_id]     BIGINT DEFAULT NULL,
    [char_name]        NVARCHAR(64)  DEFAULT NULL,
    [account_name]     NVARCHAR(64)  DEFAULT NULL,
    [reason]           NVARCHAR(512) NOT NULL,
    [category]         NVARCHAR(16) NOT NULL DEFAULT 'other' CHECK ([category] IN (N'speed_hack', N'bot', N'packet_exploit', N'duplication', N'damage_hack', N'rmt', N'manual', N'other')),
    [severity]         NVARCHAR(16) NOT NULL DEFAULT 'temp_ban' CHECK ([severity] IN (N'warning', N'temp_ban', N'permanent_ban')),
    [issued_by]        INT DEFAULT NULL,
    [is_automated]     BIT  NOT NULL DEFAULT 0,
    [evidence_json]    NVARCHAR(MAX)         DEFAULT NULL,
    [appeal_status]    NVARCHAR(16) NOT NULL DEFAULT 'none' CHECK ([appeal_status] IN (N'none', N'pending', N'approved', N'denied')),
    [issued_at]        DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    [expires_at]       DATETIME2(0) DEFAULT NULL,
    [lifted_at]        DATETIME2(0) DEFAULT NULL,
    [lifted_by]        INT DEFAULT NULL,
    [lift_reason]      NVARCHAR(MAX) DEFAULT NULL,
    [is_active]        BIT  NOT NULL DEFAULT 1,
    CONSTRAINT [FK_tbl_bans_1] FOREIGN KEY ([subscription_id]) REFERENCES [tbl_subscriptions]([id]) ON DELETE CASCADE
);
END
GO



IF OBJECT_ID(N'[tbl_ban_appeals]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_ban_appeals] (
    [id]               INT IDENTITY(1,1) PRIMARY KEY,
    [ban_id]           BIGINT NOT NULL,
    [submitted_by]     NVARCHAR(64)  NOT NULL,
    [contact_email]    NVARCHAR(255) NOT NULL,
    [appeal_text]      NVARCHAR(MAX) NOT NULL,
    [supporting_info]  NVARCHAR(MAX) DEFAULT NULL,
    [status]           NVARCHAR(16) NOT NULL DEFAULT 'pending' CHECK ([status] IN (N'pending', N'under_review', N'approved', N'denied')),
    [reviewed_by]      INT DEFAULT NULL,
    [review_notes]     NVARCHAR(MAX) DEFAULT NULL,
    [submitted_at]     DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    [reviewed_at]      DATETIME2(0) DEFAULT NULL,
    CONSTRAINT [FK_tbl_ban_appeals_1] FOREIGN KEY ([ban_id]) REFERENCES [tbl_bans]([id]) ON DELETE CASCADE
);
END
GO



IF OBJECT_ID(N'[tbl_ban_strikes]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_ban_strikes] (
    [id]               INT IDENTITY(1,1) PRIMARY KEY,
    [subscription_id]  INT NOT NULL,
    [tracked_player_id] BIGINT NOT NULL,
    [strike_number]    TINYINT NOT NULL,
    [trigger_event_id] BIGINT DEFAULT NULL,
    [action_taken]     NVARCHAR(128) NOT NULL,
    [issued_at]        DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    CONSTRAINT [FK_tbl_ban_strikes_1] FOREIGN KEY ([tracked_player_id]) REFERENCES [tbl_tracked_players]([id]) ON DELETE CASCADE
);
END
GO



-- ============================================================
--  SECTION 6: DETECTION EVENTS
-- ============================================================

IF OBJECT_ID(N'[tbl_detection_events]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_detection_events] (
    [id]               BIGINT IDENTITY(1,1) PRIMARY KEY,
    [subscription_id]  INT NOT NULL,
    [session_id]       BIGINT DEFAULT NULL,
    [tracked_player_id] BIGINT DEFAULT NULL,
    [detection_type]   NVARCHAR(32) NOT NULL CHECK ([detection_type] IN (N'memory_signature', N'dll_injection', N'anti_debug', N'code_integrity', N'vm_sandbox', N'packet_manipulation', N'speed_hack', N'bot_packet_rate', N'proxy_vpn', N'file_hash_mismatch', N'cheat_process', N'input_entropy', N'behavioral_anomaly', N'captcha_fail', N'captcha_timeout', N'auto_loot_pattern', N'auto_potion_pattern', N'position_invalid', N'damage_invalid', N'economy_anomaly', N'multi_client', N'honeypot', N'rmt_pattern', N'manual_flag')),
    [severity]         NVARCHAR(16) NOT NULL DEFAULT 'warning' CHECK ([severity] IN (N'info', N'warning', N'critical')),
    [confidence]       TINYINT NOT NULL DEFAULT 50,
    [description]      NVARCHAR(512) NOT NULL,
    [raw_data_json]    NVARCHAR(MAX) DEFAULT NULL,
    [auto_actioned]    BIT NOT NULL DEFAULT 0,
    [action_taken]     NVARCHAR(128) DEFAULT NULL,
    [reviewed]         BIT NOT NULL DEFAULT 0,
    [reviewed_by]      INT DEFAULT NULL,
    [reviewed_at]      DATETIME2(0) DEFAULT NULL,
    [review_verdict]   NVARCHAR(16) DEFAULT NULL CHECK ([review_verdict] IN (N'confirmed', N'false_positive', N'inconclusive')),
    [detected_at]      DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    CONSTRAINT [FK_tbl_detection_events_1] FOREIGN KEY ([subscription_id]) REFERENCES [tbl_subscriptions]([id]) ON DELETE CASCADE
);
END
GO



IF OBJECT_ID(N'[tbl_cheat_signatures]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_cheat_signatures] (
    [id]               INT IDENTITY(1,1) PRIMARY KEY,
    [name]             NVARCHAR(128) NOT NULL,
    [category]         NVARCHAR(16) NOT NULL CHECK ([category] IN (N'memory', N'process', N'dll', N'file', N'packet', N'behavior')),
    [signature_data]   NVARCHAR(MAX) NOT NULL,
    [severity]         NVARCHAR(16) NOT NULL DEFAULT 'medium' CHECK ([severity] IN (N'low', N'medium', N'high', N'critical')),
    [is_active]        BIT NOT NULL DEFAULT 1,
    [added_at]         DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    [updated_at]       DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    [version]          NVARCHAR(16) NOT NULL DEFAULT '1.0',
    [notes]            NVARCHAR(MAX) DEFAULT NULL
);
END
GO



-- ============================================================
--  SECTION 7: CAPTCHA CHALLENGES
-- ============================================================

IF OBJECT_ID(N'[tbl_captcha_challenges]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_captcha_challenges] (
    [id]               BIGINT IDENTITY(1,1) PRIMARY KEY,
    [session_id]       BIGINT NOT NULL,
    [tracked_player_id] BIGINT NOT NULL,
    [challenge_type]   NVARCHAR(16) NOT NULL DEFAULT 'image_select' CHECK ([challenge_type] IN (N'image_select', N'math', N'click_pattern', N'slider')),
    [challenge_data]   NVARCHAR(MAX) NOT NULL,
    [issued_at]        DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    [timeout_seconds]  SMALLINT NOT NULL DEFAULT 30,
    [response_at]      DATETIME2(0) DEFAULT NULL,
    [response_data]    NVARCHAR(MAX) DEFAULT NULL,
    [result]           NVARCHAR(16) NOT NULL DEFAULT 'pending' CHECK ([result] IN (N'pending', N'passed', N'failed', N'timeout')),
    [attempts]         TINYINT NOT NULL DEFAULT 0,
    CONSTRAINT [FK_tbl_captcha_challenges_1] FOREIGN KEY ([session_id]) REFERENCES [tbl_player_sessions]([id]) ON DELETE CASCADE
);
END
GO



-- ============================================================
--  SECTION 8: BOT & BEHAVIORAL ANALYSIS
-- ============================================================

IF OBJECT_ID(N'[tbl_behavioral_profiles]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_behavioral_profiles] (
    [id]               BIGINT IDENTITY(1,1) PRIMARY KEY,
    [tracked_player_id] BIGINT NOT NULL UNIQUE,
    [avg_session_len_s] INT DEFAULT NULL,
    [preferred_zones]  NVARCHAR(MAX) DEFAULT NULL,
    [typical_play_hours] NVARCHAR(MAX) DEFAULT NULL,
    [avg_attack_interval_ms] INT DEFAULT NULL,
    [attack_interval_stddev] FLOAT DEFAULT NULL,
    [avg_move_inputs_per_min] FLOAT DEFAULT NULL,
    [input_entropy_score] FLOAT DEFAULT NULL,
    [loot_pickup_pattern] NVARCHAR(MAX) DEFAULT NULL,
    [potion_use_pattern] NVARCHAR(MAX) DEFAULT NULL,
    [bot_probability]  FLOAT NOT NULL DEFAULT 0.0,
    [last_computed_at] DATETIME2(0) DEFAULT NULL,
    [sample_sessions]  INT NOT NULL DEFAULT 0,
    CONSTRAINT [FK_tbl_behavioral_profiles_1] FOREIGN KEY ([tracked_player_id]) REFERENCES [tbl_tracked_players]([id]) ON DELETE CASCADE
);
END
GO



IF OBJECT_ID(N'[tbl_input_samples]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_input_samples] (
    [id]               BIGINT IDENTITY(1,1) PRIMARY KEY,
    [session_id]       BIGINT NOT NULL,
    [sample_type]      NVARCHAR(16) NOT NULL CHECK ([sample_type] IN (N'mouse_move', N'keyboard', N'attack', N'skill', N'loot', N'potion')),
    [interval_ms]      SMALLINT NOT NULL,
    [recorded_at]      DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    CONSTRAINT [FK_tbl_input_samples_1] FOREIGN KEY ([session_id]) REFERENCES [tbl_player_sessions]([id]) ON DELETE CASCADE
);
END
GO



-- ============================================================
--  SECTION 9: ECONOMY ANOMALY MONITORING
-- ============================================================

IF OBJECT_ID(N'[tbl_economy_snapshots]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_economy_snapshots] (
    [id]               BIGINT IDENTITY(1,1) PRIMARY KEY,
    [subscription_id]  INT NOT NULL,
    [snapshot_time]    DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    [total_gold_in_circulation] BIGINT DEFAULT NULL,
    [total_silk_in_circulation] BIGINT DEFAULT NULL,
    [avg_player_gold]  BIGINT DEFAULT NULL,
    [stddev_player_gold] FLOAT DEFAULT NULL,
    [top_1pct_gold_threshold] BIGINT DEFAULT NULL,
    [active_players]   INT DEFAULT NULL,
    CONSTRAINT [FK_tbl_economy_snapshots_1] FOREIGN KEY ([subscription_id]) REFERENCES [tbl_subscriptions]([id]) ON DELETE CASCADE
);
END
GO



IF OBJECT_ID(N'[tbl_economy_anomalies]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_economy_anomalies] (
    [id]               BIGINT IDENTITY(1,1) PRIMARY KEY,
    [subscription_id]  INT NOT NULL,
    [tracked_player_id] BIGINT DEFAULT NULL,
    [anomaly_type]     NVARCHAR(16) NOT NULL CHECK ([anomaly_type] IN (N'gold_spike', N'silk_spike', N'item_dupe', N'trade_pattern', N'negative_balance', N'rmt_transfer')),
    [description]      NVARCHAR(512) NOT NULL,
    [gold_before]      BIGINT DEFAULT NULL,
    [gold_after]       BIGINT DEFAULT NULL,
    [item_code]        INT DEFAULT NULL,
    [quantity]         INT DEFAULT NULL,
    [transaction_ids]  NVARCHAR(MAX) DEFAULT NULL,
    [status]           NVARCHAR(17) NOT NULL DEFAULT 'pending' CHECK ([status] IN (N'pending', N'investigating', N'confirmed_exploit', N'false_positive', N'resolved')),
    [detected_at]      DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    [resolved_at]      DATETIME2(0) DEFAULT NULL,
    [resolved_by]      INT DEFAULT NULL,
    CONSTRAINT [FK_tbl_economy_anomalies_1] FOREIGN KEY ([subscription_id]) REFERENCES [tbl_subscriptions]([id]) ON DELETE CASCADE
);
END
GO



IF OBJECT_ID(N'[tbl_trade_logs]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_trade_logs] (
    [id]               BIGINT IDENTITY(1,1) PRIMARY KEY,
    [subscription_id]  INT NOT NULL,
    [from_char_id]     BIGINT NOT NULL,
    [to_char_id]       BIGINT NOT NULL,
    [gold_transferred] BIGINT DEFAULT 0,
    [items_json]       NVARCHAR(MAX) DEFAULT NULL,
    [trade_type]       NVARCHAR(16) NOT NULL DEFAULT 'player_trade' CHECK ([trade_type] IN (N'player_trade', N'stall', N'consignment', N'drop_pickup', N'mail')),
    [is_flagged]       BIT NOT NULL DEFAULT 0,
    [flag_reason]      NVARCHAR(255) DEFAULT NULL,
    [occurred_at]      DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    CONSTRAINT [FK_tbl_trade_logs_1] FOREIGN KEY ([subscription_id]) REFERENCES [tbl_subscriptions]([id]) ON DELETE CASCADE
);
END
GO



-- ============================================================
--  SECTION 10: SPEED HACK & PACKET VALIDATION
-- ============================================================

IF OBJECT_ID(N'[tbl_movement_violations]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_movement_violations] (
    [id]               BIGINT IDENTITY(1,1) PRIMARY KEY,
    [session_id]       BIGINT NOT NULL,
    [tracked_player_id] BIGINT NOT NULL,
    [from_x]           FLOAT NOT NULL,
    [from_y]           FLOAT NOT NULL,
    [to_x]             FLOAT NOT NULL,
    [to_y]             FLOAT NOT NULL,
    [distance_units]   FLOAT NOT NULL,
    [elapsed_ms]       INT NOT NULL,
    [max_possible_dist] FLOAT NOT NULL,
    [overshoot_factor] FLOAT NOT NULL,
    [zone_id]          INT DEFAULT NULL,
    [detected_at]      DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    CONSTRAINT [FK_tbl_movement_violations_1] FOREIGN KEY ([session_id]) REFERENCES [tbl_player_sessions]([id]) ON DELETE CASCADE
);
END
GO



IF OBJECT_ID(N'[tbl_damage_violations]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_damage_violations] (
    [id]               BIGINT IDENTITY(1,1) PRIMARY KEY,
    [session_id]       BIGINT NOT NULL,
    [tracked_player_id] BIGINT NOT NULL,
    [skill_id]         INT DEFAULT NULL,
    [target_char_id]   BIGINT DEFAULT NULL,
    [target_mob_id]    INT DEFAULT NULL,
    [damage_dealt]     BIGINT NOT NULL,
    [max_possible_dmg] BIGINT NOT NULL,
    [attacker_stats_json] NVARCHAR(MAX) DEFAULT NULL,
    [target_stats_json] NVARCHAR(MAX) DEFAULT NULL,
    [overshoot_factor] FLOAT NOT NULL,
    [detected_at]      DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    CONSTRAINT [FK_tbl_damage_violations_1] FOREIGN KEY ([session_id]) REFERENCES [tbl_player_sessions]([id]) ON DELETE CASCADE
);
END
GO



IF OBJECT_ID(N'[tbl_packet_violations]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_packet_violations] (
    [id]               BIGINT IDENTITY(1,1) PRIMARY KEY,
    [session_id]       BIGINT NOT NULL,
    [tracked_player_id] BIGINT NOT NULL,
    [opcode]           SMALLINT NOT NULL,
    [violation_type]   NVARCHAR(17) NOT NULL CHECK ([violation_type] IN (N'invalid_sequence', N'out_of_range', N'injection_pattern', N'replay', N'flood')),
    [description]      NVARCHAR(512) NOT NULL,
    [raw_packet_hex]   NVARCHAR(MAX) DEFAULT NULL,
    [detected_at]      DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    CONSTRAINT [FK_tbl_packet_violations_1] FOREIGN KEY ([session_id]) REFERENCES [tbl_player_sessions]([id]) ON DELETE CASCADE
);
END
GO



-- ============================================================
--  SECTION 11: FILE INTEGRITY
-- ============================================================

IF OBJECT_ID(N'[tbl_file_hash_registry]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_file_hash_registry] (
    [id]               INT IDENTITY(1,1) PRIMARY KEY,
    [file_path]        NVARCHAR(512) NOT NULL,
    [expected_sha256]  NVARCHAR(64)  NOT NULL,
    [file_size_bytes]  BIGINT DEFAULT NULL,
    [is_critical]      BIT  NOT NULL DEFAULT 1,
    [enforcement]      NVARCHAR(16) NOT NULL DEFAULT 'block' CHECK ([enforcement] IN (N'warn', N'block')),
    [added_at]         DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    [version_tag]      NVARCHAR(32)  DEFAULT NULL
);
END
GO



IF OBJECT_ID(N'[tbl_file_hash_violations]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_file_hash_violations] (
    [id]               BIGINT IDENTITY(1,1) PRIMARY KEY,
    [session_id]       BIGINT NOT NULL,
    [tracked_player_id] BIGINT NOT NULL,
    [file_path]        NVARCHAR(512) NOT NULL,
    [expected_sha256]  NVARCHAR(64)  NOT NULL,
    [found_sha256]     NVARCHAR(64)  NOT NULL,
    [action_taken]     NVARCHAR(64)  DEFAULT NULL,
    [detected_at]      DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    CONSTRAINT [FK_tbl_file_hash_violations_1] FOREIGN KEY ([session_id]) REFERENCES [tbl_player_sessions]([id]) ON DELETE CASCADE
);
END
GO



-- ============================================================
--  SECTION 12: IP & VPN MANAGEMENT
-- ============================================================

IF OBJECT_ID(N'[tbl_ip_blacklist]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_ip_blacklist] (
    [id]               INT IDENTITY(1,1) PRIMARY KEY,
    [subscription_id]  INT NOT NULL,
    [ip_or_cidr]       NVARCHAR(50)  NOT NULL,
    [reason]           NVARCHAR(255) NOT NULL DEFAULT 'Manual block',
    [added_by]         INT DEFAULT NULL,
    [is_active]        BIT  NOT NULL DEFAULT 1,
    [added_at]         DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    [expires_at]       DATETIME2(0) DEFAULT NULL,
    CONSTRAINT [FK_tbl_ip_blacklist_1] FOREIGN KEY ([subscription_id]) REFERENCES [tbl_subscriptions]([id]) ON DELETE CASCADE
);
END
GO



IF OBJECT_ID(N'[tbl_ip_whitelist]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_ip_whitelist] (
    [id]               INT IDENTITY(1,1) PRIMARY KEY,
    [subscription_id]  INT NOT NULL,
    [ip_or_cidr]       NVARCHAR(50)  NOT NULL,
    [label]            NVARCHAR(128) DEFAULT NULL,
    [added_by]         INT DEFAULT NULL,
    [added_at]         DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    CONSTRAINT [FK_tbl_ip_whitelist_1] FOREIGN KEY ([subscription_id]) REFERENCES [tbl_subscriptions]([id]) ON DELETE CASCADE
);
END
GO



IF OBJECT_ID(N'[tbl_vpn_datacenter_ranges]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_vpn_datacenter_ranges] (
    [id]               INT IDENTITY(1,1) PRIMARY KEY,
    [cidr]             NVARCHAR(50)  NOT NULL UNIQUE,
    [provider_name]    NVARCHAR(128) DEFAULT NULL,
    [type]             NVARCHAR(16) NOT NULL DEFAULT 'vpn' CHECK ([type] IN (N'vpn', N'proxy', N'datacenter', N'tor_exit')),
    [last_updated]     DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME()
);
END
GO



-- ============================================================
--  SECTION 13: MULTI-CLIENT DETECTION
-- ============================================================

IF OBJECT_ID(N'[tbl_concurrent_sessions]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_concurrent_sessions] (
    [id]               BIGINT IDENTITY(1,1) PRIMARY KEY,
    [subscription_id]  INT NOT NULL,
    [hwid_hash]        NVARCHAR(64)  NOT NULL,
    [session_ids]      NVARCHAR(MAX) NOT NULL,
    [client_count]     TINYINT NOT NULL,
    [max_allowed]      TINYINT NOT NULL DEFAULT 1,
    [is_violation]     BIT  NOT NULL DEFAULT 0,
    [action_taken]     NVARCHAR(128) DEFAULT NULL,
    [detected_at]      DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME()
);
END
GO



-- ============================================================
--  SECTION 14: GM TOOLS & SPECTATOR
-- ============================================================

IF OBJECT_ID(N'[tbl_gm_spectate_sessions]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_gm_spectate_sessions] (
    [id]               INT IDENTITY(1,1) PRIMARY KEY,
    [admin_user_id]    INT NOT NULL,
    [tracked_player_id] BIGINT NOT NULL,
    [target_session_id] BIGINT DEFAULT NULL,
    [started_at]       DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    [ended_at]         DATETIME2(0) DEFAULT NULL,
    [notes]            NVARCHAR(MAX) DEFAULT NULL,
    CONSTRAINT [FK_tbl_gm_spectate_sessions_1] FOREIGN KEY ([admin_user_id]) REFERENCES [tbl_admin_users]([id]) ON DELETE CASCADE
);
END
GO



IF OBJECT_ID(N'[tbl_gm_action_log]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_gm_action_log] (
    [id]               BIGINT IDENTITY(1,1) PRIMARY KEY,
    [admin_user_id]    INT NOT NULL,
    [action_type]      NVARCHAR(16) NOT NULL CHECK ([action_type] IN (N'freeze_account', N'unfreeze_account', N'issue_ban', N'lift_ban', N'send_warning', N'issue_captcha', N'teleport_inspect', N'freeze_gold', N'restore_item', N'manual_flag', N'clear_flag')),
    [target_char_id]   BIGINT DEFAULT NULL,
    [target_account]   NVARCHAR(64)  DEFAULT NULL,
    [reason]           NVARCHAR(MAX) DEFAULT NULL,
    [performed_at]     DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    CONSTRAINT [FK_tbl_gm_action_log_1] FOREIGN KEY ([admin_user_id]) REFERENCES [tbl_admin_users]([id]) ON DELETE CASCADE
);
END
GO



IF OBJECT_ID(N'[tbl_honeypot_accounts]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_honeypot_accounts] (
    [id]               INT IDENTITY(1,1) PRIMARY KEY,
    [subscription_id]  INT NOT NULL,
    [char_name]        NVARCHAR(64)  NOT NULL,
    [game_char_id]     BIGINT NOT NULL,
    [zone_id]          INT NOT NULL,
    [pos_x]            FLOAT NOT NULL,
    [pos_y]            FLOAT NOT NULL,
    [is_active]        BIT  NOT NULL DEFAULT 1,
    [trigger_count]    INT NOT NULL DEFAULT 0,
    [last_triggered_at] DATETIME2(0) DEFAULT NULL,
    CONSTRAINT [FK_tbl_honeypot_accounts_1] FOREIGN KEY ([subscription_id]) REFERENCES [tbl_subscriptions]([id]) ON DELETE CASCADE
);
END
GO



IF OBJECT_ID(N'[tbl_honeypot_triggers]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_honeypot_triggers] (
    [id]               BIGINT IDENTITY(1,1) PRIMARY KEY,
    [honeypot_id]      INT NOT NULL,
    [session_id]       BIGINT NOT NULL,
    [tracked_player_id] BIGINT NOT NULL,
    [trigger_type]     NVARCHAR(16) NOT NULL CHECK ([trigger_type] IN (N'target_attempt', N'trade_attempt', N'attack_attempt', N'follow_pattern')),
    [raw_data_json]    NVARCHAR(MAX) DEFAULT NULL,
    [triggered_at]     DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    CONSTRAINT [FK_tbl_honeypot_triggers_1] FOREIGN KEY ([honeypot_id]) REFERENCES [tbl_honeypot_accounts]([id]) ON DELETE CASCADE
);
END
GO



-- ============================================================
--  SECTION 15: CHEAT REPORTS & COMMUNITY REPORTING
-- ============================================================

IF OBJECT_ID(N'[tbl_player_reports]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_player_reports] (
    [id]               BIGINT IDENTITY(1,1) PRIMARY KEY,
    [subscription_id]  INT NOT NULL,
    [reporter_char_id] BIGINT DEFAULT NULL,
    [reported_char_id] BIGINT NOT NULL,
    [reported_account] NVARCHAR(64)  DEFAULT NULL,
    [cheat_category]   NVARCHAR(16) NOT NULL DEFAULT 'other' CHECK ([cheat_category] IN (N'speed_hack', N'bot', N'packet_exploit', N'language_abuse', N'rmt', N'other')),
    [description]      NVARCHAR(MAX) NOT NULL,
    [evidence_text]    NVARCHAR(MAX) DEFAULT NULL,
    [status]           NVARCHAR(16) NOT NULL DEFAULT 'new' CHECK ([status] IN (N'new', N'under_review', N'actioned', N'dismissed')),
    [reviewed_by]      INT DEFAULT NULL,
    [reviewed_at]      DATETIME2(0) DEFAULT NULL,
    [submitted_at]     DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    CONSTRAINT [FK_tbl_player_reports_1] FOREIGN KEY ([subscription_id]) REFERENCES [tbl_subscriptions]([id]) ON DELETE CASCADE
);
END
GO



-- ============================================================
--  SECTION 16: SHARED BLACKLIST (CROSS-SERVER NETWORK)
-- ============================================================

IF OBJECT_ID(N'[tbl_shared_blacklist]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_shared_blacklist] (
    [id]               BIGINT IDENTITY(1,1) PRIMARY KEY,
    [hwid_hash]        NVARCHAR(64)  NOT NULL,
    [ip_or_cidr]       NVARCHAR(50)  DEFAULT NULL,
    [reported_by_server] NVARCHAR(128) DEFAULT NULL,
    [ban_category]     NVARCHAR(16) NOT NULL DEFAULT 'other' CHECK ([ban_category] IN (N'speed_hack', N'bot', N'packet_exploit', N'duplication', N'damage_hack', N'rmt', N'other')),
    [confidence]       TINYINT NOT NULL DEFAULT 75,
    [cross_server_hits] SMALLINT NOT NULL DEFAULT 1,
    [first_reported_at] DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    [last_reported_at] DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    [is_active]        BIT  NOT NULL DEFAULT 1,
    CONSTRAINT [uq_shared_hwid] UNIQUE ([hwid_hash])
);
END
GO



-- ============================================================
--  SECTION 17: ALERT & NOTIFICATION CONFIG
-- ============================================================

IF OBJECT_ID(N'[tbl_alert_config]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_alert_config] (
    [id]               INT IDENTITY(1,1) PRIMARY KEY,
    [subscription_id]  INT NOT NULL UNIQUE,
    [discord_webhook]  NVARCHAR(512) DEFAULT NULL,
    [discord_enabled]  BIT  NOT NULL DEFAULT 0,
    [email_alerts]     BIT  NOT NULL DEFAULT 0,
    [alert_email]      NVARCHAR(255) DEFAULT NULL,
    [min_severity]     NVARCHAR(16) NOT NULL DEFAULT 'critical' CHECK ([min_severity] IN (N'info', N'warning', N'critical')),
    [alert_on_ban]     BIT  NOT NULL DEFAULT 1,
    [alert_on_critical] BIT NOT NULL DEFAULT 1,
    [alert_on_economy] BIT NOT NULL DEFAULT 1,
    [quiet_hours_start] TINYINT DEFAULT NULL,
    [quiet_hours_end]  TINYINT DEFAULT NULL,
    CONSTRAINT [FK_tbl_alert_config_1] FOREIGN KEY ([subscription_id]) REFERENCES [tbl_subscriptions]([id]) ON DELETE CASCADE
);
END
GO



IF OBJECT_ID(N'[tbl_alert_dispatch_log]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_alert_dispatch_log] (
    [id]               BIGINT IDENTITY(1,1) PRIMARY KEY,
    [subscription_id]  INT NOT NULL,
    [channel]          NVARCHAR(16) NOT NULL CHECK ([channel] IN (N'discord', N'email', N'in_panel')),
    [severity]         NVARCHAR(16) NOT NULL CHECK ([severity] IN (N'info', N'warning', N'critical')),
    [title]            NVARCHAR(255) NOT NULL,
    [body]             NVARCHAR(MAX) NOT NULL,
    [related_event_id] BIGINT DEFAULT NULL,
    [sent_at]          DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    [delivery_status]  NVARCHAR(16) NOT NULL DEFAULT 'queued' CHECK ([delivery_status] IN (N'sent', N'failed', N'queued'))
);
END
GO



-- ============================================================
--  SECTION 18: DETECTION THRESHOLDS & TUNING
-- ============================================================

IF OBJECT_ID(N'[tbl_detection_config]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_detection_config] (
    [id]               INT IDENTITY(1,1) PRIMARY KEY,
    [subscription_id]  INT NOT NULL UNIQUE,
    -- Speed Hack,
    [speed_overshoot_threshold] FLOAT NOT NULL DEFAULT 1.15,
    [speed_violations_before_ban] TINYINT NOT NULL DEFAULT 3,
    -- Bot Detection,
    [attack_interval_stddev_threshold] FLOAT NOT NULL DEFAULT 8.0,
    [input_entropy_bot_threshold] FLOAT NOT NULL DEFAULT 0.25,
    [bot_probability_flag_threshold] FLOAT NOT NULL DEFAULT 0.75,
    [bot_probability_ban_threshold] FLOAT NOT NULL DEFAULT 0.92,
    -- Trust Score,
    [trust_score_captcha_threshold] TINYINT NOT NULL DEFAULT 60,
    [trust_score_flag_threshold] TINYINT NOT NULL DEFAULT 40,
    [trust_score_ban_threshold] TINYINT NOT NULL DEFAULT 20,
    -- Economy,
    [gold_spike_multiplier] FLOAT NOT NULL DEFAULT 10.0,
    [rmt_transfer_gold_threshold] BIGINT NOT NULL DEFAULT 500000000,
    -- Multi-Client,
    [max_clients_per_hwid] TINYINT NOT NULL DEFAULT 1,
    -- Strike System,
    [strike_1_ban_hours] SMALLINT NOT NULL DEFAULT 1,
    [strike_2_ban_hours] SMALLINT NOT NULL DEFAULT 24,
    [strike_3_action] NVARCHAR(16) NOT NULL DEFAULT 'hwid_ban' CHECK ([strike_3_action] IN (N'hwid_ban', N'account_ban', N'permanent')),
    -- VPN,
    [block_vpn] BIT NOT NULL DEFAULT 0,
    [block_proxy] BIT NOT NULL DEFAULT 0,
    -- CAPTCHA,
    [captcha_timeout_seconds] SMALLINT NOT NULL DEFAULT 30,
    [captcha_fail_action] NVARCHAR(16) NOT NULL DEFAULT 'kick' CHECK ([captcha_fail_action] IN (N'kick', N'flag', N'strike')),
    CONSTRAINT [FK_tbl_detection_config_1] FOREIGN KEY ([subscription_id]) REFERENCES [tbl_subscriptions]([id]) ON DELETE CASCADE
);
END
GO



-- ============================================================
--  SECTION 19: DASHBOARD STATISTICS CACHE
-- ============================================================

IF OBJECT_ID(N'[tbl_stats_cache]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_stats_cache] (
    [id]               INT IDENTITY(1,1) PRIMARY KEY,
    [subscription_id]  INT NOT NULL,
    [stat_key]         NVARCHAR(64)  NOT NULL,
    [stat_value]       NVARCHAR(MAX) NOT NULL,
    [computed_at]      DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    CONSTRAINT [uq_sub_stat] UNIQUE ([subscription_id],[stat_key]),
    CONSTRAINT [FK_tbl_stats_cache_1] FOREIGN KEY ([subscription_id]) REFERENCES [tbl_subscriptions]([id]) ON DELETE CASCADE
);
END
GO



-- ============================================================
--  SECTION 20: SYSTEM / GUARD AGENT LOGS
-- ============================================================

IF OBJECT_ID(N'[tbl_guard_agent_log]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_guard_agent_log] (
    [id]               BIGINT IDENTITY(1,1) PRIMARY KEY,
    [subscription_id]  INT NOT NULL,
    [log_level]        NVARCHAR(16) NOT NULL DEFAULT 'INFO' CHECK ([log_level] IN (N'DEBUG', N'INFO', N'WARN', N'ERROR', N'CRITICAL')),
    [component]        NVARCHAR(64)  NOT NULL,
    [message]          NVARCHAR(MAX) NOT NULL,
    [context_json]     NVARCHAR(MAX) DEFAULT NULL,
    [logged_at]        DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME()
);
END
GO



IF OBJECT_ID(N'[tbl_signature_update_history]', N'U') IS NULL
BEGIN
CREATE TABLE [tbl_signature_update_history] (
    [id]               INT IDENTITY(1,1) PRIMARY KEY,
    [subscription_id]  INT NOT NULL,
    [update_version]   NVARCHAR(32)  NOT NULL,
    [signatures_added] SMALLINT NOT NULL DEFAULT 0,
    [signatures_removed] SMALLINT NOT NULL DEFAULT 0,
    [signatures_updated] SMALLINT NOT NULL DEFAULT 0,
    [applied_at]       DATETIME2(0) NOT NULL DEFAULT SYSUTCDATETIME(),
    CONSTRAINT [FK_tbl_signature_update_history_1] FOREIGN KEY ([subscription_id]) REFERENCES [tbl_subscriptions]([id]) ON DELETE CASCADE
);
END
GO



-- ============================================================
-- ============================================================
--  DEFAULT DATA INSERTS (OPTIONAL)
--  Commented out to avoid errors; create subscriptions/admin users via API.
-- ============================================================
--
-- Example seed data (uncomment and adjust if you want a demo record):
-- IF NOT EXISTS (SELECT 1 FROM dbo.tbl_subscriptions WHERE license_key = N'TBAG-DEMO-0000-0000-000000000000')
-- BEGIN
--   INSERT INTO dbo.tbl_subscriptions (license_key, owner_email, owner_username, plan, status, server_name, max_online_slots)
--   VALUES (N'TBAG-DEMO-0000-0000-000000000000', N'admin@yourserver.com', N'admin', N'professional', N'active', N'My Silkroad Server', 500);
-- END
--
-- IF NOT EXISTS (SELECT 1 FROM dbo.tbl_detection_config WHERE subscription_id = 1)
--   INSERT INTO dbo.tbl_detection_config (subscription_id) VALUES (1);
--
-- IF NOT EXISTS (SELECT 1 FROM dbo.tbl_alert_config WHERE subscription_id = 1)
--   INSERT INTO dbo.tbl_alert_config (subscription_id) VALUES (1);
--
-- IF NOT EXISTS (SELECT 1 FROM dbo.tbl_subscription_feature_flags WHERE subscription_id = 1 AND feature_key = N'memory_scan')
--   INSERT INTO dbo.tbl_subscription_feature_flags (subscription_id, feature_key, enabled) VALUES (1, N'memory_scan', 1);
--
--  Auto-update timestamp triggers (SQL Server)
-- ============================================================

IF OBJECT_ID(N'[trg_tbl_server_connections_updated_at]', N'TR') IS NOT NULL
    DROP TRIGGER [trg_tbl_server_connections_updated_at];
GO
CREATE TRIGGER [trg_tbl_server_connections_updated_at] ON [tbl_server_connections]
AFTER UPDATE
AS
BEGIN
    SET NOCOUNT ON;
    UPDATE t
        SET [updated_at] = SYSUTCDATETIME()
    FROM [tbl_server_connections] t
    INNER JOIN inserted i ON t.[id] = i.[id];
END
GO

IF OBJECT_ID(N'[trg_tbl_cheat_signatures_updated_at]', N'TR') IS NOT NULL
    DROP TRIGGER [trg_tbl_cheat_signatures_updated_at];
GO
CREATE TRIGGER [trg_tbl_cheat_signatures_updated_at] ON [tbl_cheat_signatures]
AFTER UPDATE
AS
BEGIN
    SET NOCOUNT ON;
    UPDATE t
        SET [updated_at] = SYSUTCDATETIME()
    FROM [tbl_cheat_signatures] t
    INNER JOIN inserted i ON t.[id] = i.[id];
END
GO

IF OBJECT_ID(N'[trg_tbl_vpn_datacenter_ranges_last_updated]', N'TR') IS NOT NULL
    DROP TRIGGER [trg_tbl_vpn_datacenter_ranges_last_updated];
GO
CREATE TRIGGER [trg_tbl_vpn_datacenter_ranges_last_updated] ON [tbl_vpn_datacenter_ranges]
AFTER UPDATE
AS
BEGIN
    SET NOCOUNT ON;
    UPDATE t
        SET [last_updated] = SYSUTCDATETIME()
    FROM [tbl_vpn_datacenter_ranges] t
    INNER JOIN inserted i ON t.[id] = i.[id];
END
GO

IF OBJECT_ID(N'[trg_tbl_shared_blacklist_last_reported_at]', N'TR') IS NOT NULL
    DROP TRIGGER [trg_tbl_shared_blacklist_last_reported_at];
GO
CREATE TRIGGER [trg_tbl_shared_blacklist_last_reported_at] ON [tbl_shared_blacklist]
AFTER UPDATE
AS
BEGIN
    SET NOCOUNT ON;
    UPDATE t
        SET [last_reported_at] = SYSUTCDATETIME()
    FROM [tbl_shared_blacklist] t
    INNER JOIN inserted i ON t.[id] = i.[id];
END
GO