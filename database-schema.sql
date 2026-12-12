/**
 * FRAUD DETECTION ENGINE - DATABASE SCHEMA
 * PostgreSQL + PostGIS for geospatial calculations
 */

-- ============================================
-- CORE TABLES
-- ============================================

-- Users table with fraud flags
CREATE TABLE users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email VARCHAR(255) UNIQUE NOT NULL,
  phone_number VARCHAR(20),
  phone_country_code VARCHAR(2),
  is_fraudulent BOOLEAN DEFAULT FALSE,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Cards table with BIN tracking
CREATE TABLE cards (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  card_token VARCHAR(20) UNIQUE NOT NULL,
  bin VARCHAR(6), -- First 6 digits
  is_active BOOLEAN DEFAULT TRUE,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_card_user (user_id),
  INDEX idx_card_bin (bin)
);

-- Transactions table
CREATE TABLE transactions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id),
  card_id UUID NOT NULL REFERENCES cards(id),
  device_id VARCHAR(255),
  amount DECIMAL(12, 2) NOT NULL,
  currency VARCHAR(3) DEFAULT 'USD',
  latitude DECIMAL(10, 8),
  longitude DECIMAL(11, 8),
  merchant_name VARCHAR(255),
  merchant_category VARCHAR(50),
  status VARCHAR(50) DEFAULT 'PENDING', -- PENDING, APPROVED, REVIEWED, BLOCKED
  fraud_verdict VARCHAR(50), -- APPROVE, REVIEW, BLOCK
  fraud_score DECIMAL(5, 2), -- 0-100
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_txn_user (user_id),
  INDEX idx_txn_card (card_id),
  INDEX idx_txn_device (device_id),
  INDEX idx_txn_timestamp (created_at),
  CONSTRAINT chk_lat CHECK (latitude BETWEEN -90 AND 90),
  CONSTRAINT chk_lon CHECK (longitude BETWEEN -180 AND 180)
);

-- Device fingerprint index
CREATE TABLE device_risk_index (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id VARCHAR(255) UNIQUE NOT NULL,
  total_accounts INT DEFAULT 0,
  flagged_accounts INT DEFAULT 0,
  risk_score DECIMAL(5, 2),
  last_updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_device_id (device_id)
);

-- User transaction statistics (denormalized for performance)
CREATE TABLE user_transaction_stats (
  user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  avg_amount DECIMAL(12, 2),
  stddev_amount DECIMAL(12, 2),
  min_amount DECIMAL(12, 2),
  max_amount DECIMAL(12, 2),
  transaction_count INT DEFAULT 0,
  last_transaction_at TIMESTAMP,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_updated (updated_at)
);

-- Fraud rules configuration (Rule 6)
CREATE TABLE fraud_rules (
  id SERIAL PRIMARY KEY,
  rule_number INT UNIQUE,
  name VARCHAR(100),
  enabled BOOLEAN DEFAULT TRUE,
  weight DECIMAL(3, 2),
  threshold_value INT,
  risk_signal_if_triggered DECIMAL(3, 2),
  description TEXT,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Audit trail of fraud engine executions
CREATE TABLE pipeline_executions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  transaction_id UUID NOT NULL REFERENCES transactions(id),
  execution_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  
  -- Rule evaluations
  rule_1_triggered BOOLEAN,
  rule_1_risk_signal DECIMAL(3, 2),
  rule_1_latency_ms DECIMAL(5, 2),
  rule_1_rows_examined INT,
  rule_1_index_used VARCHAR(50),
  
  rule_2_triggered BOOLEAN,
  rule_2_risk_signal DECIMAL(3, 2),
  rule_2_latency_ms DECIMAL(5, 2),
  rule_2_z_score DECIMAL(8, 2),
  rule_2_index_used VARCHAR(50),
  
  rule_3_triggered BOOLEAN,
  rule_3_risk_signal DECIMAL(3, 2),
  rule_3_latency_ms DECIMAL(5, 2),
  rule_3_distance_km DECIMAL(10, 2),
  rule_3_speed_kmh DECIMAL(10, 2),
  rule_3_index_used VARCHAR(50),
  
  rule_4_triggered BOOLEAN,
  rule_4_risk_signal DECIMAL(3, 2),
  rule_4_latency_ms DECIMAL(5, 2),
  rule_4_accounts_on_device INT,
  rule_4_flagged_accounts INT,
  rule_4_index_used VARCHAR(50),
  
  rule_5_triggered BOOLEAN,
  rule_5_risk_signal DECIMAL(3, 2),
  rule_5_latency_ms DECIMAL(5, 2),
  rule_5_network_size INT,
  rule_5_fraudsters_in_network INT,
  rule_5_index_used VARCHAR(50),
  
  -- Summary
  early_exit BOOLEAN DEFAULT FALSE,
  early_exit_reason TEXT,
  final_fraud_score DECIMAL(5, 2),
  final_verdict VARCHAR(50),
  total_execution_ms DECIMAL(6, 2),
  
  INDEX idx_txn (transaction_id),
  INDEX idx_timestamp (execution_timestamp),
  INDEX idx_verdict (final_verdict)
);

-- ============================================
-- INDEXES FOR PERFORMANCE
-- ============================================

-- Rule 1: Velocity Check (Redis in-memory, but backup index)
CREATE INDEX idx_txn_card_timestamp 
  ON transactions(card_id, created_at DESC);

-- Rule 2: Amount Deviation (fast denormalized lookup)
CREATE INDEX idx_user_stats 
  ON user_transaction_stats(user_id);

-- Rule 3: Geolocation (PostGIS spatial index)
CREATE INDEX idx_txn_location 
  ON transactions USING GIST(ll_to_earth(latitude, longitude))
  WHERE status = 'PENDING';

-- Rule 4: Device Fingerprint
CREATE INDEX idx_device_fingerprint 
  ON device_risk_index(device_id, total_accounts DESC);

-- Rule 5: Network Graph (recursive CTE below)
CREATE INDEX idx_users_email_domain 
  ON users(substr(email, position('@' in email) + 1));
CREATE INDEX idx_users_phone_country 
  ON users(phone_country_code);
CREATE INDEX idx_cards_bin 
  ON cards(bin);

-- ============================================
-- RULE 5: NETWORK GRAPH CHECK (Recursive CTE)
-- ============================================

/**
 * Find fraudsters connected via:
 * 1. Same email domain
 * 2. Same phone country code
 * 3. Same card BIN (first 6 digits)
 */
CREATE OR REPLACE FUNCTION find_connected_fraudsters(
  p_user_id UUID,
  p_min_fraudsters_threshold INT DEFAULT 5
)
RETURNS TABLE (
  fraudster_count INT,
  total_connected INT,
  network_paths TEXT
) AS $$
WITH RECURSIVE user_network AS (
  -- Base: the input user
  SELECT 
    u.id,
    u.email,
    u.phone_country_code,
    c.bin,
    u.is_fraudulent,
    1 as depth,
    ARRAY[u.id] as path
  FROM users u
  LEFT JOIN cards c ON u.id = c.user_id
  WHERE u.id = p_user_id
  
  UNION ALL
  
  -- Recursive: find connected users (max depth 3)
  SELECT 
    u.id,
    u.email,
    u.phone_country_code,
    c.bin,
    u.is_fraudulent,
    un.depth + 1,
    un.path || u.id
  FROM user_network un
  JOIN users u ON (
    -- Same email domain
    substr(u.email, position('@' in u.email) + 1) = 
      substr((SELECT email FROM users WHERE id = un.id LIMIT 1), position('@' in (SELECT email FROM users WHERE id = un.id LIMIT 1)) + 1)
    OR
    -- Same phone country code
    u.phone_country_code = (SELECT phone_country_code FROM users WHERE id = un.id LIMIT 1)
    OR
    -- Same card BIN
    EXISTS (
      SELECT 1 FROM cards c1
      JOIN cards c2 ON c1.bin = c2.bin
      WHERE c1.user_id = un.id AND c2.user_id = u.id
    )
  )
  WHERE un.depth < 3
    AND NOT u.id = ANY(un.path) -- Avoid cycles
    AND u.id != p_user_id
)
SELECT 
  COUNT(*) FILTER (WHERE is_fraudulent = TRUE)::INT as fraudster_count,
  COUNT(DISTINCT id)::INT as total_connected,
  string_agg(DISTINCT 'user_' || SUBSTRING(id::TEXT, 1, 8), ', ' ORDER BY 'user_' || SUBSTRING(id::TEXT, 1, 8)) as network_paths
FROM user_network
WHERE id != p_user_id;
$$ LANGUAGE SQL STABLE PARALLEL SAFE;

-- ============================================
-- HELPER FUNCTIONS
-- ============================================

-- Rule 1: Get velocity count (last 60 minutes)
CREATE OR REPLACE FUNCTION get_card_velocity_60m(p_card_id UUID)
RETURNS INT AS $$
SELECT COUNT(*)::INT
FROM transactions
WHERE card_id = p_card_id
  AND created_at > NOW() - INTERVAL '60 minutes'
  AND status = 'PENDING';
$$ LANGUAGE SQL STABLE;

-- Rule 2: Calculate Z-score for transaction amount
CREATE OR REPLACE FUNCTION get_amount_z_score(p_user_id UUID, p_amount DECIMAL)
RETURNS DECIMAL AS $$
SELECT 
  CASE 
    WHEN stats.stddev_amount = 0 THEN 0
    ELSE ABS((p_amount - stats.avg_amount) / stats.stddev_amount)
  END as z_score
FROM user_transaction_stats stats
WHERE stats.user_id = p_user_id;
$$ LANGUAGE SQL STABLE;

-- Rule 3: Calculate required travel speed (Haversine distance)
CREATE OR REPLACE FUNCTION get_required_travel_speed(
  p_last_lat DECIMAL,
  p_last_lon DECIMAL,
  p_current_lat DECIMAL,
  p_current_lon DECIMAL,
  p_time_minutes INT
)
RETURNS DECIMAL AS $$
SELECT 
  CASE 
    WHEN p_time_minutes = 0 THEN 0
    ELSE (
      earth_distance(
        ll_to_earth(p_last_lat, p_last_lon),
        ll_to_earth(p_current_lat, p_current_lon)
      ) / 1000.0 -- Convert meters to km
    ) / (p_time_minutes / 60.0) -- Convert to km/h
  END;
$$ LANGUAGE SQL STABLE;

-- ============================================
-- SAMPLE DATA & CONFIGURATION
-- ============================================

INSERT INTO fraud_rules (rule_number, name, enabled, weight, threshold_value, risk_signal_if_triggered, description) VALUES
  (1, 'Velocity Check', TRUE, 0.25, 3, 0.80, 'Count transactions in last 60 minutes'),
  (2, 'Amount Deviation', TRUE, 0.25, 3, 0.75, 'Z-score threshold for transaction amount'),
  (3, 'Geolocation Anomaly', TRUE, 0.20, 900, 0.85, 'Required travel speed in km/h'),
  (4, 'Device Fingerprint', TRUE, 0.15, 10, 0.70, 'Accounts using this device (with fraud flag)'),
  (5, 'Network Graph Check', TRUE, 0.15, 5, 0.90, 'Fraudsters in connected network');

-- ============================================
-- MATERIALIZED VIEW FOR ANALYTICS
-- ============================================

CREATE MATERIALIZED VIEW fraud_engine_performance AS
SELECT
  DATE(pe.execution_timestamp) as execution_date,
  COUNT(DISTINCT pe.transaction_id) as total_txns_evaluated,
  SUM(CASE WHEN pe.final_verdict = 'BLOCK' THEN 1 ELSE 0 END) as blocked_count,
  SUM(CASE WHEN pe.final_verdict = 'REVIEW' THEN 1 ELSE 0 END) as review_count,
  SUM(CASE WHEN pe.final_verdict = 'APPROVE' THEN 1 ELSE 0 END) as approved_count,
  SUM(CASE WHEN pe.early_exit = TRUE THEN 1 ELSE 0 END) as early_exit_count,
  ROUND(AVG(pe.total_execution_ms)::NUMERIC, 2) as avg_latency_ms,
  ROUND(PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY pe.total_execution_ms), 2) as p95_latency_ms,
  ROUND(PERCENTILE_CONT(0.99) WITHIN GROUP (ORDER BY pe.total_execution_ms), 2) as p99_latency_ms
FROM pipeline_executions pe
GROUP BY DATE(pe.execution_timestamp)
ORDER BY execution_date DESC;

CREATE INDEX idx_fraud_engine_perf_date ON fraud_engine_performance(execution_date DESC);

-- ============================================
-- ALERT RULES (Example for Grafana/PagerDuty)
-- ============================================

CREATE TABLE alert_thresholds (
  id SERIAL PRIMARY KEY,
  alert_name VARCHAR(100) UNIQUE,
  metric VARCHAR(100),
  operator VARCHAR(10), -- '>', '<', '>=', '<=', '='
  threshold_value DECIMAL(10, 2),
  check_interval_minutes INT DEFAULT 5,
  severity VARCHAR(20) DEFAULT 'WARNING', -- INFO, WARNING, CRITICAL
  enabled BOOLEAN DEFAULT TRUE
);

INSERT INTO alert_thresholds (alert_name, metric, operator, threshold_value, severity) VALUES
  ('High block rate', 'blocked_count / total_txns_evaluated', '>', 0.15, 'CRITICAL'),
  ('Early exit spam', 'early_exit_count / total_txns_evaluated', '>', 0.30, 'WARNING'),
  ('Latency SLA breach', 'p95_latency_ms', '>', 40.0, 'CRITICAL'),
  ('Database performance', 'avg_latency_ms', '>', 20.0, 'WARNING');
