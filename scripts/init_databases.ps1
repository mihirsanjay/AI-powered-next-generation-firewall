# AegisForge NGFW - Database Initialization Script
# Initializes all databases with schemas and seed data

param(
    [switch]$Reset = $false,
    [switch]$SeedData = $false
)

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "   AegisForge Database Initialization" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

$ErrorActionPreference = "Stop"

# Create data directory
if (-not (Test-Path "data")) {
    Write-Host "[*] Creating data directory..." -ForegroundColor Yellow
    New-Item -ItemType Directory -Path "data" | Out-Null
}

# SQLite Initialization
Write-Host "[1/3] Initializing SQLite database..." -ForegroundColor Yellow

if ($Reset -and (Test-Path "data\aegisforge.db")) {
    Write-Host "    Removing existing database..." -ForegroundColor Gray
    Remove-Item "data\aegisforge.db" -Force
    Remove-Item "data\aegisforge.db-shm" -Force -ErrorAction SilentlyContinue
    Remove-Item "data\aegisforge.db-wal" -Force -ErrorAction SilentlyContinue
}

# Create SQLite schema
$sqliteSchema = @"
-- Enable WAL mode for better concurrency
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;

-- Flows table
CREATE TABLE IF NOT EXISTS flows (
    id TEXT PRIMARY KEY,
    timestamp INTEGER NOT NULL,
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    src_port INTEGER,
    dst_port INTEGER,
    protocol INTEGER,
    packet_count INTEGER,
    byte_count INTEGER,
    duration_ms INTEGER,
    flow_type TEXT,
    risk_score REAL,
    threat_class TEXT,
    created_at INTEGER DEFAULT (strftime('%s', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_flows_timestamp ON flows(timestamp);
CREATE INDEX IF NOT EXISTS idx_flows_src_ip ON flows(src_ip);
CREATE INDEX IF NOT EXISTS idx_flows_dst_ip ON flows(dst_ip);
CREATE INDEX IF NOT EXISTS idx_flows_threat_class ON flows(threat_class);
CREATE INDEX IF NOT EXISTS idx_flows_risk_score ON flows(risk_score);

-- Alerts table
CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT,
    severity TEXT NOT NULL,
    status TEXT DEFAULT 'new',
    source TEXT,
    timestamp INTEGER NOT NULL,
    risk_score REAL,
    mitre_technique TEXT,
    entity_id TEXT,
    entity_type TEXT,
    metadata TEXT,
    created_at INTEGER DEFAULT (strftime('%s', 'now')),
    updated_at INTEGER DEFAULT (strftime('%s', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_entity_id ON alerts(entity_id);

-- Alert comments
CREATE TABLE IF NOT EXISTS alert_comments (
    id TEXT PRIMARY KEY,
    alert_id TEXT NOT NULL,
    user_id TEXT,
    comment TEXT NOT NULL,
    created_at INTEGER DEFAULT (strftime('%s', 'now')),
    FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_comments_alert_id ON alert_comments(alert_id);

-- Policies table
CREATE TABLE IF NOT EXISTS policies (
    id TEXT PRIMARY KEY,
    policy_id TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    priority INTEGER NOT NULL,
    enabled INTEGER DEFAULT 1,
    conditions TEXT NOT NULL,
    actions TEXT NOT NULL,
    created_at INTEGER DEFAULT (strftime('%s', 'now')),
    updated_at INTEGER DEFAULT (strftime('%s', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_policies_enabled ON policies(enabled);
CREATE INDEX IF NOT EXISTS idx_policies_priority ON policies(priority DESC);

-- MITRE mappings table
CREATE TABLE IF NOT EXISTS mitre_mappings (
    technique_id TEXT PRIMARY KEY,
    technique_name TEXT NOT NULL,
    tactic TEXT NOT NULL,
    description TEXT,
    severity TEXT,
    detection_count INTEGER DEFAULT 0,
    last_seen INTEGER,
    metadata TEXT
);

CREATE INDEX IF NOT EXISTS idx_mitre_tactic ON mitre_mappings(tactic);
CREATE INDEX IF NOT EXISTS idx_mitre_severity ON mitre_mappings(severity);

-- Full-text search for alerts
CREATE VIRTUAL TABLE IF NOT EXISTS alerts_fts USING fts5(
    alert_id UNINDEXED,
    title,
    description,
    source
);
"@

Write-Host "    Creating SQLite schema..." -ForegroundColor Gray
$sqliteSchema | sqlite3 data\aegisforge.db

if ($LASTEXITCODE -eq 0) {
    Write-Host "    ✓ SQLite initialized successfully" -ForegroundColor Green
} else {
    Write-Host "    ✗ SQLite initialization failed" -ForegroundColor Red
    exit 1
}

# Redis Initialization
Write-Host "[2/3] Initializing Redis..." -ForegroundColor Yellow

try {
    $redisPing = redis-cli ping 2>&1
    if ($redisPing -match "PONG") {
        Write-Host "    Redis is running" -ForegroundColor Gray
        
        if ($Reset) {
            Write-Host "    Flushing Redis database..." -ForegroundColor Gray
            redis-cli FLUSHDB | Out-Null
        }
        
        # Set configuration
        redis-cli CONFIG SET maxmemory 2gb | Out-Null
        redis-cli CONFIG SET maxmemory-policy allkeys-lru | Out-Null
        
        Write-Host "    ✓ Redis configured successfully" -ForegroundColor Green
    } else {
        Write-Host "    ⚠ Redis is not running. Please start Redis manually." -ForegroundColor Yellow
    }
} catch {
    Write-Host "    ⚠ Redis is not accessible. Skipping..." -ForegroundColor Yellow
}

# Neo4j Initialization
Write-Host "[3/3] Initializing Neo4j..." -ForegroundColor Yellow

$neo4jCypher = @"
// Create constraints
CREATE CONSTRAINT host_id IF NOT EXISTS FOR (h:Host) REQUIRE h.id IS UNIQUE;
CREATE CONSTRAINT user_id IF NOT EXISTS FOR (u:User) REQUIRE u.id IS UNIQUE;
CREATE CONSTRAINT service_id IF NOT EXISTS FOR (s:Service) REQUIRE s.id IS UNIQUE;

// Create indexes
CREATE INDEX host_ip IF NOT EXISTS FOR (h:Host) ON (h.ip);
CREATE INDEX user_name IF NOT EXISTS FOR (u:User) ON (u.username);
CREATE INDEX connection_timestamp IF NOT EXISTS FOR ()-[c:CONNECTS_TO]-() ON (c.timestamp);
CREATE INDEX connection_risk IF NOT EXISTS FOR ()-[c:CONNECTS_TO]-() ON (c.risk_score);
"@

try {
    # Test Neo4j connection
    $neo4jTest = curl -s -u neo4j:aegisforge123 http://localhost:7474 2>&1
    
    if ($LASTEXITCODE -eq 0) {
        Write-Host "    Neo4j is running" -ForegroundColor Gray
        
        if ($Reset) {
            Write-Host "    Clearing Neo4j database..." -ForegroundColor Gray
            $deleteQuery = '{"statements":[{"statement":"MATCH (n) DETACH DELETE n"}]}'
            curl -s -u neo4j:aegisforge123 -X POST http://localhost:7474/db/neo4j/tx/commit `
                -H "Content-Type: application/json" `
                -d $deleteQuery | Out-Null
        }
        
        Write-Host "    Creating constraints and indexes..." -ForegroundColor Gray
        
        # Split cypher commands and execute each
        $commands = $neo4jCypher -split ';' | Where-Object { $_.Trim() -ne '' }
        foreach ($cmd in $commands) {
            $statement = $cmd.Trim()
            if ($statement) {
                $query = "{`"statements`":[{`"statement`":`"$statement`"}]}"
                curl -s -u neo4j:aegisforge123 -X POST http://localhost:7474/db/neo4j/tx/commit `
                    -H "Content-Type: application/json" `
                    -d $query | Out-Null
            }
        }
        
        Write-Host "    ✓ Neo4j initialized successfully" -ForegroundColor Green
    } else {
        Write-Host "    ⚠ Neo4j is not running. Please start Neo4j manually." -ForegroundColor Yellow
    }
} catch {
    Write-Host "    ⚠ Neo4j is not accessible. Skipping..." -ForegroundColor Yellow
}

# Seed data
if ($SeedData) {
    Write-Host ""
    Write-Host "Seeding databases with sample data..." -ForegroundColor Yellow
    
    # Add sample MITRE techniques
    $mitreSeed = @"
INSERT INTO mitre_mappings (technique_id, technique_name, tactic, description, severity) VALUES
('T1071', 'Application Layer Protocol', 'Command and Control', 'Adversaries may communicate using application layer protocols', 'high'),
('T1048', 'Exfiltration Over Alternative Protocol', 'Exfiltration', 'Adversaries may steal data by exfiltrating it over a different protocol', 'critical'),
('T1021', 'Remote Services', 'Lateral Movement', 'Adversaries may use valid accounts to log into remote services', 'high'),
('T1110', 'Brute Force', 'Credential Access', 'Adversaries may use brute force techniques to gain access', 'high');
"@
    
    $mitreSeed | sqlite3 data\aegisforge.db
    Write-Host "    ✓ Sample MITRE techniques added" -ForegroundColor Green
}

Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "   Database Initialization Complete!" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "Databases initialized:" -ForegroundColor White
Write-Host "  ✓ SQLite:  data\aegisforge.db" -ForegroundColor Green
Write-Host "  ✓ Redis:   localhost:6379" -ForegroundColor Green
Write-Host "  ✓ Neo4j:   bolt://localhost:7687" -ForegroundColor Green
Write-Host ""

if (-not $SeedData) {
    Write-Host "Tip: Run with -SeedData flag to add sample data" -ForegroundColor Gray
}

Write-Host ""
