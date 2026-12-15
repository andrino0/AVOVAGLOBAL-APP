PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS users (
 id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE COLLATE NOCASE, display_name TEXT NOT NULL,
 password_salt TEXT NOT NULL, password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user',
 created_at TEXT NOT NULL, updated_at TEXT
);
CREATE TABLE IF NOT EXISTS sessions (
 id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 token_hash TEXT NOT NULL UNIQUE, expires_at TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions(user_id);
CREATE TABLE IF NOT EXISTS password_resets (
 id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 token_hash TEXT NOT NULL UNIQUE, expires_at TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS bill_requests (
 id TEXT PRIMARY KEY, requester_id TEXT NOT NULL REFERENCES users(id),
 utility_type TEXT NOT NULL CHECK(utility_type IN ('agua','energia')), amount REAL NOT NULL CHECK(amount>0),
 due_date TEXT NOT NULL, city TEXT NOT NULL, description TEXT, document_key TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('pending_review','available','claimed','paid','rejected','cancelled')),
 claimed_by TEXT REFERENCES users(id), claimed_at TEXT, paid_at TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS bill_requests_owner_idx ON bill_requests(requester_id,created_at);
CREATE INDEX IF NOT EXISTS bill_requests_available_idx ON bill_requests(status,claimed_by,created_at);
CREATE INDEX IF NOT EXISTS bill_requests_claimed_idx ON bill_requests(claimed_by,status);
CREATE TABLE IF NOT EXISTS volunteers (
 id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id), city TEXT NOT NULL,
 phone TEXT, details TEXT, status TEXT NOT NULL CHECK(status IN ('pending_review','approved','paused')),
 created_at TEXT NOT NULL, updated_at TEXT
);
CREATE INDEX IF NOT EXISTS volunteers_user_idx ON volunteers(user_id,status);
CREATE TABLE IF NOT EXISTS participations (
 id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id), module TEXT NOT NULL,
 participation_type TEXT NOT NULL, city TEXT NOT NULL, details TEXT NOT NULL,
 contact_preference TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending_review', created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS participations_user_idx ON participations(user_id,created_at);