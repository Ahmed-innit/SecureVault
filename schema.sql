DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS customers;
DROP TABLE IF EXISTS loans;
DROP TABLE IF EXISTS audit_log;

CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('customer', 'officer', 'auditor', 'admin')),
    totp_secret TEXT,
    failed_attempts INTEGER DEFAULT 0,
    locked_until TEXT,
    last_totp_step INTEGER
);

CREATE TABLE customers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER UNIQUE NOT NULL,
    full_name TEXT NOT NULL,
    cnic_enc TEXT NOT NULL,
    income_enc TEXT NOT NULL,
    account_enc TEXT NOT NULL,
    assigned_officer_id INTEGER,
    FOREIGN KEY (user_id) REFERENCES users(id),
    FOREIGN KEY (assigned_officer_id) REFERENCES users(id)
);

CREATE TABLE loans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    customer_id INTEGER NOT NULL,
    amount REAL NOT NULL,
    purpose TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING' CHECK(status IN ('PENDING', 'APPROVED', 'REJECTED')),
    decided_by INTEGER,
    decided_at TEXT,
    signature TEXT,
    decision_notes TEXT DEFAULT '',
    sig_version TEXT DEFAULT 'v2',
    sig_key_id TEXT,
    FOREIGN KEY (customer_id) REFERENCES customers(id),
    FOREIGN KEY (decided_by) REFERENCES users(id)
);

CREATE TABLE audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    details TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    hash_version TEXT NOT NULL DEFAULT 'v2',
    key_id TEXT
);
