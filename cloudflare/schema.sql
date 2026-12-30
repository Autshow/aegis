CREATE TABLE IF NOT EXISTS waitlist (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  plan TEXT,
  message TEXT,
  source TEXT
);
CREATE INDEX IF NOT EXISTS idx_waitlist_ts ON waitlist(ts);

CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  site TEXT,
  agent TEXT,
  role TEXT,
  level TEXT,
  flags TEXT,
  text TEXT,
  url TEXT,
  client_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_level ON events(level, ts);
