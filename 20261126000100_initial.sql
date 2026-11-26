CREATE TABLE sierras_state (
  id integer PRIMARY KEY CHECK (id=1),
  records jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(records)='array')
);
INSERT INTO sierras_state(id) VALUES(1);
CREATE TABLE sierras_sessions (
  token_hash text PRIMARY KEY,
  expires_at timestamptz NOT NULL,
  credential_hash text NOT NULL
);
CREATE TABLE sierras_limits (
  key text PRIMARY KEY,
  count integer NOT NULL,
  expires_at timestamptz NOT NULL
);
