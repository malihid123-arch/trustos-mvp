CREATE TABLE IF NOT EXISTS deals (
  id uuid PRIMARY KEY,
  channel text NOT NULL,
  status text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS living_clauses (
  id uuid PRIMARY KEY,
  deal_id uuid NOT NULL REFERENCES deals(id),
  clause_key text NOT NULL,
  version int NOT NULL,
  type text NOT NULL,
  status text NOT NULL,
  source_message_id text NOT NULL,
  author_party_id text NOT NULL,
  author_role text NOT NULL,
  payload jsonb NOT NULL,
  integrity_hash text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (deal_id, clause_key, version)
);

CREATE TABLE IF NOT EXISTS clause_evidence (
  id uuid PRIMARY KEY,
  clause_id uuid NOT NULL REFERENCES living_clauses(id),
  kind text NOT NULL,
  storage_uri text NOT NULL,
  sha256 text NOT NULL,
  captured_at timestamptz NOT NULL
);

CREATE TABLE IF NOT EXISTS clause_approvals (
  clause_id uuid NOT NULL REFERENCES living_clauses(id),
  party_id text NOT NULL,
  role text NOT NULL,
  method text NOT NULL,
  approved_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (clause_id, party_id)
);

CREATE OR REPLACE FUNCTION prevent_mutation_after_lock() RETURNS trigger AS $$
BEGIN
  IF TG_TABLE_NAME = 'living_clauses' AND OLD.status = 'locked' THEN
    RAISE EXCEPTION 'Immutable record cannot be modified or deleted';
  END IF;
  IF TG_TABLE_NAME = 'clause_evidence' THEN
    RAISE EXCEPTION 'Immutable record cannot be modified or deleted';
  END IF;
  RETURN NULL;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_clauses_immutable ON living_clauses;
CREATE TRIGGER trg_clauses_immutable
BEFORE UPDATE OR DELETE ON living_clauses
FOR EACH ROW EXECUTE FUNCTION prevent_mutation_after_lock();

DROP TRIGGER IF EXISTS trg_evidence_immutable ON clause_evidence;
CREATE TRIGGER trg_evidence_immutable
BEFORE UPDATE OR DELETE ON clause_evidence
FOR EACH ROW EXECUTE FUNCTION prevent_mutation_after_lock();
