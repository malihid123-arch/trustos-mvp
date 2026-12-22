BEGIN;

INSERT INTO deals (id, channel, status)
VALUES ('11111111-1111-1111-1111-111111111111', 'whatsapp', 'active')
ON CONFLICT (id) DO NOTHING;

INSERT INTO living_clauses (
  id, deal_id, clause_key, version, type, status,
  source_message_id, author_party_id, author_role, payload, integrity_hash
)
VALUES (
  '22222222-2222-2222-2222-222222222222',
  '11111111-1111-1111-1111-111111111111',
  'kitchen_power', 1, 'scope_change', 'locked',
  'wamid.seed.001', 'usr_contractor_1', 'contractor',
  '{"summary":"הוספת 2 נקודות חשמל במטבח","delta_amount":600,"vat_included":false}'::jsonb,
  '9f86d081884c7d659a2feaa0c55ad0159f86d081884c7d659a2feaa0c55ad015'
)
ON CONFLICT (id) DO NOTHING;

INSERT INTO clause_evidence (id, clause_id, kind, storage_uri, sha256, captured_at)
VALUES (
  '33333333-3333-3333-3333-333333333333',
  '22222222-2222-2222-2222-222222222222',
  'image',
  's3://trustos-private/seed/kitchen.jpg',
  'e3b0c44298fc1c149afbf4c8996fb924e3b0c44298fc1c149afbf4c8996fb924',
  now()
)
ON CONFLICT (id) DO NOTHING;

INSERT INTO clause_approvals (clause_id, party_id, role, method)
VALUES
  ('22222222-2222-2222-2222-222222222222', 'usr_contractor_1', 'contractor', 'wa_button'),
  ('22222222-2222-2222-2222-222222222222', 'usr_client_1', 'client', 'otp_link')
ON CONFLICT (clause_id, party_id) DO NOTHING;

COMMIT;
