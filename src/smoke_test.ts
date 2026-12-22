import crypto from "crypto";
import assert from "assert";
import { lockClauseDossier } from "./lockClause";
import {
  InMemoryDeduplicator,
  parseWhatsappWebhook,
  verifyMetaSignature,
} from "./whatsappWebhook";

function runSmokeTest() {
  const secret = "test_meta_app_secret";
  const samplePayload = {
    entry: [
      {
        changes: [
          {
            value: {
              messages: [
                {
                  id: "wamid.smoke.001",
                  from: "972500000001",
                  timestamp: "1735000000",
                  type: "text",
                  text: { body: "הוספת 2 נקודות חשמל במטבח" },
                },
              ],
            },
          },
        ],
      },
    ],
  };

  const rawBody = JSON.stringify(samplePayload);
  const sig =
    "sha256=" + crypto.createHmac("sha256", secret).update(rawBody).digest("hex");

  const verified = verifyMetaSignature(rawBody, sig, secret);
  assert.strictEqual(verified.valid, true, "HMAC signature should be valid");

  const parsed = parseWhatsappWebhook(samplePayload);
  assert.strictEqual(parsed.length, 1);
  assert.strictEqual(parsed[0].messageId, "wamid.smoke.001");

  const dedup = new InMemoryDeduplicator();
  assert.strictEqual(dedup.isDuplicate("wamid.smoke.001"), false);
  assert.strictEqual(dedup.isDuplicate("wamid.smoke.001"), true);

  const locked = lockClauseDossier({
    clauseId: "22222222-2222-2222-2222-222222222222",
    dealId: "11111111-1111-1111-1111-111111111111",
    clauseKey: "kitchen_power",
    version: 1,
    type: "scope_change",
    payload: { summary: "הוספת 2 נקודות חשמל במטבח", delta_amount: 600 },
    approvals: [
      {
        partyId: "usr_contractor_1",
        role: "contractor",
        method: "wa_button",
        approvedAt: "2026-12-23T00:00:00.000Z",
      },
      {
        partyId: "usr_client_1",
        role: "client",
        method: "otp_link",
        approvedAt: "2026-12-23T00:01:00.000Z",
      },
    ],
    evidence: [
      {
        id: "33333333-3333-3333-3333-333333333333",
        kind: "image",
        storageUri: "s3://trustos-private/seed/kitchen.jpg",
        sha256: "e3b0c44298fc1c149afbf4c8996fb924e3b0c44298fc1c149afbf4c8996fb924",
        capturedAt: "2026-12-23T00:00:00.000Z",
      },
    ],
  });

  assert.strictEqual(locked.status, "locked");
  assert.strictEqual(locked.integrityHash.length, 64);
  assert.strictEqual(locked.dossierSha256.length, 64);

  console.log("SMOKE_TEST_OK", {
    integrityHash: locked.integrityHash,
    dossierSha256: locked.dossierSha256,
  });
}

runSmokeTest();
