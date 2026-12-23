import http from "http";
import { lockClauseDossier, ClauseLockInput } from "./lockClause";
import { parseWhatsappWebhook, verifyMetaSignature } from "./whatsappWebhook";
import { createWebhookStore } from "./db";

const PORT = Number(process.env.PORT ?? 3000);
const APP_SECRET = process.env.META_APP_SECRET ?? "dev_secret_change_me";
const VERIFY_TOKEN = process.env.META_VERIFY_TOKEN ?? "dev_verify_token";

const store = createWebhookStore();

function readRawBody(req: http.IncomingMessage): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on("data", (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

function toLockedClauseRecord(
  locked: ReturnType<typeof lockClauseDossier>,
  input: ClauseLockInput
): Parameters<typeof store.saveLockedClause>[0] {
  const candidate = locked as unknown as Record<string, unknown>;
  const inputRecord = input as unknown as Record<string, unknown>;
  const clauseId =
    (typeof candidate.clauseId === "string" && candidate.clauseId) ||
    (typeof inputRecord.clauseId === "string" && inputRecord.clauseId) ||
    (typeof inputRecord.id === "string" && inputRecord.id) ||
    "";

  return {
    ...(locked as unknown as Record<string, unknown>),
    clauseId,
  } as unknown as Parameters<typeof store.saveLockedClause>[0];
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", `http://localhost:${PORT}`);

  if (req.method === "GET" && url.pathname === "/health") {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ status: "ok" }));
    return;
  }

  // אימות Webhook של Meta
  if (req.method === "GET" && url.pathname === "/webhook/whatsapp") {
    const mode = url.searchParams.get("hub.mode");
    const token = url.searchParams.get("hub.verify_token");
    const challenge = url.searchParams.get("hub.challenge") ?? "";
    if (mode === "subscribe" && token === VERIFY_TOKEN) {
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end(challenge);
      return;
    }
    res.writeHead(403);
    res.end("Forbidden");
    return;
  }

  // קבלת הודעות WhatsApp עם דדופליקציה דרך WebhookStore
  if (req.method === "POST" && url.pathname === "/webhook/whatsapp") {
    const rawBody = await readRawBody(req);
    const sig = req.headers["x-hub-signature-256"] as string | undefined;
    const verification = verifyMetaSignature(rawBody, sig, APP_SECRET);

    if (!verification.valid) {
      res.writeHead(401, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: verification.reason }));
      return;
    }

    const payload = JSON.parse(rawBody.toString("utf8"));
    const parsed = parseWhatsappWebhook(payload);
    const messages = [];

    for (const m of parsed) {
      const isDup = await store.seenOrMark(m.messageId);
      if (!isDup) {
        messages.push(m);
      }
    }

    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ received: messages.length, messages }));
    return;
  }

  // נעילת סעיף דו-צדדית ושמירה דרך WebhookStore
  if (req.method === "POST" && url.pathname === "/clauses/lock") {
    try {
      const rawBody = await readRawBody(req);
      const input = JSON.parse(rawBody.toString("utf8")) as ClauseLockInput;
      const locked = lockClauseDossier(input);
      const record = toLockedClauseRecord(locked, input);
      await store.saveLockedClause(record);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(locked));
    } catch (err) {
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({ error: err instanceof Error ? err.message : "Bad request" })
      );
    }
    return;
  }

  res.writeHead(404);
  res.end("Not Found");
});

server.listen(PORT, () => {
  console.log(`TrustOS server listening on :${PORT}`);
});
