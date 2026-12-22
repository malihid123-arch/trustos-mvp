import { Pool } from "pg";
import { InMemoryDeduplicator } from "./whatsappWebhook";

export interface LockedClauseRecord {
  clauseId: string;
  integrityHash: string;
  dossierSha256: string;
  [key: string]: unknown;
}

export interface WebhookStore {
  seenOrMark(messageId: string): Promise<boolean>;
  saveLockedClause(record: LockedClauseRecord): Promise<void>;
}

class MemoryWebhookStore implements WebhookStore {
  private dedup = new InMemoryDeduplicator();
  private locked = new Map<string, LockedClauseRecord>();

  async seenOrMark(messageId: string): Promise<boolean> {
    return this.dedup.isDuplicate(messageId);
  }

  async saveLockedClause(record: LockedClauseRecord): Promise<void> {
    this.locked.set(record.integrityHash, record);
  }
}

class PostgresWebhookStore implements WebhookStore {
  private pool: Pool;

  constructor(connectionString: string) {
    const useSsl =
      process.env.PGSSLMODE === "require" ||
      connectionString.includes("sslmode=require");
    this.pool = new Pool({
      connectionString,
      ssl: useSsl ? { rejectUnauthorized: false } : undefined,
    });
  }

  async seenOrMark(messageId: string): Promise<boolean> {
    const res = await this.pool.query(
      `INSERT INTO webhook_dedup (message_id)
       VALUES ($1)
       ON CONFLICT (message_id) DO NOTHING
       RETURNING message_id`,
      [messageId]
    );
    return res.rowCount === 0;
  }

  async saveLockedClause(record: LockedClauseRecord): Promise<void> {
    await this.pool.query(
      `INSERT INTO clause_locks (clause_id, integrity_hash, dossier_sha256, payload)
       VALUES ($1, $2, $3, $4::jsonb)
       ON CONFLICT (integrity_hash) DO NOTHING`,
      [
        record.clauseId,
        record.integrityHash,
        record.dossierSha256,
        JSON.stringify(record),
      ]
    );
  }
}

export function createWebhookStore(): WebhookStore {
  const url = process.env.DATABASE_URL;
  if (url) {
    return new PostgresWebhookStore(url);
  }
  return new MemoryWebhookStore();
}
