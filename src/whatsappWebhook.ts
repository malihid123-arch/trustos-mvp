import crypto from "crypto";

export interface WebhookVerifyResult {
  valid: boolean;
  reason?: string;
}

export interface NormalizedWhatsappMessage {
  messageId: string;
  fromPhone: string;
  timestamp: string;
  kind: "text" | "image" | "audio" | "interactive";
  text?: string;
  mediaId?: string;
  buttonId?: string;
}

export function verifyMetaSignature(
  rawBody: string | Buffer,
  signatureHeader: string | undefined,
  appSecret: string
): WebhookVerifyResult {
  if (!signatureHeader || !signatureHeader.startsWith("sha256=")) {
    return { valid: false, reason: "Missing or malformed X-Hub-Signature-256 header" };
  }

  const providedHex = signatureHeader.slice("sha256=".length);
  const expectedHex = crypto
    .createHmac("sha256", appSecret)
    .update(rawBody)
    .digest("hex");

  const providedBuf = Buffer.from(providedHex, "utf8");
  const expectedBuf = Buffer.from(expectedHex, "utf8");

  if (providedBuf.length !== expectedBuf.length) {
    return { valid: false, reason: "Signature length mismatch" };
  }

  const isMatch = crypto.timingSafeEqual(providedBuf, expectedBuf);
  return isMatch ? { valid: true } : { valid: false, reason: "Invalid HMAC signature" };
}

export class InMemoryDeduplicator {
  private seen = new Set<string>();

  isDuplicate(messageId: string): boolean {
    if (this.seen.has(messageId)) {
      return true;
    }
    this.seen.add(messageId);
    return false;
  }
}

export function parseWhatsappWebhook(payload: unknown): NormalizedWhatsappMessage[] {
  const root = payload as {
    entry?: Array<{
      changes?: Array<{
        value?: {
          messages?: Array<{
            id?: string;
            from?: string;
            timestamp?: string;
            type?: string;
            text?: { body?: string };
            image?: { id?: string };
            audio?: { id?: string };
            interactive?: {
              button_reply?: { id?: string };
            };
          }>;
        };
      }>;
    }>;
  };

  const results: NormalizedWhatsappMessage[] = [];
  for (const entry of root.entry ?? []) {
    for (const change of entry.changes ?? []) {
      for (const msg of change.value?.messages ?? []) {
        if (!msg.id || !msg.from) continue;

        if (msg.type === "image" && msg.image?.id) {
          results.push({
            messageId: msg.id,
            fromPhone: msg.from,
            timestamp: msg.timestamp ?? "",
            kind: "image",
            mediaId: msg.image.id,
          });
        } else if (msg.type === "audio" && msg.audio?.id) {
          results.push({
            messageId: msg.id,
            fromPhone: msg.from,
            timestamp: msg.timestamp ?? "",
            kind: "audio",
            mediaId: msg.audio.id,
          });
        } else if (msg.type === "interactive" && msg.interactive?.button_reply?.id) {
          results.push({
            messageId: msg.id,
            fromPhone: msg.from,
            timestamp: msg.timestamp ?? "",
            kind: "interactive",
            buttonId: msg.interactive.button_reply.id,
          });
        } else {
          results.push({
            messageId: msg.id,
            fromPhone: msg.from,
            timestamp: msg.timestamp ?? "",
            kind: "text",
            text: msg.text?.body ?? "",
          });
        }
      }
    }
  }
  return results;
}
