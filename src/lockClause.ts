import crypto from "crypto";

export interface ApprovalRecord {
  partyId: string;
  role: "contractor" | "client";
  method: "wa_button" | "otp_link" | "signature";
  approvedAt: string;
}

export interface EvidenceRecord {
  id: string;
  kind: "image" | "audio" | "pdf" | "text";
  storageUri: string;
  sha256: string;
  capturedAt: string;
}

export interface ClauseLockInput {
  clauseId: string;
  dealId: string;
  clauseKey: string;
  version: number;
  type: "scope_change" | "payment_milestone" | "schedule";
  payload: Record<string, unknown>;
  approvals: ApprovalRecord[];
  evidence: EvidenceRecord[];
}

export interface LockedDossier {
  status: "locked";
  integrityHash: string;
  dossierSha256: string;
  lockedAt: string;
  disclaimer: string;
}

function canonicalize(value: unknown): string {
  if (Array.isArray(value)) {
    return `[${value.map(canonicalize).join(",")}]`;
  }
  if (value && typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>).sort(([a], [b]) =>
      a.localeCompare(b)
    );
    return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalize(v)}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

export function sha256Hex(input: string | Buffer): string {
  return crypto.createHash("sha256").update(input).digest("hex");
}

export function verifyBilateralApprovals(approvals: ApprovalRecord[]): boolean {
  const roles = new Set(approvals.map((a) => a.role));
  return roles.has("contractor") && roles.has("client");
}

export function lockClauseDossier(input: ClauseLockInput): LockedDossier {
  if (!verifyBilateralApprovals(input.approvals)) {
    throw new Error("Bilateral approval required (contractor + client) before locking");
  }

  const integrityHash = sha256Hex(
    canonicalize({
      clauseId: input.clauseId,
      dealId: input.dealId,
      clauseKey: input.clauseKey,
      version: input.version,
      type: input.type,
      payload: input.payload,
    })
  );

  const normalizedEvidence = [...input.evidence]
    .sort((a, b) => a.id.localeCompare(b.id))
    .map((e) => ({
      id: e.id,
      kind: e.kind,
      storageUri: e.storageUri,
      sha256: e.sha256,
      capturedAt: e.capturedAt,
    }));

  const normalizedApprovals = [...input.approvals].sort((a, b) =>
    a.partyId.localeCompare(b.partyId)
  );

  const lockedAt = new Date().toISOString();
  const dossierSha256 = sha256Hex(
    canonicalize({
      integrityHash,
      approvals: normalizedApprovals,
      evidence: normalizedEvidence,
      lockedAt,
    })
  );

  return {
    status: "locked",
    integrityHash,
    dossierSha256,
    lockedAt,
    disclaimer:
      "Technical integrity record only. Does not constitute escrow or legal advice.",
  };
}
