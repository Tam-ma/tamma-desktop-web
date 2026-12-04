export declare const ENROLLMENT_CODE_TTL_MS: number;
export declare const TEST_SEAT_EMAIL_DOMAIN: string;
export declare const MAX_ID_CHARS: number;
export declare const MAX_LABEL_CHARS: number;
export declare const DEFAULT_DB_NAME: string;
export declare const CLOUDFLARE_API_BASE: string;

export type TestSeatPlan = "free" | "paid";

export interface D1Statement {
  sql: string;
  params?: Array<string | number>;
}

export interface D1QueryResult {
  results: Array<Record<string, unknown>>;
  changes: number;
}

export interface D1Client {
  query(sql: string, params?: Array<string | number>): Promise<D1QueryResult>;
  batch(statements: D1Statement[]): Promise<D1QueryResult[]>;
}

export declare function isValidId(s: unknown): s is string;
export declare function validateAccountId(raw: unknown): string;
export declare function validateLabel(raw: unknown): string;
export declare function validatePlan(raw: unknown): TestSeatPlan;
export declare function validateCodeSha256(raw: unknown): string;
export declare function codeSha256HexToB64url(hex: unknown): string;
export declare function planEntitlement(plan: unknown): { seatTier: "free" | "pro"; tammaAiEnabled: 0 | 1 };
export declare function formatWorkflowActor(raw: unknown): string;
export declare function randomId(prefix: string): string;
export declare function stringifyParams(params?: unknown[]): string[];

export declare function resolveD1DatabaseUuid(opts: {
  cfAccountId: string;
  cfApiToken: string;
  dbName?: string;
  apiBase?: string;
  fetchImpl?: typeof fetch;
}): Promise<string>;

export declare function createCloudflareD1Client(opts: {
  cfAccountId: string;
  cfApiToken: string;
  databaseUuid: string;
  apiBase?: string;
  fetchImpl?: typeof fetch;
}): D1Client & { databaseUuid: string };

export declare function notifyBrainForRevoke(opts: {
  brainUrl?: string;
  brainToken?: string;
  accountId: string;
  seatId: string;
  deviceIds: string[];
  fetchImpl?: typeof fetch;
}): Promise<{ brainNotified: boolean; failedDeviceIds: string[]; reason?: string }>;

export declare function runMake(
  opts: {
    label: string;
    plan: TestSeatPlan;
    codeSha256Hex: string;
    actor?: string;
    now?: number;
    ids?: { seatId?: string; accountId?: string; createdEventId?: string; codeEventId?: string };
  },
  client: D1Client,
): Promise<{
  action: "make";
  account_id: string;
  seat_id: string;
  plan: TestSeatPlan;
  seat_tier: "free" | "pro";
  tamma_ai_enabled: boolean;
  expires_at_ms: number;
  expires_at_iso: string;
}>;

export declare function runSetPlan(
  opts: { accountId: string; plan: TestSeatPlan; actor?: string; now?: number; eventId?: string },
  client: D1Client,
): Promise<{
  action: "set-plan";
  account_id: string;
  seat_id: string;
  plan: TestSeatPlan;
  seat_tier: "free" | "pro";
  tamma_ai_enabled: boolean;
}>;

export declare function runRevoke(
  opts: {
    accountId: string;
    actor?: string;
    now?: number;
    jobId?: string;
    eventId?: string;
    brainUrl?: string;
    brainToken?: string;
  },
  client: D1Client,
  fetchImpl?: typeof fetch,
): Promise<{
  action: "revoke";
  account_id: string;
  seat_id: string;
  revoked: true;
  already_revoked: boolean;
  devices_revoked: number;
  brain_notified: boolean;
  brain_reason?: string;
}>;
