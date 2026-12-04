export declare const ENROLLMENT_CODE_TTL_MS: number;
export declare const TEST_SEAT_EMAIL_DOMAIN: string;
export declare const MAX_ID_CHARS: number;
export declare const MAX_LABEL_CHARS: number;
export declare const DEFAULT_DB_NAME: string;

export type TestSeatPlan = "free" | "paid";

export interface D1Executor {
  query(sql: string): Promise<Array<Record<string, unknown>>>;
  execFile(sql: string): Promise<void>;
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
export declare function sqlString(value: unknown): string;
export declare function sqlInt(value: unknown): string;

export declare function buildMakeTestSeatSql(opts: {
  label: string;
  plan: TestSeatPlan;
  codeSha256Hex: string;
  actor?: string;
  now?: number;
  ids?: { seatId?: string; accountId?: string; createdEventId?: string; codeEventId?: string };
}): {
  accountId: string;
  seatId: string;
  label: string;
  plan: TestSeatPlan;
  seatTier: "free" | "pro";
  tammaAiEnabled: boolean;
  codeHash: string;
  createdBy: string;
  expiresAtMs: number;
  sql: string;
};

export declare function buildSelectSeatSql(accountId: string): string;
export declare function buildSelectDevicesSql(accountId: string): string;

export declare function buildSetPlanSql(opts: {
  accountId: string;
  plan: TestSeatPlan;
  actor?: string;
  now?: number;
  eventId?: string;
}): {
  accountId: string;
  plan: TestSeatPlan;
  seatTier: "free" | "pro";
  tammaAiEnabled: boolean;
  actorId: string;
  sql: string;
};

export declare function buildRevokeSql(opts: {
  accountId: string;
  seatId: string;
  deviceIds: string[];
  actor?: string;
  now?: number;
  jobId?: string;
  eventId?: string;
}): {
  accountId: string;
  seatId: string;
  jobId: string;
  actorId: string;
  sql: string;
};

export declare function buildCompleteErasureJobSql(jobId: string): string;
export declare function buildFailErasureJobSql(opts: {
  jobId: string;
  failedDeviceIds: string[];
  error?: string;
  now?: number;
}): string;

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
  executor: D1Executor,
): Promise<{
  action: "make";
  account_id: string;
  seat_id: string;
  label: string;
  plan: TestSeatPlan;
  seat_tier: "free" | "pro";
  tamma_ai_enabled: boolean;
  expires_at_ms: number;
  expires_at_iso: string;
}>;

export declare function runSetPlan(
  opts: { accountId: string; plan: TestSeatPlan; actor?: string; now?: number; eventId?: string },
  executor: D1Executor,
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
  executor: D1Executor,
  fetchImpl?: typeof fetch,
): Promise<{
  action: "revoke";
  account_id: string;
  seat_id: string;
  revoked: true;
  devices_revoked: number;
  brain_notified: boolean;
  brain_reason?: string;
}>;
