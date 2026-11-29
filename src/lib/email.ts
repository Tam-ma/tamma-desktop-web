/**
 * Pluggable magic-link delivery. Production uses Resend; development/test
 * use an in-memory sink. The raw link is never logged in production.
 */
import type { Env } from "../env";

export interface MagicLinkMessage {
  to: string;
  link: string;
  locale: "en" | "ar";
}

export interface EmailSender {
  readonly name: string;
  sendMagicLink(msg: MagicLinkMessage): Promise<void>;
}

/** Collects messages in memory; used by tests and local development. */
export class MemoryEmailSink implements EmailSender {
  readonly name = "memory";
  readonly sent: MagicLinkMessage[] = [];
  constructor(private readonly logLinks = false) {}
  async sendMagicLink(msg: MagicLinkMessage): Promise<void> {
    this.sent.push(msg);
    // Only an explicitly-local dev sink may print the link, so developers
    // can sign in without an email provider. Never enabled in production.
    if (this.logLinks) console.log(`[dev email sink] magic link generated: ${msg.link}`);
  }
}

export class ResendEmailSender implements EmailSender {
  readonly name = "resend";
  constructor(
    private readonly apiKey: string,
    private readonly from: string,
    private readonly fetchImpl: typeof fetch,
  ) {}

  async sendMagicLink(msg: MagicLinkMessage): Promise<void> {
    const ar = msg.locale === "ar";
    const subject = ar ? "رابط تسجيل الدخول إلى Tamma Desktop" : "Your Tamma Desktop sign-in link";
    const text = ar
      ? `استخدم هذا الرابط لتسجيل الدخول (صالح لمدة 15 دقيقة، لمرة واحدة):\n\n${msg.link}\n\nإذا لم تطلب ذلك، تجاهل هذه الرسالة.`
      : `Use this link to sign in (valid for 15 minutes, single use):\n\n${msg.link}\n\nIf you didn't request this, you can ignore this email.`;
    const res = await this.fetchImpl("https://api.resend.com/emails", {
      method: "POST",
      headers: { Authorization: `Bearer ${this.apiKey}`, "Content-Type": "application/json" },
      body: JSON.stringify({ from: this.from, to: [msg.to], subject, text }),
    });
    if (!res.ok) throw new Error(`email provider responded ${res.status}`);
  }
}

const devSink = new MemoryEmailSink(true);

/** Pick the sender for this environment; null ⇒ email sign-in unavailable. */
export function senderFromEnv(env: Env, fetchImpl: typeof fetch): EmailSender | null {
  if (env.RESEND_API_KEY) {
    return new ResendEmailSender(env.RESEND_API_KEY, env.EMAIL_FROM || "Tamma Desktop <no-reply@localhost>", fetchImpl);
  }
  if (env.ENVIRONMENT === "development") return devSink;
  return null;
}
