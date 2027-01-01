import type { SeatTier } from "../env";
import type { BrainAnalyticsSnapshot, BrainCellInfo, BrainErrorReason, BrainPackInfo } from "../lib/brain";
import { t, type Locale, type MessageKey } from "./i18n";
import { Layout, type PageProps } from "./layout";
import type { ActionLevelsDoc } from "../lib/action-levels";
import { ActionLevelsSection, type ActionLevelsNotice } from "./action-levels";
import type { LoginMethodRow } from "../lib/users";

const tierKey: Record<SeatTier, MessageKey> = {
  free: "plan.free",
  pro: "plan.pro",
  team: "plan.team",
  enterprise: "plan.enterprise",
};

export function tierLabel(locale: Locale, tier: SeatTier): string {
  return t(locale, tierKey[tier]);
}

function fmtDate(locale: Locale, ms: number | null): string {
  if (ms === null) return "—";
  try {
    return new Intl.DateTimeFormat(locale === "ar" ? "ar" : "en", { dateStyle: "medium" }).format(new Date(ms));
  } catch {
    return new Date(ms).toISOString().slice(0, 10);
  }
}

export function shortThumbprint(jkt: string): string {
  return jkt.length > 16 ? `${jkt.slice(0, 8)}…${jkt.slice(-6)}` : jkt;
}

// ---------------------------------------------------------------------------

export function HomePage(props: PageProps & { downloadBase: string; deleted?: boolean }) {
  const tr = (k: MessageKey) => t(props.locale, k);
  const dl = (asset: string) => `${props.downloadBase}${asset}`;
  return (
    <Layout {...props} title={tr("home.title")}>
      {props.deleted ? (
        <p class="notice ok" role="status">
          {tr("home.deleted")}
        </p>
      ) : null}
      <section class="hero">
        <p class="kicker">{tr("home.kicker")}</p>
        <h1>{tr("home.title")}</h1>
        <p class="lead">{tr("home.lead")}</p>
        <div class="downloads" aria-label={tr("home.download")}>
          <a class="btn primary" href={dl("?platform=macos-arm64")} data-platform="macos-arm64">
            {tr("home.download.macArm")}
          </a>
          <a class="btn" href={dl("?platform=macos-x64")} data-platform="macos-x64">
            {tr("home.download.macIntel")}
          </a>
          <a class="btn" href={dl("?platform=windows-x64")} data-platform="windows-x64">
            {tr("home.download.windows")}
          </a>
          <a class="btn" href={dl("?platform=linux-x64")} data-platform="linux-x64">
            {tr("home.download.linux")}
          </a>
        </div>
        <p class="muted-text">{tr("home.unsigned")}</p>
        <p class="muted-text">{tr("home.updating")}</p>
      </section>

      <section class="film" aria-labelledby="film-heading">
        <h2 id="film-heading">{tr("home.video.title")}</h2>
        <video
          controls
          playsinline
          preload="none"
          width="1920"
          height="1080"
          poster={`/video/poster-${props.locale}.jpg`}
          src={`/video/tamma-desktop-${props.locale}.mp4?v=3`}
          aria-labelledby="film-heading"
          aria-describedby="film-note"
        ></video>
        <p class="muted-text" id="film-note">{tr("home.video.note")}</p>
      </section>

      <section aria-labelledby="features-heading">
        <h2 id="features-heading">{tr("home.features.title")}</h2>
        <p class="muted-text">{tr("home.features.lead")}</p>
        <div class="grid three">
          {(
            [
              ["home.f.setup.title", ["home.f.setup.1", "home.f.setup.2", "home.f.setup.3"]],
              ["home.f.agents.title", ["home.f.agents.1", "home.f.agents.2", "home.f.agents.3"]],
              ["home.f.private.title", ["home.f.private.1", "home.f.private.2", "home.f.private.3"]],
            ] as const
          ).map(([titleKey, items]) => (
            <article class="card">
              <h3>{tr(titleKey)}</h3>
              <ul class="features">
                {items.map((k) => (
                  <li>{tr(k)}</li>
                ))}
              </ul>
            </article>
          ))}
        </div>
      </section>

      <section aria-labelledby="ai-heading">
        <h2 id="ai-heading">{tr("home.ai.title")}</h2>
        <p class="price">{tr("home.ai.price")}</p>
        <p class="muted-text">{tr("home.ai.body")}</p>
        <div class="grid two">
          <article class="card accent">
            <ul class="features">
              {(["home.ai.p1", "home.ai.p2", "home.ai.p3", "home.ai.p4", "home.ai.p5"] as const).map((k) => (
                <li>{tr(k)}</li>
              ))}
            </ul>
          </article>
          <article class="card">
            <p>{tr("home.ai.privacy")}</p>
            <p class="muted-text">{tr("home.ai.cli")}</p>
            <a class="btn primary" href="/pricing">
              {tr("home.cta.pricing")}
            </a>
          </article>
        </div>
      </section>

      <section class="card install-card" aria-labelledby="install-heading">
        <h2 id="install-heading">{tr("home.install.title")}</h2>
        <p class="muted-text">{tr("home.install.lead")}</p>
        <pre class="install-cmd" dir="ltr"><code>curl -fsSL https://raw.githubusercontent.com/Tam-ma/tamma-desktop/main/scripts/install.sh | sh</code></pre>
        <p class="install-links">
          <a href="https://github.com/Tam-ma/tamma-desktop#installation" target="_blank" rel="noopener noreferrer">
            {tr("home.install.docs")} ↗
          </a>
        </p>
      </section>

      <section class="card muted">
        <h2>{tr("home.saas.title")}</h2>
        <p>{tr("home.saas.body")}</p>
        <a href={props.saasUrl} rel="noopener noreferrer">
          {tr("home.saas.link")} ↗
        </a>
      </section>
    </Layout>
  );
}

// ---------------------------------------------------------------------------

function PlanCard(props: PageProps & { plan: "free" | "pro" | "team"; features: MessageKey[]; price?: string }) {
  const tr = (k: MessageKey) => t(props.locale, k);
  const s = props.session;
  const current = s ? s.seatTier === props.plan : props.plan === "free";
  return (
    <article class={`card plan${props.plan !== "free" ? " accent" : ""}`} data-plan={props.plan}>
      <h3>{tr(tierKey[props.plan])}</h3>
      {props.price ? <p class="price">{props.price}</p> : null}
      <ul class="features">
        {props.features.map((f) => (
          <li>{tr(f)}</li>
        ))}
      </ul>
      {current ? (
        <p class="badge">{tr("plan.current")}</p>
      ) : props.plan === "free" ? null : !props.billingEnabled ? (
        <p class="badge">{tr("plan.comingSoon")}</p>
      ) : s ? (
        s.seatTier !== "free" && s.stripeCustomerId ? (
          <form method="post" action="/api/v1/billing/portal">
            <input type="hidden" name="csrf_token" value={s.csrfToken} />
            <button class="btn" type="submit">
              {tr("plan.manage")}
            </button>
          </form>
        ) : (
          <form method="post" action="/api/v1/billing/checkout">
            <input type="hidden" name="csrf_token" value={s.csrfToken} />
            <input type="hidden" name="plan" value={props.plan} />
            <button class="btn primary" type="submit">
              {tr("plan.choose")}
            </button>
          </form>
        )
      ) : (
        <a class="btn primary" href="/login?next=%2Fpricing">
          {tr("plan.signin")}
        </a>
      )}
    </article>
  );
}

export function PricingPage(props: PageProps) {
  const tr = (k: MessageKey) => t(props.locale, k);
  return (
    <Layout {...props} title={tr("pricing.title")}>
      <section class="hero compact">
        <h1>{tr("pricing.title")}</h1>
        <p class="lead">{tr("pricing.lead")}</p>
        {props.betaOn ? <p class="notice">{tr("beta.pricing")}</p> : null}
      </section>
      <div class="grid two">
        <PlanCard {...props} plan="free" price={tr("plan.free.price")} features={["plan.free.f1", "plan.free.f2", "plan.free.f3"]} />
        <PlanCard {...props} plan="pro" price={props.billingEnabled ? undefined : tr("plan.comingSoon")} features={["plan.pro.f1", "plan.pro.f2"]} />
      </div>
    </Layout>
  );
}

// ---------------------------------------------------------------------------

export function LoginPage(
  props: PageProps & {
    next: string;
    /** A signed-in person is asked to sign in again (fresh sign-in): only Google or an email link to their own address. */
    reauth?: boolean;
    reauthEmail?: string;
    sent: boolean;
    github: boolean;
    google: boolean;
    email: boolean;
    /** Display name of the configured OpenID Connect sign-in service; null when not configured. */
    oidc: string | null;
    /** Offer the OIDC service for a fresh sign-in (it is one of this account's methods). */
    oidcFresh: boolean;
  },
) {
  const tr = (k: MessageKey) => t(props.locale, k);
  const q = `?redirect_to=${encodeURIComponent(props.next)}${props.reauth ? "&reauth=1" : ""}`;
  return (
    <Layout {...props} title={tr("login.title")}>
      <section class="panel narrow">
        <h1>{tr("login.title")}</h1>
        {props.reauth ? (
          <p class="notice" role="status">
            To confirm it's you, sign in again{props.google ? " with Google, or" : ""} with a link we email to{" "}
            <span dir="ltr">{props.reauthEmail}</span>. You'll come back to where you were.
          </p>
        ) : (
          <p class="lead">{tr("login.lead")}</p>
        )}
        {props.betaOn ? <p class="notice">{tr("beta.login")}</p> : null}
        {props.sent ? (
          <p class="notice" role="status">
            {tr("login.sent")}
          </p>
        ) : null}
        <div class="stack">
          {props.oidc && (!props.reauth || props.oidcFresh) ? (
            <a class="btn primary block" href={`/auth/oidc/start${q}`}>
              {tr("login.oidc").replace("{name}", props.oidc)}
            </a>
          ) : null}
          {/* GitHub can't be asked to check the person again, so it isn't offered for a fresh sign-in. */}
          {props.github && !props.reauth ? (
            <a class="btn block" href={`/auth/github/start${q}`}>
              {tr("login.github")}
            </a>
          ) : null}
          {props.google ? (
            <a class="btn block" href={`/auth/google/start${q}`}>
              {tr("login.google")}
            </a>
          ) : null}
        </div>
        {props.email ? (
          <>
            <p class="divider">
              <span>{tr("login.or")}</span>
            </p>
            {props.reauth ? (
              <form method="post" action="/auth/magic-link/start" class="stack">
                <input type="hidden" name="csrf_token" value={props.session?.csrfToken ?? ""} />
                <input type="hidden" name="reauth" value="1" />
                <input type="hidden" name="redirect_to" value={props.next} />
                <button class="btn primary block" type="submit">
                  Email me a sign-in link
                </button>
              </form>
            ) : (
              <form method="post" action="/auth/magic-link/start" class="stack">
                <label for="email">{tr("login.email")}</label>
                <input id="email" name="email" type="email" required autocomplete="email" maxlength={254} dir="ltr" />
                <input type="hidden" name="redirect_to" value={props.next} />
                <button class="btn primary block" type="submit">
                  {tr("login.magic")}
                </button>
              </form>
            )}
          </>
        ) : null}
      </section>
    </Layout>
  );
}

// ---------------------------------------------------------------------------

export interface DeviceRequestView {
  userCode: string;
  label: string | null;
  deviceId: string;
  keyThumbprint: string;
}

export function DevicePage(
  props: PageProps & {
    code: string | null;
    request: DeviceRequestView | null;
    result: "approved" | "denied" | null;
    notFound: boolean;
  },
) {
  const tr = (k: MessageKey) => t(props.locale, k);
  const s = props.session!;
  return (
    <Layout {...props} title={tr("device.title")}>
      <section class="panel narrow">
        <h1>{tr("device.title")}</h1>
        {props.result === "approved" ? (
          <p class="notice ok" role="status">
            {tr("device.approved")}
          </p>
        ) : props.result === "denied" ? (
          <p class="notice" role="status">
            {tr("device.denied")}
          </p>
        ) : props.request ? (
          <>
            <p class="lead">{tr("device.lead")}</p>
            <p class="usercode" dir="ltr">
              {props.request.userCode}
            </p>
            <dl class="facts">
              <dt>{tr("device.name")}</dt>
              <dd>{props.request.label ?? tr("device.unnamed")}</dd>
              <dt>{tr("device.id")}</dt>
              <dd>
                <code dir="ltr">{props.request.deviceId}</code>
              </dd>
              <dt>{tr("device.key")}</dt>
              <dd>
                <code dir="ltr" title={props.request.keyThumbprint}>
                  {shortThumbprint(props.request.keyThumbprint)}
                </code>
              </dd>
            </dl>
            <div class="row">
              <form method="post" action="/api/v1/device/approve">
                <input type="hidden" name="csrf_token" value={s.csrfToken} />
                <input type="hidden" name="user_code" value={props.request.userCode} />
                <button class="btn primary" type="submit">
                  {tr("device.approve")}
                </button>
              </form>
              <form method="post" action="/api/v1/device/deny">
                <input type="hidden" name="csrf_token" value={s.csrfToken} />
                <input type="hidden" name="user_code" value={props.request.userCode} />
                <button class="btn danger" type="submit">
                  {tr("device.deny")}
                </button>
              </form>
            </div>
          </>
        ) : (
          <>
            {props.notFound ? (
              <p class="notice warn" role="alert">
                {tr("device.notfound")}
              </p>
            ) : (
              <p class="lead">{tr("device.lead")}</p>
            )}
            <form method="get" action="/device" class="stack">
              <label for="code">{tr("device.code")}</label>
              <input id="code" name="code" required maxlength={16} autocomplete="one-time-code" dir="ltr" placeholder="ABCD-EFGH" value={props.code ?? ""} />
              <button class="btn primary block" type="submit">
                {tr("device.lookup")}
              </button>
            </form>
          </>
        )}
      </section>
    </Layout>
  );
}

// ---------------------------------------------------------------------------

export interface DeviceRow {
  device_id: string;
  label: string | null;
  last_seen_at: number | null;
  created_at: number;
}

export type MethodsNotice = "linked" | "already" | "taken" | "limit" | "removed" | "last" | "disabled" | "fresh" | null;

export interface SignInMethodsView {
  methods: LoginMethodRow[];
  notice: MethodsNotice;
  /** Providers that can be linked here; `oidc` is the configured service's display name. */
  connect: { github: boolean; google: boolean; oidc: string | null; oidcIssuer: string | null };
  /** Removing needs a fresh sign-in. */
  canRemove: boolean;
}

const methodNotice: Record<Exclude<MethodsNotice, null>, MessageKey> = {
  linked: "account.methods.n.linked",
  already: "account.methods.n.already",
  taken: "account.methods.n.taken",
  limit: "account.methods.n.limit",
  removed: "account.methods.n.removed",
  last: "account.methods.n.last",
  disabled: "account.methods.n.disabled",
  fresh: "account.methods.n.fresh",
};

function SignInMethodsSection(props: { locale: Locale; csrf: string; view: SignInMethodsView }) {
  const tr = (k: MessageKey) => t(props.locale, k);
  const { methods, notice, connect, canRemove } = props.view;
  const label = (kind: LoginMethodRow["kind"]) => (kind === "oidc" ? (connect.oidc ?? "OpenID") : tr(`account.methods.${kind}`));
  const has = (kind: LoginMethodRow["kind"]) => methods.some((m) => m.kind === kind);
  const ok = notice === "linked" || notice === "removed" || notice === "already";
  return (
    <section class="panel" id="sign-in-methods">
      <h2>{tr("account.methods")}</h2>
      <p class="muted-text">{tr("account.methods.lead")}</p>
      {notice ? (
        <p class={ok ? "notice ok" : "notice warn"} role="status" data-methods-notice={notice}>
          {tr(methodNotice[notice])}
        </p>
      ) : null}
      <ul class="devices">
        {methods.map((m) => (
          <li data-method={m.kind}>
            <div>
              <strong>{label(m.kind)}</strong>
              {m.email ? <code dir="ltr">{m.email}</code> : null}
              <small>
                {tr("account.methods.added")}: {fmtDate(props.locale, m.created_at)}
              </small>
            </div>
            {methods.length > 1 && canRemove ? (
              <form method="post" action={`/api/v1/account/login-methods/${encodeURIComponent(m.id)}/remove`} data-confirm>
                <input type="hidden" name="csrf_token" value={props.csrf} />
                <button class="btn danger small" type="submit">
                  {tr("account.methods.remove")}
                </button>
              </form>
            ) : null}
          </li>
        ))}
      </ul>
      {methods.length > 1 && !canRemove ? (
        <p class="muted-text">
          <a href="/login?reauth=1&next=%2Faccount%23sign-in-methods">{tr("account.methods.removeNeedsFresh")}</a>
        </p>
      ) : null}
      <div class="row">
        {connect.oidc && !methods.some((m) => m.kind === "oidc" && m.issuer === connect.oidcIssuer) ? (
          <form method="post" action="/auth/oidc/link">
            <input type="hidden" name="csrf_token" value={props.csrf} />
            <button class="btn" type="submit">
              {tr("account.methods.connect").replace("{name}", connect.oidc)}
            </button>
          </form>
        ) : null}
        {connect.github && !has("github") ? (
          <form method="post" action="/auth/github/link">
            <input type="hidden" name="csrf_token" value={props.csrf} />
            <button class="btn" type="submit">
              {tr("account.methods.connect").replace("{name}", "GitHub")}
            </button>
          </form>
        ) : null}
        {connect.google && !has("google") ? (
          <form method="post" action="/auth/google/link">
            <input type="hidden" name="csrf_token" value={props.csrf} />
            <button class="btn" type="submit">
              {tr("account.methods.connect").replace("{name}", "Google")}
            </button>
          </form>
        ) : null}
      </div>
    </section>
  );
}

export function AccountPage(
  props: PageProps & {
    devices: DeviceRow[];
    deleteError?: boolean;
    actionLevels: ActionLevelsDoc;
    actionLevelsNotice: ActionLevelsNotice;
    signInMethods: SignInMethodsView;
  },
) {
  const tr = (k: MessageKey) => t(props.locale, k);
  const s = props.session!;
  return (
    <Layout {...props} title={tr("account.title")}>
      <section class="panel">
        <h1>{tr("account.title")}</h1>
        <dl class="facts">
          <dt>{tr("account.email")}</dt>
          <dd dir="ltr">{s.email}</dd>
          <dt>{tr("account.plan")}</dt>
          <dd data-tier={s.seatTier}>{tierLabel(props.locale, s.seatTier)}</dd>
          <dt>{tr("account.ai")}</dt>
          <dd>
            {s.tammaAiEnabled && s.seatTier !== "free"
              ? tr("account.ai.on")
              : props.betaOn && s.seatTier === "free"
                ? tr("beta.account")
                : s.seatTier === "free"
                  ? tr("account.ai.lite")
                  : props.billingEnabled
                    ? tr("account.ai.off")
                    : tr("plan.comingSoon")}
          </dd>
          {s.subscriptionStatus ? (
            <>
              <dt>{tr("account.status")}</dt>
              <dd>{s.subscriptionStatus}</dd>
              <dt>{tr("account.renews")}</dt>
              <dd>{fmtDate(props.locale, s.currentPeriodEnd)}</dd>
            </>
          ) : null}
        </dl>
        <div class="row">
          {s.stripeCustomerId ? (
            <form method="post" action="/api/v1/billing/portal">
              <input type="hidden" name="csrf_token" value={s.csrfToken} />
              <button class="btn" type="submit">
                {tr("account.billing")}
              </button>
            </form>
          ) : null}
          {s.seatTier === "free" && props.billingEnabled ? (
            <a class="btn primary" href="/pricing">
              {tr("account.upgrade")}
            </a>
          ) : null}
        </div>
      </section>

      <SignInMethodsSection locale={props.locale} csrf={s.csrfToken} view={props.signInMethods} />

      <section class="panel">
        <h2>{tr("account.devices")}</h2>
        {props.devices.length === 0 ? (
          <p class="muted-text">{tr("account.devices.none")}</p>
        ) : (
          <ul class="devices">
            {props.devices.map((d) => (
              <li>
                <div>
                  <strong>{d.label ?? tr("device.unnamed")}</strong>
                  <code dir="ltr">{d.device_id}</code>
                  <small>
                    {tr("account.devices.lastSeen")}: {fmtDate(props.locale, d.last_seen_at ?? d.created_at)}
                  </small>
                </div>
                <form method="post" action={`/api/v1/devices/${encodeURIComponent(d.device_id)}/revoke`} data-confirm>
                  <input type="hidden" name="csrf_token" value={s.csrfToken} />
                  <button class="btn danger small" type="submit">
                    {tr("account.devices.revoke")}
                  </button>
                </form>
              </li>
            ))}
          </ul>
        )}
      </section>

      <ActionLevelsSection csrf={s.csrfToken} doc={props.actionLevels} notice={props.actionLevelsNotice} />

      <section class="panel" id="your-data">
        <h2>{tr("account.data")}</h2>
        <p class="muted-text">{tr("account.data.lead")}</p>
        <div class="row">
          <a class="btn" href="/api/v1/account/export" download>
            {tr("account.export")}
          </a>
          <a class="btn" href="https://tamma.dev/privacy" rel="noopener">
            {tr("footer.privacy")}
          </a>
        </div>
        <h3>{tr("account.delete")}</h3>
        <p class="muted-text">{tr("account.delete.lead")}</p>
        {props.deleteError ? (
          <p class="notice warn" role="alert">
            {tr("account.delete.mismatch")}
          </p>
        ) : null}
        <form method="post" action="/api/v1/account/delete" class="stack" data-confirm>
          <input type="hidden" name="csrf_token" value={s.csrfToken} />
          <label for="confirm_email">{tr("account.delete.confirm")}</label>
          <input id="confirm_email" name="confirm_email" type="email" required autocomplete="off" dir="ltr" />
          <button class="btn danger" type="submit">
            {tr("account.delete.button")}
          </button>
        </form>
      </section>
    </Layout>
  );
}

// ---------------------------------------------------------------------------

export function ErrorPage(props: PageProps & { message: MessageKey }) {
  const tr = (k: MessageKey) => t(props.locale, k);
  return (
    <Layout {...props} title={tr("error.title")}>
      <section class="panel narrow">
        <h1>{tr("error.title")}</h1>
        <p class="notice warn" role="alert">
          {tr(props.message)}
        </p>
        <a class="btn" href="/login">
          {tr("error.back")}
        </a>
      </section>
    </Layout>
  );
}

// ---------------------------------------------------------------------------
// Brainalytics Admin Console
// ---------------------------------------------------------------------------

export interface D1AdminSummary {
  totalAccounts: number;
  byTier: Record<SeatTier, number>;
  tammaAiEnabled: number;
  activeDevices: number;
  revokedDevices: number;
}

export interface AdminAccountRow {
  account_id: string;
  email: string;
  seat_tier: SeatTier;
  tamma_ai_enabled: boolean;
  subscription_status: string | null;
  created_at: number;
}

export interface AdminTestSeatRow {
  account_id: string;
  seat_id: string;
  label: string;
  plan: "free" | "paid";
  created_at: number;
  revoked_at: number | null;
  active_devices: number;
  last_seen_at: number | null;
}

export interface AdminDeviceRow {
  device_id: string;
  account_id: string;
  user_id: string;
  email: string;
  label: string | null;
  last_seen_at: number | null;
  created_at: number;
}

function fmtUptime(seconds: number): string {
  if (seconds < 60) return `${seconds}s`;
  const mins = Math.floor(seconds / 60);
  if (mins < 60) return `${mins}m`;
  const hrs = Math.floor(mins / 60);
  const remM = mins % 60;
  if (hrs < 24) return `${hrs}h ${remM}m`;
  const days = Math.floor(hrs / 24);
  return `${days}d ${hrs % 24}h`;
}

function statusPillClass(status: string): string {
  if (status === "active") return "pill ok";
  if (status === "draining" || status === "canary") return "pill warn";
  if (status === "offline" || status === "retired") return "pill danger";
  return "pill";
}

export function AdminPage(
  props: PageProps & {
    d1: D1AdminSummary;
    accounts: AdminAccountRow[];
    devices: AdminDeviceRow[];
    testSeats: AdminTestSeatRow[];
    brainConfigured: boolean;
    brainError: BrainErrorReason | null;
    analytics: BrainAnalyticsSnapshot | null;
    cells: BrainCellInfo[];
    packs: BrainPackInfo[];
    okNotice: string | null;
    errNotice: string | null;
  },
) {
  const tr = (k: MessageKey) => t(props.locale, k);
  const s = props.session!;
  const a = props.analytics;
  const activeRoutes = a ? a.routes.filter((r) => r.total > 0) : [];
  const shownRoutes = activeRoutes.length > 0 ? activeRoutes : (a?.routes ?? []);

  return (
    <Layout {...props} title={tr("admin.title")}>
      <section class="admin-head">
        <div>
          <h1>{tr("admin.title")}</h1>
          <p class="muted-text">{tr("admin.lead")}</p>
        </div>
        <div class="admin-actions">
          <a class="btn small" href="/admin">
            {tr("admin.refresh")}
          </a>
          <a class="btn small" href="/api/v1/admin/analytics">
            {tr("admin.json")}
          </a>
        </div>
      </section>

      {props.okNotice ? (
        <p class="notice ok" role="status">
          {tr("admin.notice.ok")} <code dir="ltr">{props.okNotice}</code>
        </p>
      ) : null}
      {props.errNotice ? (
        <p class="notice warn" role="alert">
          {tr("admin.notice.err")} <code dir="ltr">{props.errNotice}</code>
        </p>
      ) : null}
      {!props.brainConfigured ? (
        <p class="notice warn" role="status">
          {tr("admin.brain.unconfigured")}
        </p>
      ) : props.brainError === "unauthorized" ? (
        <p class="notice warn" role="alert">
          {tr("admin.brain.unauthorized")}
        </p>
      ) : props.brainError ? (
        <p class="notice warn" role="alert">
          {tr("admin.brain.unreachable")}
        </p>
      ) : null}

      <section class="kpi-grid" aria-label={tr("admin.title")}>
        <div class="kpi">
          <p class="kpi-label">{tr("admin.kpi.accounts")}</p>
          <p class="kpi-value">{props.d1.totalAccounts}</p>
          <p class="kpi-sub" dir="ltr">
            free:{props.d1.byTier.free} · pro:{props.d1.byTier.pro} · team:{props.d1.byTier.team} · ent:{props.d1.byTier.enterprise}
          </p>
        </div>
        <div class="kpi">
          <p class="kpi-label">{tr("admin.kpi.tammaAi")}</p>
          <p class="kpi-value">{props.d1.tammaAiEnabled}</p>
        </div>
        <div class="kpi">
          <p class="kpi-label">{tr("admin.kpi.devices")}</p>
          <p class="kpi-value">{props.d1.activeDevices}</p>
          <p class="kpi-sub" dir="ltr">
            revoked: {props.d1.revokedDevices}
          </p>
        </div>
        <div class="kpi">
          <p class="kpi-label">{tr("admin.kpi.runs")}</p>
          <p class="kpi-value">{a ? a.totals.runs_started : "—"}</p>
          {a ? (
            <p class="kpi-sub" dir="ltr">
              children: {a.totals.children_spawned}
            </p>
          ) : null}
        </div>
        <div class="kpi">
          <p class="kpi-label">{tr("admin.kpi.requests")}</p>
          <p class="kpi-value">{a ? a.totals.requests_total : "—"}</p>
          {a ? (
            <p class="kpi-sub" dir="ltr">
              2xx:{a.totals.status_2xx} · 4xx:{a.totals.status_4xx} · 5xx:{a.totals.status_5xx}
            </p>
          ) : null}
        </div>
        <div class="kpi">
          <p class="kpi-label">{tr("admin.kpi.uptime")}</p>
          <p class="kpi-value" dir="ltr">
            {a ? fmtUptime(a.uptime_seconds) : "—"}
          </p>
          {a ? (
            <p class="kpi-sub" dir="ltr">
              {a.backend}
            </p>
          ) : null}
        </div>
      </section>

      {a ? (
        <>
          <section class="panel">
            <h2>{tr("admin.section.runtime")}</h2>
            <dl class="facts">
              <dt>{tr("admin.metric.backend")}</dt>
              <dd>
                <code dir="ltr">{a.backend}</code>
              </dd>
              <dt>{tr("admin.metric.audit")}</dt>
              <dd>
                <span class={a.audit_healthy ? "pill ok" : "pill danger"}>
                  {a.audit_healthy ? tr("admin.metric.healthy") : tr("admin.metric.degraded")}
                </span>
              </dd>
              <dt>{tr("admin.metric.children")}</dt>
              <dd>{a.totals.children_spawned}</dd>
              <dt>{tr("admin.metric.replays")}</dt>
              <dd>{a.totals.idempotent_replays}</dd>
              <dt>{tr("admin.metric.authFail")}</dt>
              <dd>{a.totals.auth_failures}</dd>
              <dt>{tr("admin.metric.entitlement")}</dt>
              <dd>{a.totals.entitlement_denied}</dd>
              <dt>{tr("admin.metric.rateLimit")}</dt>
              <dd>{a.totals.rate_limited}</dd>
              <dt>{tr("admin.metric.anomaly")}</dt>
              <dd>{a.totals.anomaly_blocked}</dd>
              <dt>{tr("admin.metric.revoked")}</dt>
              <dd>{a.totals.devices_revoked}</dd>
              <dt>{tr("admin.metric.cellFail")}</dt>
              <dd>{a.totals.cell_failures}</dd>
              <dt>{tr("admin.metric.auditWritten")}</dt>
              <dd>{a.totals.audit_written}</dd>
              <dt>{tr("admin.metric.auditDropped")}</dt>
              <dd>{a.totals.audit_dropped}</dd>
              <dt>{tr("admin.metric.testSeatRuns")}</dt>
              <dd>{a.totals.test_seat_runs_started ?? "—"}</dd>
            </dl>
          </section>

          <section class="panel">
            <h2>{tr("admin.section.routes")}</h2>
            <div class="table-wrap">
              <table class="data-table">
                <thead>
                  <tr>
                    <th>{tr("admin.col.route")}</th>
                    <th class="num">{tr("admin.col.total")}</th>
                    <th class="num">2xx</th>
                    <th class="num">4xx</th>
                    <th class="num">5xx</th>
                    <th class="num">{tr("admin.col.avg")}</th>
                    <th class="num">{tr("admin.col.p50")}</th>
                    <th class="num">{tr("admin.col.p95")}</th>
                    <th class="num">{tr("admin.col.p99")}</th>
                  </tr>
                </thead>
                <tbody>
                  {shownRoutes.map((r) => (
                    <tr>
                      <td>
                        <code dir="ltr">{r.route}</code>
                      </td>
                      <td class="num">{r.total}</td>
                      <td class="num">{r.status_2xx}</td>
                      <td class="num">{r.status_4xx}</td>
                      <td class="num">{r.status_5xx}</td>
                      <td class="num">{r.avg_ms.toFixed(2)}</td>
                      <td class="num">{r.p50_ms.toFixed(2)}</td>
                      <td class="num">{r.p95_ms.toFixed(2)}</td>
                      <td class="num">{r.p99_ms.toFixed(2)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </>
      ) : null}

      <section class="panel">
        <h2>{tr("admin.section.cells")}</h2>
        {props.cells.length === 0 ? (
          <p class="muted-text">{tr("admin.cells.none")}</p>
        ) : (
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>{tr("admin.col.cell")}</th>
                  <th>{tr("admin.col.pool")}</th>
                  <th>{tr("admin.col.region")}</th>
                  <th>{tr("admin.col.status")}</th>
                  <th class="num">{tr("admin.col.weight")}</th>
                  <th>{tr("admin.col.actions")}</th>
                </tr>
              </thead>
              <tbody>
                {props.cells.map((cell) => (
                  <tr>
                    <td>
                      <code dir="ltr">{cell.cell_id}</code>
                      <div>
                        <small class="muted-text" dir="ltr">
                          {cell.base_url}
                        </small>
                      </div>
                    </td>
                    <td>
                      <span class="pill">{cell.pool}</span>
                    </td>
                    <td>{cell.region || "—"}</td>
                    <td>
                      <span class={statusPillClass(cell.status)}>{cell.status}</span>
                    </td>
                    <td class="num">{cell.weight}</td>
                    <td>
                      <div class="action-group">
                        {cell.status === "active" ? (
                          <form method="post" action="/api/v1/admin/cells/drain">
                            <input type="hidden" name="csrf_token" value={s.csrfToken} />
                            <input type="hidden" name="cell_id" value={cell.cell_id} />
                            <button class="btn small" type="submit">
                              {tr("admin.action.drain")}
                            </button>
                          </form>
                        ) : null}
                        {cell.status !== "offline" ? (
                          <form method="post" action="/api/v1/admin/cells/offline">
                            <input type="hidden" name="csrf_token" value={s.csrfToken} />
                            <input type="hidden" name="cell_id" value={cell.cell_id} />
                            <button class="btn danger small" type="submit">
                              {tr("admin.action.offline")}
                            </button>
                          </form>
                        ) : null}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {props.brainConfigured ? (
          <details class="admin-details">
            <summary>{tr("admin.cells.registerTitle")}</summary>
            <form method="post" action="/api/v1/admin/cells/register">
              <input type="hidden" name="csrf_token" value={s.csrfToken} />
              <div class="form-grid">
                <div class="field">
                  <label for="cell_id">{tr("admin.col.cell")}</label>
                  <input id="cell_id" name="cell_id" type="text" required maxlength={128} dir="ltr" placeholder="cell-desktop-eu-1" />
                </div>
                <div class="field">
                  <label for="pool">{tr("admin.col.pool")}</label>
                  <select id="pool" name="pool" required>
                    <option value="desktop">desktop</option>
                    <option value="saas">saas</option>
                  </select>
                </div>
                <div class="field">
                  <label for="base_url">{tr("admin.cells.baseUrl")}</label>
                  <input id="base_url" name="base_url" type="text" required maxlength={256} dir="ltr" placeholder="http://cell-desktop-1:5000" />
                </div>
                <div class="field">
                  <label for="region">{tr("admin.col.region")}</label>
                  <input id="region" name="region" type="text" maxlength={64} dir="ltr" placeholder="eu-central" />
                </div>
                <div class="field">
                  <label for="weight">{tr("admin.col.weight")}</label>
                  <input id="weight" name="weight" type="text" value="100" dir="ltr" />
                </div>
                <div class="field">
                  <label for="max_tenants">{tr("admin.cells.maxTenants")}</label>
                  <input id="max_tenants" name="max_tenants" type="text" value="0" dir="ltr" />
                </div>
              </div>
              <div class="row">
                <button class="btn primary small" type="submit">
                  {tr("admin.action.registerCell")}
                </button>
              </div>
            </form>
          </details>
        ) : null}
      </section>

      <section class="panel">
        <h2>{tr("admin.section.packs")}</h2>
        {props.packs.length === 0 ? (
          <p class="muted-text">{tr("admin.packs.none")}</p>
        ) : (
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>{tr("admin.col.pack")}</th>
                  <th>{tr("admin.col.status")}</th>
                  <th>{tr("admin.col.workflows")}</th>
                  <th>{tr("admin.col.actions")}</th>
                </tr>
              </thead>
              <tbody>
                {props.packs.map((pack) => (
                  <tr>
                    <td>
                      <code dir="ltr">{pack.pack_version}</code>
                    </td>
                    <td>
                      <span class={statusPillClass(pack.state)}>{pack.state}</span>
                    </td>
                    <td dir="ltr">{pack.workflows.map((w) => `${w.workflow_id}@${w.workflow_version}`).join(", ") || "—"}</td>
                    <td>
                      <div class="action-group">
                        {pack.state !== "active" && pack.state !== "retired" ? (
                          <form method="post" action="/api/v1/admin/packs/activate">
                            <input type="hidden" name="csrf_token" value={s.csrfToken} />
                            <input type="hidden" name="pack_version" value={pack.pack_version} />
                            <button class="btn primary small" type="submit">
                              {tr("admin.action.activate")}
                            </button>
                          </form>
                        ) : null}
                        {pack.state !== "active" && pack.state !== "retired" ? (
                          <form method="post" action="/api/v1/admin/packs/retire">
                            <input type="hidden" name="csrf_token" value={s.csrfToken} />
                            <input type="hidden" name="pack_version" value={pack.pack_version} />
                            <button class="btn danger small" type="submit">
                              {tr("admin.action.retire")}
                            </button>
                          </form>
                        ) : null}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section class="panel">
        <h2>{tr("admin.section.accounts")}</h2>
        {props.accounts.length === 0 ? (
          <p class="muted-text">{tr("admin.accounts.none")}</p>
        ) : (
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>{tr("admin.col.email")}</th>
                  <th>{tr("admin.col.tier")}</th>
                  <th>{tr("admin.col.ai")}</th>
                  <th>{tr("admin.col.created")}</th>
                </tr>
              </thead>
              <tbody>
                {props.accounts.map((acc) => (
                  <tr>
                    <td dir="ltr">{acc.email}</td>
                    <td>
                      <span class="pill">{tierLabel(props.locale, acc.seat_tier)}</span>
                    </td>
                    <td>
                      {acc.tamma_ai_enabled
                        ? tr("account.ai.on")
                        : acc.seat_tier === "free"
                          ? props.betaOn
                            ? tr("beta.account")
                            : tr("admin.ai.lite")
                          : tr("account.ai.off")}
                    </td>
                    <td>{fmtDate(props.locale, acc.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section class="panel">
        <h2>{tr("admin.section.devices")}</h2>
        {props.devices.length === 0 ? (
          <p class="muted-text">{tr("admin.devices.none")}</p>
        ) : (
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>{tr("admin.col.device")}</th>
                  <th>{tr("admin.col.email")}</th>
                  <th>{tr("admin.col.lastSeen")}</th>
                  <th>{tr("admin.col.actions")}</th>
                </tr>
              </thead>
              <tbody>
                {props.devices.map((d) => (
                  <tr>
                    <td>
                      <strong>{d.label ?? tr("device.unnamed")}</strong>
                      <div>
                        <code dir="ltr">{d.device_id}</code>
                      </div>
                    </td>
                    <td dir="ltr">{d.email}</td>
                    <td>{fmtDate(props.locale, d.last_seen_at ?? d.created_at)}</td>
                    <td>
                      <form method="post" action={`/api/v1/admin/devices/${encodeURIComponent(d.device_id)}/revoke`} data-confirm>
                        <input type="hidden" name="csrf_token" value={s.csrfToken} />
                        <input type="hidden" name="account_id" value={d.account_id} />
                        <button class="btn danger small" type="submit">
                          {tr("admin.action.revoke")}
                        </button>
                      </form>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
      <section class="panel" id="test-seats">
        <h2>{tr("admin.section.testSeats")}</h2>
        <p class="muted-text">{tr("admin.testSeats.lead")}</p>
        {props.testSeats.length === 0 ? (
          <p class="muted-text">{tr("admin.testSeats.none")}</p>
        ) : (
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>{tr("admin.testSeats.label")}</th>
                  <th>{tr("admin.testSeats.plan")}</th>
                  <th class="num">{tr("admin.testSeats.devices")}</th>
                  <th>{tr("admin.col.lastSeen")}</th>
                  <th>{tr("admin.col.actions")}</th>
                </tr>
              </thead>
              <tbody>
                {props.testSeats.map((ts) => (
                  <tr>
                    <td>
                      <span class="pill warn">{tr("admin.testSeats.badge")}</span> <strong>{ts.label}</strong>
                      <div>
                        <code dir="ltr">{ts.account_id}</code>
                      </div>
                    </td>
                    <td>
                      {ts.revoked_at !== null ? (
                        <span class="pill danger">{tr("admin.testSeats.revoked")}</span>
                      ) : (
                        <span class="pill">{ts.plan === "paid" ? tr("admin.testSeats.planPaid") : tr("admin.testSeats.planFree")}</span>
                      )}
                    </td>
                    <td class="num">{ts.active_devices}</td>
                    <td>{fmtDate(props.locale, ts.last_seen_at)}</td>
                    <td>
                      {ts.revoked_at === null ? (
                        <div class="action-group">
                          <form method="post" action={`/api/v1/admin/test-seats/${encodeURIComponent(ts.account_id)}/enrollment-code`}>
                            <input type="hidden" name="csrf_token" value={s.csrfToken} />
                            <button class="btn primary small" type="submit">
                              {tr("admin.testSeats.code")}
                            </button>
                          </form>
                          <form method="post" action={`/api/v1/admin/test-seats/${encodeURIComponent(ts.account_id)}/plan`}>
                            <input type="hidden" name="csrf_token" value={s.csrfToken} />
                            <input type="hidden" name="plan" value={ts.plan === "paid" ? "free" : "paid"} />
                            <button class="btn small" type="submit">
                              {tr("admin.testSeats.setPlan")}: {ts.plan === "paid" ? tr("admin.testSeats.planFree") : tr("admin.testSeats.planPaid")}
                            </button>
                          </form>
                          <form method="post" action={`/api/v1/admin/test-seats/${encodeURIComponent(ts.account_id)}/revoke`} data-confirm>
                            <input type="hidden" name="csrf_token" value={s.csrfToken} />
                            <button class="btn danger small" type="submit">
                              {tr("admin.testSeats.revoke")}
                            </button>
                          </form>
                        </div>
                      ) : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <details class="admin-details">
          <summary>{tr("admin.testSeats.create")}</summary>
          <form method="post" action="/api/v1/admin/test-seats">
            <input type="hidden" name="csrf_token" value={s.csrfToken} />
            <div class="form-grid">
              <div class="field">
                <label for="test_seat_label">{tr("admin.testSeats.label")}</label>
                <input id="test_seat_label" name="label" type="text" required maxlength={64} placeholder="bench setup 2" />
              </div>
              <div class="field">
                <label for="test_seat_plan">{tr("admin.testSeats.plan")}</label>
                <select id="test_seat_plan" name="plan" required>
                  <option value="paid">{tr("admin.testSeats.planPaid")}</option>
                  <option value="free">{tr("admin.testSeats.planFree")}</option>
                </select>
              </div>
            </div>
            <div class="row">
              <button class="btn primary small" type="submit">
                {tr("admin.testSeats.create")}
              </button>
            </div>
          </form>
        </details>
      </section>
    </Layout>
  );
}

export function TestSeatCodePage(props: PageProps & { label: string; code: string; expiresAtMs: number }) {
  const tr = (k: MessageKey) => t(props.locale, k);
  return (
    <Layout {...props} title={tr("admin.testSeats.codeTitle")}>
      <section class="panel narrow">
        <h1>{tr("admin.testSeats.codeTitle")}</h1>
        <p>
          <span class="pill warn">{tr("admin.testSeats.badge")}</span> <strong>{props.label}</strong>
        </p>
        <p class="muted-text">
          {tr("admin.testSeats.codeLead")} <time dir="ltr">{new Date(props.expiresAtMs).toISOString()}</time>
        </p>
        <p>
          <input type="text" readonly value={props.code} dir="ltr" aria-label={tr("admin.testSeats.code")} autocomplete="off" spellcheck={false} />
        </p>
        <p>
          <a class="btn small" href="/admin#test-seats">
            {tr("admin.testSeats.codeBack")}
          </a>
        </p>
      </section>
    </Layout>
  );
}
