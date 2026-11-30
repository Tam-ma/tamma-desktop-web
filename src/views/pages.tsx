import type { SeatTier } from "../env";
import { t, type Locale, type MessageKey } from "./i18n";
import { Layout, type PageProps } from "./layout";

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

export function HomePage(props: PageProps & { downloadBase: string }) {
  const tr = (k: MessageKey) => t(props.locale, k);
  const dl = (asset: string) => `${props.downloadBase}${asset}`;
  return (
    <Layout {...props} title={tr("home.title")}>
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
      </section>

      <section class="media-section" aria-labelledby="demo-heading">
        <div class="section-head">
          <h2 id="demo-heading">{tr("home.demo.title")}</h2>
          <p class="muted-text">{tr("home.demo.lead")}</p>
        </div>
        <div class="media-frame">
          <video
            class="demo-video"
            controls
            playsinline
            preload="metadata"
            poster="/media/tamma-desktop-poster.png"
            width="1280"
            height="800"
          >
            <source src="/media/tamma-desktop-demo.mp4" type="video/mp4" />
          </video>
        </div>
      </section>

      <section class="media-section" aria-labelledby="demo-ai-heading">
        <div class="section-head">
          <h2 id="demo-ai-heading">{tr("home.demoAi.title")}</h2>
          <p class="muted-text">{tr("home.demoAi.lead")}</p>
        </div>
        <div class="media-frame">
          <video
            class="demo-video"
            controls
            playsinline
            preload="metadata"
            poster="/media/tamma-ai-poster.png"
            width="1280"
            height="800"
          >
            <source src="/media/tamma-ai-demo.mp4" type="video/mp4" />
          </video>
        </div>
      </section>

      <section aria-labelledby="gallery-heading">
        <h2 id="gallery-heading">{tr("home.gallery.title")}</h2>
        <div class="grid two gallery">
          {(
            [
              ["/media/desktop-workspace-dark.png", "home.shot.workspaceDark.title", "home.shot.workspaceDark.desc"],
              ["/media/desktop-limits-failover.png", "home.shot.limits.title", "home.shot.limits.desc"],
              ["/media/desktop-usage-analytics.png", "home.shot.usage.title", "home.shot.usage.desc"],
              ["/media/desktop-tasks-board.png", "home.shot.tasks.title", "home.shot.tasks.desc"],
              ["/media/desktop-orc-thread.png", "home.shot.orcThread.title", "home.shot.orcThread.desc"],
              ["/media/desktop-tamma-ai.png", "home.shot.tammaAi.title", "home.shot.tammaAi.desc"],
            ] as const
          ).map(([src, titleKey, descKey]) => (
            <figure class="card shot">
              <a class="shot-link" href={src} target="_blank" rel="noopener noreferrer">
                <img src={src} alt={tr(titleKey)} loading="lazy" width="1280" height="800" />
              </a>
              <figcaption>
                <h3>{tr(titleKey)}</h3>
                <p class="muted-text">{tr(descKey)}</p>
              </figcaption>
            </figure>
          ))}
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

      <section aria-labelledby="compare">
        <h2 id="compare">{tr("home.compare")}</h2>
        <div class="grid two">
          <article class="card">
            <h3>{tr("home.free.title")}</h3>
            <p class="price">{tr("home.free.price")}</p>
            <p>{tr("home.free.body")}</p>
          </article>
          <article class="card accent">
            <h3>{tr("home.ai.title")}</h3>
            <p class="price">{tr("home.ai.price")}</p>
            <p>{tr("home.ai.body")}</p>
            <a class="btn primary" href="/pricing">
              {tr("home.cta.pricing")}
            </a>
          </article>
        </div>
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
      ) : props.plan === "free" ? null : s ? (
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
      </section>
      <div class="grid three">
        <PlanCard {...props} plan="free" price={tr("plan.free.price")} features={["plan.free.f1", "plan.free.f2", "plan.free.f3"]} />
        <PlanCard {...props} plan="pro" features={["plan.pro.f1", "plan.pro.f2", "plan.pro.f3"]} />
        <PlanCard {...props} plan="team" features={["plan.team.f1", "plan.team.f2", "plan.team.f3"]} />
      </div>
    </Layout>
  );
}

// ---------------------------------------------------------------------------

export function LoginPage(props: PageProps & { next: string; sent: boolean; github: boolean; google: boolean; email: boolean }) {
  const tr = (k: MessageKey) => t(props.locale, k);
  const q = `?redirect_to=${encodeURIComponent(props.next)}`;
  return (
    <Layout {...props} title={tr("login.title")}>
      <section class="panel narrow">
        <h1>{tr("login.title")}</h1>
        <p class="lead">{tr("login.lead")}</p>
        {props.sent ? (
          <p class="notice" role="status">
            {tr("login.sent")}
          </p>
        ) : null}
        <div class="stack">
          {props.github ? (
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
            <form method="post" action="/auth/magic-link/start" class="stack">
              <label for="email">{tr("login.email")}</label>
              <input id="email" name="email" type="email" required autocomplete="email" maxlength={254} dir="ltr" />
              <input type="hidden" name="redirect_to" value={props.next} />
              <button class="btn primary block" type="submit">
                {tr("login.magic")}
              </button>
            </form>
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

export function AccountPage(props: PageProps & { devices: DeviceRow[] }) {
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
          <dd>{s.tammaAiEnabled ? tr("account.ai.on") : tr("account.ai.off")}</dd>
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
          {s.seatTier === "free" ? (
            <a class="btn primary" href="/pricing">
              {tr("account.upgrade")}
            </a>
          ) : null}
        </div>
      </section>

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
