/**
 * Action levels on the website: the /account section, the "check this
 * change" page (warnings, second confirmation, fresh sign-in) and the page
 * where a person confirms a change their desktop app asked for.
 *
 * English only for now; the Arabic dictionary does not cover this section yet.
 */
import {
  ALWAYS_ASK,
  shippedAction,
  shippedMatrix,
  warningsFor,
  type ActionLevelsDoc,
  type Change,
  type MatrixAction,
  type WarningKind,
} from "../lib/action-levels";
import { Layout, type PageProps } from "./layout";

const GROUP_NAMES: Record<string, string> = {
  "code-read": "Reading code and files",
  "source-control-read": "Reading git history",
  "planning-and-analysis": "Planning and thinking",
  "model-invocation": "Using AI models",
  authoring: "Writing drafts",
  docs: "Documents",
  "code-write": "Changing code and files",
  "ci-and-test": "Tests and checks",
  "command-execution": "Running commands",
  "source-control-write": "Commits, branches, pushes and merges",
  "issue-tracking": "Issues and tickets",
  "review-and-acceptance": "Reviews and approvals",
  "external-comms": "Messages to people",
  "deploy-control": "Deploys",
  "platform-automation": "Accounts and platform settings",
  secrets: "Secrets and credentials",
};

/** The plain phrase for an MCP tool label, as the desktop app asks it. */
export function labelText(label: string | null): string {
  return label === "reads" ? "only reads" : label === "changes" ? "changes things" : label === "deletes" ? "can delete things" : "no label";
}

export function levelText(level: number): string {
  return level >= ALWAYS_ASK ? "Always asks" : String(level);
}

function fmtDateTime(iso: string): string {
  try {
    return new Intl.DateTimeFormat("en", { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" }).format(new Date(iso)) + " UTC";
  } catch {
    return iso;
  }
}

export type ActionLevelsNotice = "saved" | "stale" | "locked" | "invalid" | "unchanged" | null;

const NOTICE_TEXT: Record<Exclude<ActionLevelsNotice, null>, { text: string; cls: string }> = {
  saved: { text: "Saved. Your devices pick up the change the next time they check, and before every run.", cls: "notice ok" },
  stale: { text: "Your action levels changed somewhere else (perhaps in the desktop app) while this page was open. Nothing was saved. Check the levels below and try again.", cls: "notice warn" },
  locked: { text: "That action is locked. Tamma always asks before it, and no one can change that.", cls: "notice warn" },
  invalid: { text: "A level must be a whole number from 1 to 100, or 101 for always ask. Nothing was saved.", cls: "notice warn" },
  unchanged: { text: "That is already the level. Nothing changed.", cls: "notice" },
};

// ---------------------------------------------------------------------------

function LevelForm(props: { csrf: string; revision: number; action: MatrixAction; current: number | null }) {
  const a = props.action;
  const label = `New level for ${a.id}`;
  return (
    <div class="level-form">
      <form method="post" action="/api/v1/action-levels/web/set" class="level-form">
        <input type="hidden" name="csrf_token" value={props.csrf} />
        <input type="hidden" name="revision" value={String(props.revision)} />
        <input type="hidden" name="id" value={a.id} />
        <input
          type="number"
          name="level"
          min={1}
          max={101}
          step={1}
          required
          inputmode="numeric"
          aria-label={label}
          value={String(props.current ?? a.level)}
        />
        <button class="btn small" type="submit">
          Save
        </button>
      </form>
      {props.current !== null ? (
        <form method="post" action="/api/v1/action-levels/web/set">
          <input type="hidden" name="csrf_token" value={props.csrf} />
          <input type="hidden" name="revision" value={String(props.revision)} />
          <input type="hidden" name="id" value={a.id} />
          <input type="hidden" name="reset" value="1" />
          <button class="btn small" type="submit" aria-label={`Reset ${a.id} to Tamma's level`}>
            Reset
          </button>
        </form>
      ) : null}
    </div>
  );
}

export function ActionLevelsSection(props: { csrf: string; doc: ActionLevelsDoc; notice: ActionLevelsNotice }) {
  const { doc } = props;
  const matrix = shippedMatrix();
  const overrides = new Map(doc.override.map((o) => [o.id, o]));
  const groups = new Map<string, MatrixAction[]>();
  for (const a of matrix.actions) {
    const list = groups.get(a.group) ?? [];
    list.push(a);
    groups.set(a.group, list);
  }
  const known = doc.override.filter((o) => shippedAction(o.id));
  const unknownCount = doc.override.length - known.length;
  const notice = props.notice ? NOTICE_TEXT[props.notice] : null;
  return (
    <section class="panel" id="action-levels" aria-labelledby="action-levels-title">
      <h2 id="action-levels-title">Action levels</h2>
      <p class="muted-text">
        Every action Tamma can take has a level from 1 to 100. Actions at or below your automation level run by themselves.
        Actions above it wait for you in Needs you. Some actions always ask. Here you can change the level of one action
        for your account. The change applies on all your devices.
      </p>
      {notice ? (
        <p class={notice.cls} role="status">
          {notice.text}
        </p>
      ) : null}
      <dl class="facts">
        <dt>Tutorial</dt>
        <dd>
          {doc.tutorial
            ? `Finished ${fmtDateTime(doc.tutorial.completed_at)} (version ${doc.tutorial.version}, starting level ${doc.tutorial.chosen_level}).`
            : "Not finished yet. Until you finish it in Tamma Desktop, Tamma asks before every action it controls."}
        </dd>
        <dt>Your changes</dt>
        <dd>
          {doc.override.length === 0
            ? "None. Tamma uses its own level for every action."
            : `${doc.override.length} action${doc.override.length === 1 ? "" : "s"} changed.`}
          {unknownCount > 0 ? ` ${unknownCount} of them are for actions this website doesn't know yet; a newer desktop app uses them.` : ""}
        </dd>
      </dl>

      {known.length > 0 ? (
        <>
          <h3>Actions you changed</h3>
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th scope="col">Action</th>
                  <th scope="col">Tamma's level</th>
                  <th scope="col">Your level</th>
                  <th scope="col">Changed</th>
                </tr>
              </thead>
              <tbody>
                {known.map((o) => (
                  <tr>
                    <td>
                      <code dir="ltr">{o.id}</code>
                    </td>
                    <td>{levelText(shippedAction(o.id)!.level)}</td>
                    <td>
                      <strong>{levelText(o.level)}</strong>
                    </td>
                    <td>
                      {fmtDateTime(o.set_at)} {o.set_on === "desktop" ? "in the desktop app" : "on the web"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      ) : null}

      <h3>All actions</h3>
      <p class="muted-text">
        Enter 1 to 100, or 101 to make an action always ask. A lower number means Tamma does it by itself more often.
      </p>
      {[...groups].map(([group, actions]) => (
        <details class="admin-details">
          <summary>
            {GROUP_NAMES[group] ?? group} ({actions.length})
          </summary>
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th scope="col">Action</th>
                  <th scope="col">Tamma's level</th>
                  <th scope="col">Your level</th>
                </tr>
              </thead>
              <tbody>
                {actions.map((a) => {
                  const o = overrides.get(a.id);
                  return (
                    <tr>
                      <td>
                        <code dir="ltr">{a.id}</code>
                        <br />
                        <small class="muted-text">{a.about}</small>
                      </td>
                      <td>{levelText(a.level)}</td>
                      <td>
                        {a.locked ? (
                          <span class="pill">Locked: always asks</span>
                        ) : (
                          <LevelForm csrf={props.csrf} revision={doc.revision} action={a} current={o ? o.level : null} />
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </details>
      ))}

      {doc.mcp_label.length > 0 ? (
        <>
          <h3>Your labels for MCP tools</h3>
          <p class="muted-text">What you told Tamma each tool does. Change these in the desktop app.</p>
          <ul>
            {doc.mcp_label.map((l) => (
              <li>
                <code dir="ltr">
                  {l.server} / {l.tool}
                </code>
                : {labelText(l.label)}
              </li>
            ))}
          </ul>
        </>
      ) : null}
    </section>
  );
}

// ---------------------------------------------------------------------------

function WarningText(props: { kind: WarningKind; action: MatrixAction; level: number }) {
  const { action, level } = props;
  if (props.kind === "always_ask") {
    return (
      <p class="notice warn" role="alert">
        <strong>Tamma always asks before this action.</strong> It is: {action.about} Mistakes here can be hard or impossible to
        undo, and can delete or expose things that matter. If you save this, Tamma will no longer ask. It will do this by itself
        whenever your automation level is {level} or higher.
      </p>
    );
  }
  if (props.kind === "big_drop") {
    return (
      <p class="notice warn">
        This is {action.level - level} levels below Tamma's level of {levelText(action.level)}. Tamma will do this by itself much
        more often.
      </p>
    );
  }
  return (
    <p class="notice warn">
      This action touches secrets or deletes things. Lowering its level means Tamma can do that without asking you first.
    </p>
  );
}

export function ReviewChangePage(
  props: PageProps & {
    action: MatrixAction;
    level: number;
    revision: number;
    /** The warnings for this change; empty when it only makes Tamma ask more. */
    warnings: WarningKind[];
    acknowledgement: string;
    needsFresh: boolean;
    fresh: boolean;
    selfUrl: string;
    freshMinutes: number;
  },
) {
  const s = props.session!;
  const { action, level } = props;
  const warnings = props.warnings;
  const alwaysAsk = warnings.includes("always_ask");
  return (
    <Layout {...props} title="Check this change">
      <section class="panel narrow">
        <h1>Check this change</h1>
        <dl class="facts">
          <dt>Action</dt>
          <dd>
            <code dir="ltr">{action.id}</code>
          </dd>
          <dt>What it does</dt>
          <dd>{action.about}</dd>
          <dt>Tamma's level</dt>
          <dd>{levelText(action.level)}</dd>
          <dt>New level</dt>
          <dd>
            <strong>{levelText(level)}</strong>
          </dd>
        </dl>
        {warnings.map((w) => (
          <WarningText kind={w} action={action} level={level} />
        ))}
        {props.needsFresh && !props.fresh ? (
          <>
            <p class="notice" role="status">
              To lower an action Tamma always asks about, you need to have signed in within the last {props.freshMinutes} minutes.
              Sign in again and you will come back to this page.
            </p>
            <div class="row">
              <a class="btn primary" href={`/login?reauth=1&next=${encodeURIComponent(props.selfUrl)}`}>
                Sign in again
              </a>
              <a class="btn" href="/account#action-levels">
                Cancel
              </a>
            </div>
          </>
        ) : (
          <form method="post" action="/api/v1/action-levels/web/set" class="stack">
            <input type="hidden" name="csrf_token" value={s.csrfToken} />
            <input type="hidden" name="revision" value={String(props.revision)} />
            <input type="hidden" name="id" value={action.id} />
            <input type="hidden" name="level" value={String(level)} />
            {alwaysAsk ? (
              <label>
                <input type="checkbox" name="acknowledged" value={props.acknowledgement} required /> I understand that Tamma will
                no longer ask before this action.
              </label>
            ) : null}
            <label>
              <input type="checkbox" name="confirmed" value="1" required /> I have read this and want to save level{" "}
              {levelText(level)}.
            </label>
            <div class="row">
              <button class="btn primary" type="submit">
                Save level {levelText(level)}
              </button>
              <a class="btn" href="/account#action-levels">
                Cancel
              </a>
            </div>
          </form>
        )}
      </section>
    </Layout>
  );
}

// ---------------------------------------------------------------------------

function changeText(ch: Change): string {
  if (ch.kind === "override") {
    const shipped = shippedAction(ch.subject)?.level;
    const tamma = shipped !== undefined ? `Tamma's level (${levelText(shipped)})` : "Tamma's level";
    const from = ch.old === null ? tamma : levelText(Number(ch.old));
    const to = ch.new === null ? tamma : levelText(Number(ch.new));
    return `${ch.subject}: from ${from} to ${to}`;
  }
  if (ch.kind === "mcp_label" && ch.tool) {
    return `MCP tool ${ch.tool.tool} on ${ch.tool.server}: from "${labelText(ch.old)}" to "${labelText(ch.new)}"`;
  }
  return ch.new === null ? "Clear the finished tutorial" : `Finish the tutorial (${ch.new.replace(" at ", ", starting level ")})`;
}

export type ConfirmState = "pending" | "approved" | "denied" | "notfound" | "outdated";

export function ConfirmDeviceChangePage(
  props: PageProps & {
    state: ConfirmState;
    ref?: string;
    deviceLabel?: string | null;
    changes?: Change[];
    needsFresh?: boolean;
    fresh?: boolean;
    selfUrl?: string;
    freshMinutes: number;
  },
) {
  const s = props.session!;
  return (
    <Layout {...props} title="Confirm a change from Tamma Desktop">
      <section class="panel narrow">
        <h1>Confirm a change from Tamma Desktop</h1>
        {props.state === "approved" ? (
          <p class="notice ok" role="status">
            Confirmed. Go back to Tamma Desktop. It finishes saving the change.
          </p>
        ) : props.state === "denied" ? (
          <p class="notice" role="status">
            Declined. Nothing was changed.
          </p>
        ) : props.state === "outdated" ? (
          <p class="notice warn" role="alert">
            Your action levels changed since the app asked. Nothing was changed. Make the change again in the app.
          </p>
        ) : props.state === "notfound" ? (
          <p class="notice warn" role="alert">
            This request has expired, was already answered, or belongs to another account. Make the change again in the app.
          </p>
        ) : (
          <>
            <p class="lead">
              {props.deviceLabel ?? "Your desktop app"} asked to make Tamma do more by itself. Only confirm if you just made this
              change in the app yourself. If you didn't, choose Decline.
            </p>
            <ul>
              {(props.changes ?? []).map((ch) => (
                <li>
                  <code dir="ltr">{changeText(ch)}</code>
                  {ch.loosens ? <span class="pill warn"> Tamma does more by itself</span> : null}
                  {ch.needsFresh ? <span class="pill danger"> Tamma normally always asks before this</span> : null}
                </li>
              ))}
            </ul>
            {(props.changes ?? [])
              .filter((ch) => ch.kind === "override" && ch.loosens && ch.new !== null && shippedAction(ch.subject))
              .flatMap((ch) =>
                warningsFor(ch.subject, Number(ch.new)).map((w) => (
                  <WarningText kind={w} action={shippedAction(ch.subject)!} level={Number(ch.new)} />
                )),
              )}
            {(props.changes ?? []).some((ch) => ch.kind === "override" && ch.loosens && !shippedAction(ch.subject)) ? (
              <p class="notice warn" role="alert">
                <strong>Some of these actions are new.</strong> They come from a newer version of Tamma Desktop, and this website
                doesn't know yet how careful Tamma is with them. Treat them as actions Tamma always asks about: only confirm if you
                know what each one does.
              </p>
            ) : null}
            {props.needsFresh && !props.fresh ? (
              <>
                <p class="notice" role="status">
                  This lowers an action Tamma always asks about, so you need to have signed in within the last {props.freshMinutes}{" "}
                  minutes. Sign in again and you will come back to this page.
                </p>
                <div class="row">
                  <a class="btn primary" href={`/login?reauth=1&next=${encodeURIComponent(props.selfUrl ?? "/account")}`}>
                    Sign in again
                  </a>
                </div>
              </>
            ) : null}
            <div class="row">
              {props.needsFresh && !props.fresh ? null : (
                <form method="post" action="/api/v1/action-levels/confirm/approve">
                  <input type="hidden" name="csrf_token" value={s.csrfToken} />
                  <input type="hidden" name="ref" value={props.ref ?? ""} />
                  <button class="btn primary" type="submit">
                    Confirm
                  </button>
                </form>
              )}
              <form method="post" action="/api/v1/action-levels/confirm/deny">
                <input type="hidden" name="csrf_token" value={s.csrfToken} />
                <input type="hidden" name="ref" value={props.ref ?? ""} />
                <button class="btn danger" type="submit">
                  Decline
                </button>
              </form>
            </div>
          </>
        )}
      </section>
    </Layout>
  );
}
