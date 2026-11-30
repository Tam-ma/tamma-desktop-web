import type { Env } from "../env";

/** True while the beta program is running: signed-in accounts get Tamma AI at no cost. */
export function isBetaOn(env: Pick<Env, "BETA_PROGRAM">): boolean {
  return (env.BETA_PROGRAM ?? "").trim().toLowerCase() === "on";
}
