/**
 * D1-compatible shim over Node's built-in `node:sqlite` so tests run the real
 * SQL (migrations, RETURNING, ON CONFLICT) without miniflare or native deps.
 * Like D1, it rejects `undefined`/boolean bindings (node:sqlite throws).
 */
import { readdirSync, readFileSync } from "node:fs";
import { DatabaseSync, type SQLInputValue } from "node:sqlite";
import type { Db, DbStatement } from "../../src/env";

class Statement implements DbStatement {
  constructor(
    private readonly db: DatabaseSync,
    readonly sql: string,
    readonly params: unknown[] = [],
  ) {}
  bind(...values: unknown[]): DbStatement {
    return new Statement(this.db, this.sql, values);
  }
  private args(): SQLInputValue[] {
    return this.params as SQLInputValue[];
  }
  async first<T>(): Promise<T | null> {
    const row = this.db.prepare(this.sql).get(...this.args());
    return (row as T | undefined) ?? null;
  }
  async all<T>(): Promise<{ results: T[] }> {
    return { results: this.db.prepare(this.sql).all(...this.args()) as T[] };
  }
  async run(): Promise<{ meta: { changes: number } }> {
    const r = this.db.prepare(this.sql).run(...this.args());
    return { meta: { changes: Number(r.changes) } };
  }
  runSync(): number {
    return Number(this.db.prepare(this.sql).run(...this.args()).changes);
  }
}

export class TestD1 implements Db {
  readonly raw: DatabaseSync;
  constructor() {
    this.raw = new DatabaseSync(":memory:");
    this.raw.exec("PRAGMA foreign_keys = ON;");
    const dir = new URL("../../migrations/", import.meta.url);
    for (const f of readdirSync(dir).filter((n) => n.endsWith(".sql")).sort()) {
      this.raw.exec(readFileSync(new URL(f, dir), "utf8"));
    }
  }
  prepare(sql: string): DbStatement {
    return new Statement(this.raw, sql);
  }
  async batch(statements: DbStatement[]): Promise<Array<{ success: true; meta: { changes: number } }>> {
    const out: Array<{ success: true; meta: { changes: number } }> = [];
    this.raw.exec("BEGIN");
    try {
      for (const s of statements) out.push({ success: true, meta: { changes: (s as Statement).runSync() } });
      this.raw.exec("COMMIT");
    } catch (e) {
      this.raw.exec("ROLLBACK");
      throw e;
    }
    return out;
  }
  /** Synchronous convenience for assertions. */
  get<T>(sql: string, ...params: SQLInputValue[]): T | undefined {
    return this.raw.prepare(sql).get(...params) as T | undefined;
  }
}
