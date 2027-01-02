// convient-vendored: cv-qa/references/autonomous-qa/exploration_runner.ts @ 0.4.9 digest=68491def0d985b18a80bd127fb84dc03337e84b97b667af633378e3178e5657a
/**
 * Autonomous state-space UI explorer.
 *
 * Crawls a running web app the way a curious tester would: scan the visible
 * affordances (buttons, tabs, disclosures, links, menus, switches), click the
 * safe ones, fingerprint every distinct UI state, screenshot it, and record the
 * transitions as a directed graph. Non-safe HTTP methods are intercepted so the
 * crawl never mutates backend state. Console errors, page errors, failed
 * requests and 4xx/5xx responses observed during the crawl are recorded as
 * findings attributed to the state and action that produced them.
 *
 * Library only — no top-level side effects and no `import.meta`, so the same
 * file works under Playwright's test runner (CommonJS transform in projects
 * without `"type": "module"`), under `tsx`, and under plain `tsc`.
 * The CLI lives in `explore.ts`; the Playwright spec in `exploration.spec.ts`.
 */

import type { Page, Locator, Route, Request } from '@playwright/test';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { inventoryForms, type FormDescriptor } from './interactive';

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export type AffordanceRole =
  | 'button'
  | 'tab'
  | 'disclosure'
  | 'link'
  | 'combobox'
  | 'menuitem'
  | 'checkbox'
  | 'switch';

export type Safety = 'SAFE' | 'INSPECT_ONLY';

/** How to find the element again from Node. Serialisable so paths can be replayed. */
export interface LocatorSpec {
  strategy: 'testid' | 'aria-label' | 'id' | 'role' | 'css';
  value: string;
  /** Accessible name for role strategy. */
  name?: string;
  /** Index among matches for css strategy. */
  nth?: number;
  /** Optional frame locator selector if element is within an embedded iframe. */
  frame?: string;
}

export interface AffordanceDescriptor {
  role: AffordanceRole;
  name: string;
  /** Printable, stable-ish selector used in reports. */
  selector: string;
  locator: LocatorSpec;
  safety: Safety;
  /** Absolute href for links. */
  href?: string;
  /** Why the affordance is INSPECT_ONLY. */
  reason?: string;
  state: { expanded: boolean; selected: boolean; checked: boolean };
  /** True when this control belongs to the application SHELL (a banner, navigation, complementary
   *  or footer landmark, or a selector the project declares). The shell is on every page and its
   *  toggles are sticky, so it is explored once and never contributes to a state's identity. */
  shell?: boolean;
}

export type FindingKind =
  | 'coverage-gap'
  | 'console-error'
  | 'page-error'
  | 'http-error'
  | 'request-failed'
  | 'stuck-overlay'
  | 'state-drift';

export interface Finding {
  kind: FindingKind;
  /** Hash of the state the page was in when the signal fired. */
  state: string;
  /** Action in flight when the signal fired, if any. */
  action?: string;
  detail: string;
}

export interface IframeContent {
  selector: string;
  src?: string;
  title?: string;
  name?: string;
  bodyText: string;
}

export interface StateNode {
  hash: string;
  url: string;
  pathname: string;
  overlayOpen: boolean;
  depth: number;
  /** Actions (from the root) that reach this state. The fallback route back to it. */
  path: LocatorSpec[];
  /** The last address this state was reached under, and the clicks made since. Restoring by
   *  address and repeating two clicks is both faster and far more likely to work than replaying a
   *  whole path through a shell that has moved on. */
  anchorUrl: string;
  suffix: LocatorSpec[];
  /** The state's picture; empty when none could be taken, which a `coverage-gap` finding explains. */
  screenshotPath: string;
  affordances: AffordanceDescriptor[];
  /** Forms and their fields visible in this state (read-only inventory; the crawl never submits). */
  forms: FormDescriptor[];
  /** Embedded iframes and extracted content */
  iframes?: IframeContent[];
  timestamp: string;
}

export interface StateEdge {
  from: string;
  to: string;
  action: string;
  role: AffordanceRole;
  selector: string;
}

export interface BlockedMutation {
  method: string;
  url: string;
  state: string;
  action?: string;
}

export interface ExplorationResult {
  rootUrl: string;
  startedAt: string;
  finishedAt: string;
  steps: number;
  truncated: boolean;
  /** What this crawl actually covered, and why it stopped. A run that ends at 24 of 200 actions
   *  must not read like one that finished. */
  coverage: Coverage;
  nodes: StateNode[];
  edges: StateEdge[];
  findings: Finding[];
  blockedMutations: BlockedMutation[];
  config: Required<ExplorationConfig>;
}

export interface Coverage {
  actionsUsed: number;
  actionBudget: number;
  states: number;
  controlsSeen: number;
  controlsPressed: number;
  controlsAbandoned: Array<{ state: string; pathname: string; control: string }>;
  /** `budget` hit the action cap, `time` the wall clock, `frontier-empty` means it finished. */
  stopped: 'budget' | 'time' | 'frontier-empty';
}

export interface ExplorationConfig {
  /** Root URL. The crawl starts here and never leaves its origin. */
  baseUrl: string;
  /** Max click depth from the root state. */
  maxDepth?: number;
  /** Max number of exploration actions (replay clicks do not count). */
  maxSteps?: number;
  /** Wall-clock budget for the whole crawl. */
  maxDurationMs?: number;
  /** Per-click timeout. */
  actionTimeoutMs?: number;
  /** Idle wait after each action before fingerprinting. */
  settleMs?: number;
  /** Where state-graph.md / state-graph.json are written. */
  outputDir?: string;
  /** Where per-state PNG proofs are written. Defaults to `<outputDir>/proofs/autonomous`. */
  screenshotDir?: string;
  /** Follow same-origin links (multi-page apps). */
  followLinks?: boolean;
  /** Click affordances classified INSPECT_ONLY (delete/remove/logout...). Off by default. */
  includeDestructive?: boolean;
  /** 'mock' answers POST/PUT/PATCH/DELETE with a synthetic 200, 'abort' fails them, 'allow' lets them through. */
  mutationPolicy?: 'mock' | 'abort' | 'allow';
  /** Extra origins the crawl may navigate to (default: baseUrl origin only). */
  allowedOrigins?: string[];
  /** Selectors whose controls are the application SHELL when it is not inside a landmark. The
   *  shell is explored once and never contributes to a state's identity. */
  shellSelectors?: string[];
  /** Selectors that are page CONTENT even inside a landmark; wins over `shellSelectors`. */
  contentSelectors?: string[];
  /**
   * Mutations whose URL matches one of these regexes are let through even under the
   * 'mock'/'abort' policies — for a throwaway workspace where e.g. creating a case is
   * needed to reach onboarding, while starting a run must still be suppressed.
   */
  allowMutations?: string[];
  /** Log progress to stdout. */
  verbose?: boolean;
}

/** Max consecutive scans taken while waiting for the affordance set to stop changing. */
const STABILITY_ATTEMPTS = 6;

const DEFAULTS: Required<Omit<ExplorationConfig, 'baseUrl'>> = {
  maxDepth: 4,
  maxSteps: 40,
  maxDurationMs: 180_000,
  actionTimeoutMs: 2_500,
  settleMs: 350,
  outputDir: './qa/artifacts/crawl',
  screenshotDir: '',
  followLinks: true,
  includeDestructive: false,
  mutationPolicy: 'mock',
  allowedOrigins: [],
  shellSelectors: [],
  contentSelectors: [],
  allowMutations: [],
  verbose: false,
};

// ---------------------------------------------------------------------------
// Network mutation blocker
// ---------------------------------------------------------------------------

/** Chromium aborts every in-flight request, loopback included, with this error when any host
 *  network interface appears or goes (a container's veth, a VPN). It says nothing about the app under
 *  test: it is never a finding, and a navigation it aborts is retried. */
export const HOST_NETWORK_CHANGED = 'net::ERR_NETWORK_CHANGED';
/** Chromium sometimes reports an aborted navigation only as an interruption by its own error page,
 *  naming no code. That form is retried under the same cap, so a server that is really down still
 *  fails once the attempts are spent; a failure that names neither is never retried. */
export const CHROME_ERROR_PAGE = 'chrome-error://chromewebdata/';
const HOST_NETWORK_CHANGE_ATTEMPTS = 3;

export async function gotoThroughHostNetworkChanges(page: Page, url: string): Promise<void> {
  for (let attempt = 1; ; attempt++) {
    try {
      await page.goto(url, { waitUntil: 'domcontentloaded' });
      return;
    } catch (err) {
      const text = String(err);
      const transient = text.includes(HOST_NETWORK_CHANGED) || text.includes(CHROME_ERROR_PAGE);
      if (attempt >= HOST_NETWORK_CHANGE_ATTEMPTS || !transient) throw err;
    }
  }
}

/**
 * Chromium answers a capture it cannot serve in time with one fixed message, although the page is
 * ready and the next attempt succeeds. These are the message and the waits between the attempts;
 * the same rule as `page_capture.py`. Any other error, and a refusal that lasts, is thrown.
 */
export const CAPTURE_REFUSED = 'Unable to capture screenshot';
export const CAPTURE_RETRY_WAITS_MS = [250, 500, 1_000, 2_000];

export async function takeScreenshot(page: Page, options: { path: string; fullPage: boolean }): Promise<void> {
  for (const waitMs of CAPTURE_RETRY_WAITS_MS) {
    try {
      await page.screenshot(options);
      return;
    } catch (err) {
      if (!String(err).includes(CAPTURE_REFUSED)) throw err;
      await page.waitForTimeout(waitMs);
    }
  }
  await page.screenshot(options);
}

export class MutationBlocker {
  static readonly SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS', 'TRACE']);
  private records: BlockedMutation[] = [];

  private readonly allow: RegExp[];

  constructor(
    private readonly policy: 'mock' | 'abort' | 'allow',
    private readonly context: () => { state: string; action?: string },
    allowPatterns: string[] = [],
  ) {
    this.allow = allowPatterns.map((p) => new RegExp(p));
  }

  async attach(page: Page): Promise<void> {
    if (this.policy === 'allow') return;
    await page.route('**/*', async (route: Route, request: Request) => {
      const method = request.method().toUpperCase();
      if (MutationBlocker.SAFE_METHODS.has(method) || this.allow.some((re) => re.test(request.url()))) {
        await route.continue();
        return;
      }
      const ctx = this.context();
      this.records.push({ method, url: request.url(), state: ctx.state, action: ctx.action });
      if (this.policy === 'mock') {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ ok: true, mocked: true, message: 'mutation suppressed by QA explorer' }),
        });
      } else {
        await route.abort('blockedbyclient');
      }
    });
  }

  get blocked(): readonly BlockedMutation[] {
    return this.records;
  }
}

// ---------------------------------------------------------------------------
// Overlay (modal / drawer) handling
// ---------------------------------------------------------------------------

export class ModalBacktracker {
  static readonly OVERLAY_SELECTOR =
    '[role="dialog"]:not([aria-hidden="true"]), [role="alertdialog"]:not([aria-hidden="true"]), dialog[open], [aria-modal="true"]:not([aria-hidden="true"])';

  static async isOverlayOpen(page: Page): Promise<boolean> {
    try {
      const overlays = page.locator(ModalBacktracker.OVERLAY_SELECTOR);
      const n = await overlays.count();
      for (let i = 0; i < n; i++) {
        const item = overlays.nth(i);
        if (await item.isVisible().catch(() => false)) {
          const isHidden = await item.evaluate((el: HTMLElement) => {
            return el.getAttribute('aria-hidden') === 'true' || el.closest('[aria-hidden="true"]') !== null || el.getAttribute('data-state') === 'closed';
          }).catch(() => false);
          if (!isHidden) return true;
        }
      }
    } catch {
      /* page navigating */
    }
    return false;
  }

  /** Try Escape, then a Cancel/Close control, then the backdrop. True when no overlay remains. */
  static async backtrack(page: Page, settleMs: number): Promise<boolean> {
    if (!(await ModalBacktracker.isOverlayOpen(page))) return true;

    await page.keyboard.press('Escape').catch(() => {});
    await page.waitForTimeout(settleMs);
    if (!(await ModalBacktracker.isOverlayOpen(page))) return true;

    const closers = page.locator(
      [
        `${ModalBacktracker.OVERLAY_SELECTOR.split(', ').map((s) => `${s} button[aria-label*="close" i]`).join(', ')}`,
        `${ModalBacktracker.OVERLAY_SELECTOR.split(', ').map((s) => `${s} button[aria-label*="dismiss" i]`).join(', ')}`,
        `${ModalBacktracker.OVERLAY_SELECTOR.split(', ').map((s) => `${s} [data-testid*="close" i]`).join(', ')}`,
        `${ModalBacktracker.OVERLAY_SELECTOR.split(', ').map((s) => `${s} [data-testid*="cancel" i]`).join(', ')}`,
        `${ModalBacktracker.OVERLAY_SELECTOR.split(', ').map((s) => `${s} button:text-is("Cancel")`).join(', ')}`,
        `${ModalBacktracker.OVERLAY_SELECTOR.split(', ').map((s) => `${s} button:text-is("Close")`).join(', ')}`,
      ].join(', '),
    );
    const n = await closers.count().catch(() => 0);
    for (let i = 0; i < n; i++) {
      const btn = closers.nth(i);
      if (await btn.isVisible().catch(() => false)) {
        await btn.click({ timeout: 1_500 }).catch(() => {});
        await page.waitForTimeout(settleMs);
        if (!(await ModalBacktracker.isOverlayOpen(page))) return true;
      }
    }

    const backdrop = page.locator('[data-state="open"][aria-hidden="true"], div.fixed.inset-0').first();
    if (await backdrop.isVisible().catch(() => false)) {
      await backdrop.click({ position: { x: 4, y: 4 }, timeout: 1_500, force: true }).catch(() => {});
      await page.waitForTimeout(settleMs);
    }
    return !(await ModalBacktracker.isOverlayOpen(page));
  }
}

// ---------------------------------------------------------------------------
// Runner
// ---------------------------------------------------------------------------

interface Snapshot {
  hash: string;
  url: string;
  pathname: string;
  overlayOpen: boolean;
  affordances: AffordanceDescriptor[];
  signatures: string[];
}

export class ExplorationRunner {
  readonly config: Required<ExplorationConfig>;
  private readonly nodes = new Map<string, StateNode>();
  private readonly edges: StateEdge[] = [];
  private readonly findings: Finding[] = [];
  private readonly blocker: MutationBlocker;
  private readonly allowedOrigins: Set<string>;
  private readonly followedLinks = new Set<string>();
  /** Shell controls already pressed once, by role and masked name. The shell is explored from
   *  wherever it is first met and never again, because it is the same shell on every page. */
  private readonly pressedShell = new Set<string>();
  /** Every pathname the crawl scanned, and where each non-shell control was seen: the evidence
   *  behind the shell the report suggests declaring. */
  private readonly pathnamesSeen = new Set<string>();
  private readonly seenOn = new Map<string, { selector: string; paths: Set<string> }>();
  private steps = 0;
  private truncated = false;
  /** Controls a restore could not reach. Every one is coverage this crawl claims nothing about. */
  private abandoned: Array<{ state: string; pathname: string; control: string }> = [];
  private controlsSeen = 0;
  private controlsPressed = 0;
  private startedAt = 0;
  private rootUrl = '';
  private current: { state: string; action?: string } = { state: 'init' };
  private page?: Page;

  constructor(config: ExplorationConfig) {
    if (!config.baseUrl) throw new Error('ExplorationRunner: baseUrl is required');
    const merged = { ...DEFAULTS, ...stripUndefined(config) } as Required<ExplorationConfig>;
    if (!merged.screenshotDir) merged.screenshotDir = path.join(merged.outputDir, 'proofs', 'autonomous');
    this.config = merged;
    this.allowedOrigins = new Set([new URL(config.baseUrl).origin, ...merged.allowedOrigins]);
    this.blocker = new MutationBlocker(merged.mutationPolicy, () => this.current, merged.allowMutations);
  }

  // -- public API -----------------------------------------------------------

  async explore(page: Page): Promise<ExplorationResult> {
    this.page = page;
    this.startedAt = Date.now();
    this.current = { state: 'root', action: 'explore(init)' };
    this.attachSignalListeners(page);
    await this.blocker.attach(page);

    await gotoThroughHostNetworkChanges(page, this.config.baseUrl);
    await this.settle(page);
    this.rootUrl = page.url();

    await this.visit(page, [], 0, null);
    return this.result();
  }

  result(): ExplorationResult {
    return {
      rootUrl: this.rootUrl,
      startedAt: new Date(this.startedAt).toISOString(),
      finishedAt: new Date().toISOString(),
      steps: this.steps,
      truncated: this.truncated,
      coverage: {
        actionsUsed: this.steps,
        actionBudget: this.config.maxSteps,
        states: this.nodes.size,
        controlsSeen: this.controlsSeen,
        controlsPressed: this.controlsPressed,
        controlsAbandoned: this.abandoned,
        stopped: this.truncated
          ? (Date.now() - this.startedAt >= this.config.maxDurationMs ? 'time' : 'budget')
          : 'frontier-empty',
      },
      nodes: [...this.nodes.values()],
      edges: this.edges,
      findings: this.findings,
      blockedMutations: [...this.blocker.blocked],
      config: this.config,
    };
  }

  /** Write state-graph.md (Mermaid + tables) and state-graph.json into outputDir. */
  writeReport(): { markdownPath: string; jsonPath: string } {
    const outDir = path.resolve(this.config.outputDir);
    fs.mkdirSync(outDir, { recursive: true });
    const markdownPath = path.join(outDir, 'state-graph.md');
    const jsonPath = path.join(outDir, 'state-graph.json');
    fs.writeFileSync(markdownPath, this.toMarkdown(), 'utf-8');
    fs.writeFileSync(jsonPath, JSON.stringify(this.result(), null, 2), 'utf-8');
    return { markdownPath, jsonPath };
  }

  toMermaid(): string {
    const lines = ['flowchart TD'];
    for (const node of this.nodes.values()) {
      const badge = node.overlayOpen ? ' (Modal)' : '';
      lines.push(
        `    ${node.hash}["State: ${node.hash}<br>Path: ${mermaidLabel(node.pathname)}${badge}<br>Affordances: ${node.affordances.length}"]`,
      );
    }
    for (const e of this.edges) {
      lines.push(`    ${e.from} -- "${mermaidLabel(e.action)}" --> ${e.to}`);
    }
    return lines.join('\n') + '\n';
  }

  toMarkdown(): string {
    const r = this.result();
    const absOutDir = path.resolve(this.config.outputDir);
    const absProofsDir = path.resolve(this.config.screenshotDir);
    const out: string[] = [];
    out.push('# Autonomous exploration — state graph');
    out.push('');
    out.push(`Root: ${r.rootUrl}  `);
    out.push(`States: ${r.nodes.length} · Transitions: ${r.edges.length} · Actions: ${r.steps}${r.truncated ? ' (budget hit)' : ''} · Findings: ${r.findings.length} · Blocked mutations: ${r.blockedMutations.length}  `);
    const c = r.coverage;
    if (c) {
      out.push(`Coverage: ${c.actionsUsed}/${c.actionBudget} actions · ${c.controlsPressed}/${c.controlsSeen} controls pressed · stopped: ${c.stopped}  `);
      if (c.controlsAbandoned.length > 0) {
        out.push('');
        out.push(`**${c.controlsAbandoned.length} control(s) were never tried**, because the crawl could not get back to the state holding them:`);
        for (const a of c.controlsAbandoned.slice(0, 20)) out.push(`- ${a.pathname} · ${a.control}`);
        if (c.controlsAbandoned.length > 20) out.push(`- ... and ${c.controlsAbandoned.length - 20} more`);
      }
    }
    const candidates = this.shellCandidates();
    if (candidates.length > 0) {
      out.push('');
      out.push(`**${candidates.length} control(s) appeared on every page.** They look like the `
        + 'application shell, and this crawl pressed each of them as page content. Declare them '
        + 'and the next crawl explores them once and spends the rest of its budget on what '
        + 'differs between pages:');
      for (const s of candidates.slice(0, 20)) out.push(`- \`${s.control}\` — \`--shell '${s.selector}'\``);
      if (candidates.length > 20) out.push(`- ... and ${candidates.length - 20} more`);
    }
    out.push(`Run: ${r.startedAt} → ${r.finishedAt}  `);
    out.push(`Artifacts Root: [${absOutDir}](${pathToFileURL(absOutDir).href})  `);
    out.push(`Proofs Directory: [${absProofsDir}](${pathToFileURL(absProofsDir).href})  `);
    out.push('');
    out.push('```mermaid');
    out.push(this.toMermaid().trimEnd());
    out.push('```');
    out.push('');
    out.push('## States');
    out.push('');
    out.push('| Hash | Path | Overlay | Depth | Affordances | Proof |');
    out.push('|---|---|---|---|---|---|');
    for (const n of r.nodes) {
      out.push(`| ${n.hash} | \`${n.pathname}\` | ${n.overlayOpen ? 'yes' : 'no'} | ${n.depth} | ${n.affordances.length} | ${n.screenshotPath ? `[${n.screenshotPath}](${pathToFileURL(path.resolve(n.screenshotPath)).href})` : 'no picture'} |`);
    }
    out.push('');
    out.push('## Findings');
    out.push('');
    if (r.findings.length === 0) {
      out.push('None recorded.');
    } else {
      out.push('| Kind | State | Action | Detail |');
      out.push('|---|---|---|---|');
      for (const f of r.findings) {
        out.push(`| ${f.kind} | ${f.state} | ${cell(f.action ?? '')} | ${cell(f.detail)} |`);
      }
    }
    out.push('');
    out.push('## Blocked mutations');
    out.push('');
    if (r.blockedMutations.length === 0) {
      if (this.config.mutationPolicy === 'allow') {
        out.push('None — live mutations allowed (zero synthetic mocks; all requests executed live).');
      } else {
        out.push('None — no non-safe HTTP request was attempted.');
      }
    } else {
      out.push('| Method | URL | State | Action |');
      out.push('|---|---|---|---|');
      for (const m of r.blockedMutations) {
        out.push(`| ${m.method} | ${cell(m.url)} | ${m.state} | ${cell(m.action ?? '')} |`);
      }
    }
    out.push('');
    out.push('## Forms discovered (inventoried, never submitted)');
    out.push('');
    const formStates = r.nodes.filter((n) => n.forms.length > 0);
    if (formStates.length === 0) out.push('None.');
    else {
      out.push('| State | Form | Fields | Submit |');
      out.push('|---|---|---|---|');
      for (const n of formStates) for (const f of n.forms) out.push(`| ${n.hash} | ${cell(f.id)} | ${f.fields.map((x) => `${x.name}${x.required ? '*' : ''}:${x.kind}`).join(', ') || '—'} | ${f.submit ? cell(f.submit.name) : '—'} |`);
    }
    out.push('');
    const iframeStates = r.nodes.filter((n) => n.iframes && n.iframes.length > 0);
    if (iframeStates.length > 0) {
      out.push('## Embedded iframes (scanned via frameLocator)');
      out.push('');
      out.push('| State | Frame | Title | Body Snippet |');
      out.push('|---|---|---|---|');
      for (const n of iframeStates) {
        for (const f of n.iframes ?? []) {
          out.push(`| ${n.hash} | \`${cell(f.selector)}\` | ${cell(f.title ?? '—')} | ${cell(f.bodyText)} |`);
        }
      }
      out.push('');
    }
    out.push('');
    out.push('## Inspect-only affordances (never clicked)');
    out.push('');
    const inspect = new Map<string, string>();
    for (const n of r.nodes) for (const a of n.affordances) if (a.safety === 'INSPECT_ONLY') inspect.set(`${a.role} "${a.name}"`, a.reason ?? '');
    if (inspect.size === 0) out.push('None.');
    else for (const [k, why] of inspect) out.push(`- ${k} — ${why}`);
    out.push('');
    return out.join('\n');
  }

  // -- traversal ------------------------------------------------------------

  private async visit(
    page: Page,
    pathHere: LocatorSpec[],
    depth: number,
    incoming: { from: string; action: string; role: AffordanceRole; selector: string } | null,
    // Where the caller was, and what it clicked to get here. When the click changed the address,
    // THIS state's address is its own anchor and no click needs repeating.
    reachedFrom?: { anchorUrl: string; suffix: LocatorSpec[] },
  ): Promise<void> {
    const snap = await this.snapshot(page);
    if (incoming) this.addEdge({ from: incoming.from, to: snap.hash, action: incoming.action, role: incoming.role, selector: incoming.selector });
    if (this.nodes.has(snap.hash)) return;

    const iframes = await this.scanIframes(page).catch(() => []);
    const node: StateNode = {
      hash: snap.hash,
      url: snap.url,
      pathname: snap.pathname,
      overlayOpen: snap.overlayOpen,
      depth,
      path: pathHere,
      // The address this state answers at, plus only the clicks made since that address loaded.
      ...anchorFor(snap.url, reachedFrom, this.rootUrl, pathHere),
      screenshotPath: await this.captureProof(page, snap.hash),
      affordances: snap.affordances,
      forms: await inventoryForms(page).catch(() => []),
      iframes: iframes.length > 0 ? iframes : undefined,
      timestamp: new Date().toISOString(),
    };
    this.nodes.set(snap.hash, node);
    this.current = { state: snap.hash };
    this.log(`state ${snap.hash} depth=${depth} path=${snap.pathname}${snap.overlayOpen ? ' [overlay]' : ''} affordances=${snap.affordances.length}${iframes.length ? ` iframes=${iframes.length}` : ''}`);
    for (const f of iframes) {
      if (f.bodyText) this.log(`  [iframe ${f.selector}] "${f.bodyText.slice(0, 80)}"`);
    }

    if (depth >= this.config.maxDepth) return;

    for (const a of snap.affordances) {
      if (!this.isActionable(a)) continue;
      this.controlsSeen++;
      if (this.budgetExhausted()) return;

      const restored = await this.ensureState(page, node, snap);
      if (!restored) {
        // This ONE control could not be reached. Returning here is what cost the field crawl 176
        // of its 200 actions: every remaining control of the state went with it. Record the gap
        // and carry on with the next control instead.
        this.abandoned.push({ state: node.hash, pathname: node.pathname, control: `${a.role}: ${a.name}` });
        this.findings.push({ kind: 'coverage-gap', state: node.hash, action: `click(${a.role}: ${a.name})`, detail: `could not return to state ${node.hash} (${node.pathname}) to press this control; it was not tried` });
        continue;
      }

      const action = `click(${a.role}: ${a.name})`;
      this.steps++;
      this.controlsPressed++;
      this.current = { state: node.hash, action };
      this.log(`  ${action}`);
      const clicked = await this.act(page, a);
      if (!clicked) continue;
      await this.settle(page);
      if (!this.isAllowedOrigin(page.url())) {
        this.log(`  left allowed origins (${page.url()}), going back`);
        await page.goBack({ waitUntil: 'domcontentloaded' }).catch(() => {});
        await this.settle(page);
        continue;
      }
      await this.visit(page, [...pathHere, a.locator], depth + 1,
        { from: node.hash, action, role: a.role, selector: a.selector },
        { anchorUrl: node.anchorUrl, suffix: [...node.suffix, a.locator] });
      this.current = { state: node.hash };
    }
  }

  /**
   * Recursively scan embedded iframe content using Playwright frameLocator API.
   * Extracts text directly from nested document bodies.
   */
  async scanIframes(page: Page): Promise<IframeContent[]> {
    const list: IframeContent[] = [];
    try {
      const frames = page.locator('iframe:not([aria-hidden="true"])');
      const count = await frames.count().catch(() => 0);
      for (let i = 0; i < count; i++) {
        const frameEl = frames.nth(i);
        if (!(await frameEl.isVisible().catch(() => false))) continue;
        const isHidden = await frameEl.evaluate((el: HTMLElement) => {
          return el.getAttribute('aria-hidden') === 'true' || el.closest('[aria-hidden="true"]') !== null;
        }).catch(() => false);
        if (isHidden) continue;

        const testid = await frameEl.getAttribute('data-testid').catch(() => null);
        const id = await frameEl.getAttribute('id').catch(() => null);
        const name = await frameEl.getAttribute('name').catch(() => null);
        const src = (await frameEl.getAttribute('src').catch(() => null)) || undefined;
        const title = (await frameEl.getAttribute('title').catch(() => null)) || undefined;

        const selector = testid ? `[data-testid="${testid}"]` : id ? `#${id}` : name ? `iframe[name="${name}"]` : `iframe:nth-of-type(${i + 1})`;
        const frame = page.frameLocator(selector);
        let bodyText = '';
        try {
          bodyText = (await frame.locator('body').innerText({ timeout: 2000 }).catch(() => '')) || '';
        } catch {
          /* cross-origin or loading */
        }

        list.push({
          selector,
          src,
          title,
          name: name || undefined,
          bodyText: bodyText.trim().replace(/\s+/g, ' ').slice(0, 1000),
        });
      }
    } catch {
      /* frame navigation */
    }
    return list;
  }

  private budgetExhausted(): boolean {
    if (this.steps >= this.config.maxSteps || Date.now() - this.startedAt > this.config.maxDurationMs) {
      this.truncated = true;
      return true;
    }
    return false;
  }

  private isActionable(a: AffordanceDescriptor): boolean {
    if (a.safety === 'INSPECT_ONLY' && !this.config.includeDestructive) return false;
    if (a.shell) {
      // The application shell is on every page, so pressing it once is coverage and pressing it
      // again on each later page spends the budget the content needed — and a shell control that
      // remembers what was done to it changes the shell under the rest of the crawl. The masked
      // name is its identity, so a badge appearing does not make it a new control.
      const key = `${a.role}|${stableName(a.name)}`;
      if (this.pressedShell.has(key)) return false;
      this.pressedShell.add(key);
    }
    if (a.role === 'link') {
      if (!this.config.followLinks) return false;
      const key = a.href ?? a.selector;
      if (this.followedLinks.has(key)) return false;
      this.followedLinks.add(key);
    }
    return true;
  }

  private isAllowedOrigin(url: string): boolean {
    try {
      return this.allowedOrigins.has(new URL(url).origin);
    } catch {
      return false;
    }
  }

  /**
   * Bring the page back to `node`, by the cheapest route that works.
   *
   * Restoring used to mean `goto(root)` plus a replay of the whole click path, and it counted as
   * having worked only when the affordance set matched exactly. On an application with a living
   * shell neither half holds: the shell differs between visits, so every comparison failed, and a
   * path through a shell that has moved on does not replay. The crawl then abandoned the branch.
   *
   * So: go to the address this state was last reached under and repeat only the clicks made
   * since; fall back to the full replay; and judge the result by whether we are on the right page
   * with the right overlay, not by whether every control is where it was.
   */
  private async ensureState(page: Page, node: StateNode, reference: Snapshot): Promise<boolean> {
    if (!node.overlayOpen && (await ModalBacktracker.isOverlayOpen(page))) {
      const closed = await ModalBacktracker.backtrack(page, this.config.settleMs);
      if (!closed) this.findings.push({ kind: 'stuck-overlay', state: this.current.state, action: this.current.action, detail: 'an overlay could not be dismissed with Escape, a Close/Cancel control, or the backdrop' });
    }
    let now = await this.snapshot(page);
    if (sameState(now, reference)) return true;

    for (const route of this.restoreRoutes(node)) {
      this.current = { state: node.hash, action: `restore(${route.label})` };
      this.log(`  restoring ${node.hash} by ${route.label}`);
      await gotoThroughHostNetworkChanges(page, route.url).catch(() => {});
      await this.settle(page);
      let replayed = true;
      for (const spec of route.steps) {
        this.current = { state: node.hash, action: `restore: replay(${describeSpec(spec)})` };
        if (!(await this.clickSpec(page, spec))) { replayed = false; break; }
        await this.settle(page);
      }
      if (!replayed) continue;
      this.current = { state: node.hash };
      now = await this.snapshot(page);
      if (onSamePage(now, reference)) {
        if (!sameState(now, reference)) {
          // The page is the right one and its content moved: a live list, a changed row. Worth
          // recording, and no reason at all to stop exploring this state.
          this.findings.push({ kind: 'state-drift', state: node.hash, action: this.current.action, detail: `state ${node.hash} (${node.pathname}) was restored by ${route.label}, and its content changed since the first visit: ${diffStates(reference, now)}` });
        }
        return true;
      }
    }
    this.log(`  restore of ${node.hash} failed: ${diffStates(reference, now)}`);
    return false;
  }

  /** Where to go back to, cheapest first: the address this state was reached under plus the
   *  clicks made since, then the whole path from the root. */
  private restoreRoutes(node: StateNode): Array<{ label: string; url: string; steps: LocatorSpec[] }> {
    const routes: Array<{ label: string; url: string; steps: LocatorSpec[] }> = [];
    if (node.anchorUrl) {
      routes.push({ label: `its own address${node.suffix.length ? ` + ${node.suffix.length} click(s)` : ''}`, url: node.anchorUrl, steps: node.suffix });
    }
    if (!node.anchorUrl || node.path.length !== node.suffix.length || node.anchorUrl !== this.rootUrl) {
      routes.push({ label: `replaying ${node.path.length} action(s) from the root`, url: this.rootUrl, steps: node.path });
    }
    return routes;
  }

  private async act(page: Page, a: AffordanceDescriptor): Promise<boolean> {
    return this.clickSpec(page, a.locator);
  }

  private async clickSpec(page: Page, spec: LocatorSpec): Promise<boolean> {
    return clickSpec(page, spec, this.config.actionTimeoutMs);
  }

  // -- observation ----------------------------------------------------------

  private async settle(page: Page): Promise<void> {
    await page.waitForLoadState('domcontentloaded', { timeout: 10_000 }).catch(() => {});
    await page.evaluate(() => (document as unknown as { fonts?: { ready: Promise<unknown> } }).fonts?.ready).catch(() => {});
    await page.waitForTimeout(this.config.settleMs);
  }

  /**
   * Fingerprint the current UI. Async content (lists fetched after load, SSE-driven panels)
   * changes the affordance set for a while, so the scan is repeated until two consecutive
   * scans agree (bounded by `stabilityAttempts`).
   */
  private async snapshot(page: Page): Promise<Snapshot> {
    let previous: Snapshot | undefined;
    for (let attempt = 0; attempt < STABILITY_ATTEMPTS; attempt++) {
      const current = await this.scanOnce(page);
      if (previous && previous.hash === current.hash) return current;
      previous = current;
      await page.waitForTimeout(this.config.settleMs);
    }
    return previous!;
  }

  /**
   * Remember which pathnames each control was seen on, for `shellCandidates()`.
   *
   * Only controls the scan did NOT already call shell are tracked: a project whose chrome sits
   * outside `header`/`nav`/`aside`/`footer` has a shell the landmark rule cannot see, and the
   * evidence for it is that the same control appears on every page of the crawl.
   */
  private noteWhereSeen(pathname: string, affordances: AffordanceDescriptor[]): void {
    this.pathnamesSeen.add(pathname);
    for (const a of affordances) {
      if (a.shell || a.role === 'link') continue;
      const key = `${a.role}|${stableName(a.name)}`;
      const entry = this.seenOn.get(key) ?? { selector: a.selector, paths: new Set<string>() };
      entry.paths.add(pathname);
      this.seenOn.set(key, entry);
    }
  }

  /**
   * Controls that appeared on every pathname this crawl visited: chrome the landmark rule did not
   * recognise. Each one costs an action per page and, if it remembers what was done to it, moves
   * the ground under every later restore. Naming them as shell is a one-line change the report
   * can suggest but never make: what is chrome is the project's call.
   */
  shellCandidates(): Array<{ control: string; selector: string }> {
    if (this.pathnamesSeen.size < 2) return [];
    const out: Array<{ control: string; selector: string }> = [];
    for (const [key, entry] of this.seenOn) {
      if (entry.paths.size === this.pathnamesSeen.size) {
        out.push({ control: key.replace('|', ': '), selector: entry.selector });
      }
    }
    return out.sort((a, b) => a.control.localeCompare(b.control));
  }

  private async scanOnce(page: Page): Promise<Snapshot> {
    const url = page.url();
    let pathname = url;
    try {
      pathname = new URL(url).pathname;
    } catch {
      /* keep raw */
    }
    const overlayOpen = await ModalBacktracker.isOverlayOpen(page);
    const affordances = await this.scanAffordances(page);
    if (!overlayOpen) this.noteWhereSeen(pathname, affordances);
    // The state's identity is its CONTENT. A shell control belongs to every page, and a crawl
    // that presses a collapse toggle whose position the application persists then finds a
    // different shell on every later visit — so every restore "failed" and every branch was
    // dropped. Measured on an ops console: 24 of 200 actions used, the rest abandoned.
    const signatures = affordances
      .filter((a) => !a.shell)
      .map((a) => `[${a.role}] ${stableName(a.name)} (exp:${a.state.expanded ? 1 : 0}|sel:${a.state.selected ? 1 : 0}|chk:${a.state.checked ? 1 : 0})`)
      .sort();
    const hash = crypto.createHash('sha256').update(`${pathname}|overlay:${overlayOpen}|${signatures.join(';')}`).digest('hex').slice(0, 8);
    return { hash, url, pathname, overlayOpen, affordances, signatures };
  }

  /** Runs in the browser. Scoped to the top-most VISIBLE dialog when one is open. */
  async scanAffordances(page: Page): Promise<AffordanceDescriptor[]> {
    const declared = {
      shellSelectors: this.config.shellSelectors ?? [],
      contentSelectors: this.config.contentSelectors ?? [],
    };
    const raw = await page.evaluate(({ shellSelectors, contentSelectors }) => {
      // tsx/esbuild wrap named inner functions in a `__name` helper that only exists in Node;
      // the callback is serialised into the browser, so provide a no-op there.
      (globalThis as unknown as { __name?: unknown }).__name ??= (fn: unknown) => fn;

      const DESTRUCTIVE = /(\bdelete\b|\bremove\b|\bdestroy\b|\bpurge\b|\bdrop\b|\breset\b|\bclear[\s_-]?all\b|\bwipe\b|\blog[\s_-]?out\b|\bsign[\s_-]?out\b|\bterminate\b|\bdisconnect\b|\bdiscard\b|\brevoke\b|\bunsubscribe\b|\bdeactivate\b|\barchive\b|\bpay\b|\bcheckout\b|\bsubmit\b|\bsend\b|\bpublish\b)/i;
      const DANGER_CLASS = /\b(bg|text|border|ring)-(red|rose|danger|destructive|error)\b|\bdestructive\b|\bdanger\b/i;

      const isInsideClosedDetails = (el: HTMLElement): boolean => {
        const details = el.closest('details');
        if (!details) return false;
        if ((details as HTMLDetailsElement).open) return false;
        return !el.closest('summary');
      };

      const isAriaHiddenElement = (el: HTMLElement): boolean => {
        return el.getAttribute('aria-hidden') === 'true' || el.closest('[aria-hidden="true"]') !== null || el.getAttribute('data-state') === 'closed';
      };

      const visible = (el: HTMLElement): boolean => {
        if (!el.isConnected) return false;
        if (isInsideClosedDetails(el)) return false;
        if (isAriaHiddenElement(el)) return false;
        // checkVisibility() also sees content-visibility:hidden ancestors (closed <details>, hidden tab panels)
        const cv = (el as HTMLElement & { checkVisibility?: (o: Record<string, boolean>) => boolean }).checkVisibility;
        if (typeof cv === 'function' && !cv.call(el, { contentVisibilityAuto: true, visibilityProperty: true, opacityProperty: true })) return false;
        const style = window.getComputedStyle(el);
        if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') return false;
        const rect = el.getBoundingClientRect();
        return rect.width > 0 && rect.height > 0;
      };

      const accessibleName = (el: HTMLElement): string => {
        const aria = el.getAttribute('aria-label');
        if (aria && aria.trim()) return aria.trim();
        const labelledBy = el.getAttribute('aria-labelledby');
        if (labelledBy) {
          const txt = labelledBy
            .split(/\s+/)
            .map((id) => document.getElementById(id)?.innerText?.trim() ?? '')
            .filter(Boolean)
            .join(' ');
          if (txt) return txt;
        }
        const title = el.getAttribute('title');
        if (title && title.trim()) return title.trim();
        const text = (el.innerText || el.textContent || '').trim().replace(/\s+/g, ' ');
        if (text) return text.slice(0, 80);
        const img = el.querySelector('img[alt], svg[aria-label], svg title');
        if (img) return (img.getAttribute('alt') || img.getAttribute('aria-label') || img.textContent || '').trim().slice(0, 80);
        return '';
      };

      const cssPath = (el: Element): string => {
        const parts: string[] = [];
        let cur: Element | null = el;
        while (cur && cur !== document.body && parts.length < 5) {
          const tag = cur.tagName.toLowerCase();
          const parent: Element | null = cur.parentElement;
          if (!parent) break;
          const same = Array.from(parent.children).filter((c) => c.tagName === cur!.tagName);
          parts.unshift(same.length > 1 ? `${tag}:nth-of-type(${same.indexOf(cur) + 1})` : tag);
          cur = parent;
        }
        return parts.join(' > ');
      };

      const roleOf = (el: HTMLElement): string | null => {
        const tag = el.tagName.toLowerCase();
        const aria = el.getAttribute('role');
        if (aria === 'tab') return 'tab';
        if (aria === 'menuitem' || aria === 'menuitemcheckbox' || aria === 'menuitemradio') return 'menuitem';
        if (aria === 'switch') return 'switch';
        if (aria === 'checkbox' || (tag === 'input' && (el as HTMLInputElement).type === 'checkbox')) return 'checkbox';
        if (aria === 'combobox') return 'combobox';
        if (tag === 'select') return null; // native dropdowns render outside the DOM
        if (tag === 'summary' || el.hasAttribute('aria-expanded')) return 'disclosure';
        if (tag === 'a' || aria === 'link') return 'link';
        if (tag === 'button' || aria === 'button' || (tag === 'input' && ['button', 'submit'].includes((el as HTMLInputElement).type))) return 'button';
        return null;
      };

      const ariaRoleFor = (role: string, el: HTMLElement): string => {
        if (role === 'disclosure') return el.tagName.toLowerCase() === 'summary' ? '' : el.getAttribute('role') || 'button';
        return role;
      };

      const overlays = Array.from(
        document.querySelectorAll<HTMLElement>(
          '[role="dialog"]:not([aria-hidden="true"]), [role="alertdialog"]:not([aria-hidden="true"]), dialog[open], [aria-modal="true"]:not([aria-hidden="true"])'
        ),
      ).filter((el) => visible(el) && !isAriaHiddenElement(el));
      const root: HTMLElement = overlays.length ? overlays[overlays.length - 1] : document.body;

      const candidates = root.querySelectorAll<HTMLElement>(
        'button, [role="button"], [role="tab"], a[href], [role="link"], summary, [aria-expanded], [role="combobox"], [role="menuitem"], [role="menuitemcheckbox"], [role="menuitemradio"], [role="switch"], [role="checkbox"], input[type="checkbox"], input[type="button"], input[type="submit"]',
      );

      const seen = new Set<string>();
      const out: Array<Omit<AffordanceDescriptor, 'safety' | 'reason'> & { className: string }> = [];
      candidates.forEach((el) => {
        if (!visible(el)) return;
        if (el.hasAttribute('disabled') || el.getAttribute('aria-disabled') === 'true') return;
        const role = roleOf(el);
        if (!role) return;
        const name = accessibleName(el);
        if (!name) return;

        let locator: LocatorSpec;
        let selector: string;
        const testid = el.getAttribute('data-testid');
        const ariaLabel = el.getAttribute('aria-label');
        const ariaRole = ariaRoleFor(role, el);
        if (testid) {
          locator = { strategy: 'testid', value: testid };
          selector = `[data-testid="${testid}"]`;
        } else if (ariaLabel && ariaLabel.trim()) {
          locator = { strategy: 'aria-label', value: ariaLabel.trim() };
          selector = `[aria-label="${ariaLabel.trim()}"]`;
        } else if (el.id && !/^:|^radix-|^headlessui-|^mui-|^react-aria/.test(el.id)) {
          locator = { strategy: 'id', value: el.id };
          selector = `#${el.id}`;
        } else if (ariaRole) {
          locator = { strategy: 'role', value: ariaRole, name };
          selector = `role=${ariaRole}[name="${name}"]`;
        } else {
          const p = cssPath(el);
          locator = { strategy: 'css', value: p, nth: 0 };
          selector = p;
        }
        const key = `${role}|${name}|${selector}`;
        if (seen.has(key)) return;
        seen.add(key);

        let href: string | undefined;
        if (role === 'link') {
          const raw = el.getAttribute('href') || '';
          try {
            href = new URL(raw, document.baseURI).href;
          } catch {
            href = raw;
          }
        }

        // Is this control part of the application shell? Inside an overlay nothing is: the scan
        // is already scoped to the dialog, and a dialog's own controls are its content.
        const inShell = overlays.length === 0 && (
          el.closest('header, nav, aside, footer, [role="banner"], [role="navigation"], '
            + '[role="complementary"], [role="contentinfo"]') !== null
          || (shellSelectors.length > 0 && el.closest(shellSelectors.join(',')) !== null));
        const inContent = contentSelectors.length > 0
          && el.closest(contentSelectors.join(',')) !== null;

        out.push({
          role: role as AffordanceRole,
          name,
          selector,
          locator,
          href,
          shell: inShell && !inContent,
          className: typeof el.className === 'string' ? el.className : '',
          state: {
            expanded: el.getAttribute('aria-expanded') === 'true' || (el.tagName.toLowerCase() === 'summary' && (el.parentElement as HTMLDetailsElement | null)?.open === true),
            selected: el.getAttribute('aria-selected') === 'true' || el.getAttribute('aria-current') !== null,
            checked: el.getAttribute('aria-checked') === 'true' || (el as HTMLInputElement).checked === true,
          },
        });
      });
      return out.map((a) => ({ ...a, destructiveName: DESTRUCTIVE.test(a.name), dangerClass: DANGER_CLASS.test(a.className) }));
    }, declared);

    const currentPath = safePathname(page.url());
    return raw.map((a) => {
      const { className: _c, destructiveName, dangerClass, ...rest } = a as typeof a & { destructiveName: boolean; dangerClass: boolean };
      void _c;
      let safety: Safety = 'SAFE';
      let reason: string | undefined;
      if (destructiveName) {
        safety = 'INSPECT_ONLY';
        reason = 'name suggests a destructive or irreversible action';
      } else if (dangerClass) {
        safety = 'INSPECT_ONLY';
        reason = 'styled as a danger/destructive control';
      }
      if (rest.role === 'link' && rest.href) {
        const h = rest.href;
        if (/^(mailto:|tel:|javascript:|blob:|data:)/i.test(h)) {
          safety = 'INSPECT_ONLY';
          reason = 'non-navigational link scheme';
        } else if (!this.isAllowedOrigin(h)) {
          safety = 'INSPECT_ONLY';
          reason = 'leaves the allowed origin';
        } else if (safePathname(h) === currentPath && h.includes('#')) {
          safety = 'INSPECT_ONLY';
          reason = 'same-page anchor';
        }
      }
      return { ...rest, safety, reason } as AffordanceDescriptor;
    });
  }

  private async captureProof(page: Page, hash: string): Promise<string> {
    const dir = path.resolve(this.config.screenshotDir);
    fs.mkdirSync(dir, { recursive: true });
    const file = path.join(dir, `${hash}.png`);
    try {
      await takeScreenshot(page, { path: file, fullPage: false });
      return file;
    } catch (err) {
      this.findings.push({ kind: 'coverage-gap', state: hash, detail: `no picture of state ${hash}: ${String(err)}`.slice(0, 400) });
      return '';
    }
  }

  private attachSignalListeners(page: Page): void {
    page.on('console', (msg) => {
      if (msg.type() === 'error') this.push('console-error', msg.text());
    });
    page.on('pageerror', (err) => this.push('page-error', String(err?.message ?? err)));
    page.on('response', (res) => {
      if (res.status() >= 400) this.push('http-error', `${res.status()} ${res.request().method()} ${res.url()}`);
    });
    page.on('requestfailed', (req) => {
      const why = req.failure()?.errorText ?? 'unknown';
      if (why === 'net::ERR_ABORTED' || why === 'net::ERR_BLOCKED_BY_CLIENT' || why === HOST_NETWORK_CHANGED) return;
      this.push('request-failed', `${req.method()} ${req.url()} — ${why}`);
    });
  }

  private push(kind: FindingKind, detail: string): void {
    this.findings.push({ kind, state: this.current.state, action: this.current.action, detail: detail.slice(0, 400) });
  }

  private addEdge(e: StateEdge): void {
    if (!this.edges.some((x) => x.from === e.from && x.to === e.to && x.action === e.action)) this.edges.push(e);
  }

  private log(msg: string): void {
    if (this.config.verbose) console.log(`[explore] ${msg}`);
  }
}

// ---------------------------------------------------------------------------
// Locator specs — shared with tools that replay a recorded path (critique capture)
// ---------------------------------------------------------------------------

export function resolveLocator(page: Page, spec: LocatorSpec): Locator {
  const root = spec.frame ? page.frameLocator(spec.frame) : page;
  switch (spec.strategy) {
    case 'testid':
      return root.getByTestId(spec.value).first();
    case 'aria-label':
      return root.locator(`[aria-label="${cssEscape(spec.value)}"]`).first();
    case 'id':
      return root.locator(`[id="${cssEscape(spec.value)}"]`).first();
    case 'role':
      return root.getByRole(spec.value as Parameters<Page['getByRole']>[0], { name: spec.name, exact: true }).first();
    case 'css':
    default:
      return root.locator(spec.value).nth(spec.nth ?? 0);
  }
}

/** Click one recorded affordance. False when it is not visible or the click fails. */
export async function clickSpec(page: Page, spec: LocatorSpec, timeoutMs = 2_500): Promise<boolean> {
  const loc = resolveLocator(page, spec);
  try {
    if (!(await loc.isVisible().catch(() => false))) return false;
    await loc.click({ timeout: timeoutMs });
    if (spec.strategy === 'role' && spec.value === 'tab') {
      await page.waitForFunction(
        () => document.querySelector('[role="tab"][aria-selected="true"]') !== null,
        { timeout: 1_000 }
      ).catch(() => {});
    }
    return true;
  } catch {
    return false;
  }
}

/** Replay a node's recorded path from the current page. Returns the index of the first step that failed, or -1. */
export async function replayPath(page: Page, path: LocatorSpec[], settleMs = 350, timeoutMs = 2_500): Promise<number> {
  for (let i = 0; i < path.length; i++) {
    if (!(await clickSpec(page, path[i], timeoutMs))) return i;
    await page.waitForLoadState('domcontentloaded', { timeout: 10_000 }).catch(() => {});
    await page.waitForTimeout(settleMs);
  }
  return -1;
}

/** Printable form of a locator spec. */
export function describeSpec(spec: LocatorSpec): string {
  return spec.strategy === 'role' ? `${spec.value} "${spec.name}"` : `${spec.strategy}=${spec.value}`;
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

function stripUndefined<T extends object>(o: T): T {
  return Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined)) as T;
}

function safePathname(url: string): string {
  try {
    return new URL(url).pathname;
  } catch {
    return url;
  }
}

function cssEscape(v: string): string {
  return v.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

function mermaidLabel(s: string): string {
  return s.replace(/"/g, '#quot;').replace(/[\r\n]+/g, ' ').replace(/[<>]/g, (c) => (c === '<' ? '#lt;' : '#gt;')).slice(0, 120);
}

function cell(s: string): string {
  return s.replace(/\|/g, '\\|').replace(/[\r\n]+/g, ' ').slice(0, 200);
}

/**
 * Label text with volatile parts masked so a state's identity does not drift while the crawl runs:
 * digits (counters, sizes, ids) and relative-time phrases ("just now", "3 min ago", "yesterday").
 */
export function stableName(name: string): string {
  return name
    // A badge that appears, changes or goes away renames the control it sits on. "Open
    // notifications", "Open notifications, 3 unread" and "Open notifications (new)" are one name.
    .replace(/[,(\[]\s*(\d+|new|unread|updated)\b[^)\]]*[)\]]?\s*$/gi, '')
    .replace(/\b(just now|now|today|yesterday|tomorrow)\b/gi, '<t>')
    .replace(/\b\d+\s*(s|sec|secs|second|seconds|m|min|mins|minute|minutes|h|hr|hrs|hour|hours|d|day|days|w|wk|week|weeks|mo|month|months|y|yr|year|years)\b(\s*ago)?/gi, '<t>')
    .replace(/\d+/g, '#')
    .replace(/\s+/g, ' ')
    .trim();
}

/**
 * Where to come back to. When this state's address differs from the one its parent answered at,
 * the click navigated: the state is its own anchor and nothing needs repeating. Otherwise it sits
 * on the parent's address, behind the parent's clicks plus the one just made.
 */
export function anchorFor(
  url: string,
  reachedFrom: { anchorUrl: string; suffix: LocatorSpec[] } | undefined,
  rootUrl: string,
  pathHere: LocatorSpec[],
): { anchorUrl: string; suffix: LocatorSpec[] } {
  if (!reachedFrom) return { anchorUrl: url || rootUrl, suffix: [] };
  if (url && url !== reachedFrom.anchorUrl && safePathname(url) !== safePathname(reachedFrom.anchorUrl)) {
    return { anchorUrl: url, suffix: [] };
  }
  return { anchorUrl: reachedFrom.anchorUrl || rootUrl, suffix: reachedFrom.suffix ?? pathHere };
}

/** The same page in the same overlay condition. This is what "we got back" means: a state is a
 *  place, and its content is free to have moved on since. */
export function onSamePage(a: Snapshot, b: Snapshot): boolean {
  return a.pathname === b.pathname && a.overlayOpen === b.overlayOpen;
}

/** Same fingerprint, or same route/overlay with identical (stabilised) affordance signatures. */
function sameState(a: Snapshot, b: Snapshot): boolean {
  if (a.hash === b.hash) return true;
  if (a.pathname !== b.pathname || a.overlayOpen !== b.overlayOpen) return false;
  return a.signatures.slice().sort().join(';') === b.signatures.slice().sort().join(';');
}

/** Human-readable diff of two snapshots, for verbose logs. */
function diffStates(expected: Snapshot, actual: Snapshot): string {
  const e = new Set(expected.signatures);
  const a = new Set(actual.signatures);
  const missing = [...e].filter((x) => !a.has(x));
  const extra = [...a].filter((x) => !e.has(x));
  return `pathname ${expected.pathname}→${actual.pathname} overlay ${expected.overlayOpen}→${actual.overlayOpen} missing=${JSON.stringify(missing)} extra=${JSON.stringify(extra)}`;
}
