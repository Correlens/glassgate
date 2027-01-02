// convient-vendored: cv-qa/references/autonomous-qa/capture.ts @ 0.4.9 digest=0d406b1d35d0a0d5d4338ea9f765394f854f3c2465e53b0849d71824883ab7ab
/**
 * Evidence capture for cv-ui-critique / cv-qa loop, driven by the explorer's state graph.
 *
 * For each (engine × viewport × colour scheme × state) it reloads the app, replays the
 * state's recorded path, takes a viewport screenshot and records FACTS (observations,
 * no judgment): horizontal overflow, font arrival, focus visibility along the tab
 * order, small tap targets, token contrast ratios, unlabeled controls, running
 * animations, Escape behaviour on overlays, console/page/http errors, and whether sibling rows
 * share column edges (number, icon and label of each row of a repeated structure, measured from the
 * row's inline-start edge in the container's rendered direction).
 *
 *   convient qa explore --capture --graph qa/state-graph.json --base-url http://127.0.0.1:3000 \
 *       --out-dir qa/artifacts/critique-2026-09-02 [--engines chromium,firefox] [--viewports 1280x800,390x844] \
 *       [--color-schemes light,dark] [--states h1,h2 | --root-only] [--pairs ink/ground,ink-muted/surface] [--fonts "Inter,JetBrains Mono"]
 *       [--mutations mock|abort|allow] [--allow-mutation <regex>]   (same policy as explore.ts — replaying a path must not mutate)
 *       [--no-axe]   skip the axe-core scan (runs when @axe-core/playwright is installed: `npm i -D @axe-core/playwright`)
 *       [--locale <tag>]     the browser context renders this locale (navigator.language, Accept-Language)
 *       [--dir ltr|rtl]      the direction the page must render; asserted, never written onto the page:
 *                            a scene that renders another direction is an error and the run exits 1
 *       [--full-page]        a full-page shot per scene (<id>.full.png) beside the viewport shot
 *       [--persona <name>]   the persona this capture stands for, recorded in the facts
 *       [--storage-state <file>]  open every scene with this Playwright storage state; the locator
 *                            fills it from the persona's saved login (`--reuse-login`), never print it
 *       [--login-link-env <NAME>]  sign every scene in by opening the one-time link this environment
 *                            variable holds, for an app that signs in by link and keeps no login:
 *                            `convient ui qa --export-link LINK -- convient qa explore --capture
 *                            --root-only --login-link-env LINK ...`. Without --base-url the scenes
 *                            start where the link lands. The link reaches no fact and no message.
 *
 * Output: <out-dir>/<engine>-<width>-<scheme>[-<locale>][-<dir>]-<state>.png (+ .full.png), facts.json, facts.md
 */

import { chromium, firefox, webkit, type Browser, type BrowserType, type Page } from '@playwright/test';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { replayPath, describeSpec, takeScreenshot, MutationBlocker, type StateNode } from './exploration_runner';

interface Args {
  graph?: string;
  baseUrl: string;
  outDir: string;
  engines: string[];
  viewports: Array<{ width: number; height: number }>;
  schemes: Array<'light' | 'dark'>;
  states?: string[];
  rootOnly: boolean;
  pairs: Array<[string, string]>;
  fonts: string[];
  settleMs: number;
  label: string;
  mutations: 'mock' | 'abort' | 'allow';
  allowMutations: string[];
  axe: boolean;
  locale?: string;
  dir?: 'ltr' | 'rtl';
  fullPage: boolean;
  persona: string;
  storageState?: string;
  loginLinkEnv?: string;
}

/** A row's number, icon or label whose inline-start edge sits further than this from its siblings'. */
export const COLUMN_EDGE_TOLERANCE_PX = 1;
/** A container needs at least this many rows of one kind to be a repeated structure. */
export const REPEAT_MIN_ROWS = 3;
/** Repeated structures measured per scene before the scan stops and says it was truncated. */
export const MAX_REPEAT_GROUPS = 200;
/** Column-edge findings kept per scene; the total is still counted. */
export const MAX_EDGE_FINDINGS = 20;
/** A BCP 47 tag of letters, digits and hyphens: it reaches the browser as one launch value. */
const LOCALE_TAG = /^[A-Za-z]{2,3}(-[A-Za-z0-9]{1,8})*$/;

function parse(argv: string[]): Args {
  const a: Args = {
    baseUrl: process.env.BASE_URL ?? '',
    outDir: 'qa/artifacts/critique',
    engines: ['chromium'],
    viewports: [{ width: 1280, height: 800 }, { width: 390, height: 844 }],
    schemes: ['light'],
    rootOnly: false,
    pairs: [],
    fonts: [],
    settleMs: 400,
    label: '',
    mutations: 'mock',
    allowMutations: [],
    axe: true,
    fullPage: false,
    persona: '',
  };
  const val = (i: number) => {
    const v = argv[i + 1];
    if (v === undefined) throw new Error(`${argv[i]} needs a value`);
    return v;
  };
  for (let i = 0; i < argv.length; i++) {
    switch (argv[i]) {
      case '--graph': a.graph = val(i); i++; break;
      case '--base-url': a.baseUrl = val(i); i++; break;
      case '--out-dir': a.outDir = val(i); i++; break;
      case '--engines': a.engines = val(i).split(','); i++; break;
      case '--viewports': a.viewports = val(i).split(',').map((v) => { const [w, h] = v.split('x').map(Number); return { width: w, height: h }; }); i++; break;
      case '--color-schemes': a.schemes = val(i).split(',') as Array<'light' | 'dark'>; i++; break;
      case '--states': a.states = val(i).split(','); i++; break;
      case '--root-only': a.rootOnly = true; break;
      case '--pairs': a.pairs = val(i).split(',').map((p) => p.split('/') as [string, string]); i++; break;
      case '--fonts': a.fonts = val(i).split(',').map((s) => s.trim()); i++; break;
      case '--settle': a.settleMs = Number(val(i)); i++; break;
      case '--label': a.label = val(i); i++; break;
      case '--mutations': a.mutations = val(i) as Args['mutations']; i++; break;
      case '--allow-mutation': a.allowMutations.push(val(i)); i++; break;
      case '--no-axe': a.axe = false; break;
      case '--locale': a.locale = val(i); i++; break;
      case '--dir': a.dir = val(i) as Args['dir']; i++; break;
      case '--full-page': a.fullPage = true; break;
      case '--persona': a.persona = val(i); i++; break;
      case '--storage-state': a.storageState = val(i); i++; break;
      case '--login-link-env': a.loginLinkEnv = val(i); i++; break;
      case '-h': case '--help': console.log(fs.readFileSync(__filename, 'utf-8').split('*/')[0]); process.exit(0);
      default: throw new Error(`unknown argument ${argv[i]}`);
    }
  }
  if (a.loginLinkEnv !== undefined) {
    const link = process.env[a.loginLinkEnv] ?? '';
    if (!/^https?:\/\//.test(link)) throw new Error(`--login-link-env: ${a.loginLinkEnv} holds no http(s) link`);
    if (a.storageState !== undefined) throw new Error('--login-link-env and --storage-state are two logins; pass one');
    if (a.baseUrl && new URL(a.baseUrl).origin !== new URL(link).origin) throw new Error('--login-link-env: the link signs in to another origin than --base-url');
  }
  if (!a.baseUrl && a.loginLinkEnv === undefined) throw new Error('--base-url (or BASE_URL) is required');
  if (!a.graph && !a.rootOnly) throw new Error('--graph <state-graph.json> or --root-only is required');
  if (a.locale !== undefined && !LOCALE_TAG.test(a.locale)) throw new Error(`--locale needs a language tag such as en or ar-EG, got ${JSON.stringify(a.locale)}`);
  if (a.dir !== undefined && a.dir !== 'ltr' && a.dir !== 'rtl') throw new Error(`--dir is ltr or rtl, got ${JSON.stringify(a.dir)}`);
  if (a.storageState !== undefined && !fs.existsSync(a.storageState)) throw new Error('--storage-state names no readable file');
  return a;
}

export interface SceneFacts {
  id: string;
  engine: string;
  viewport: string;
  scheme: string;
  state: string;
  pathname: string;
  path: string[];
  replayFailedAt: number;
  screenshot: string;
  hscroll: { scrollWidth: number; innerWidth: number; offenders: string[] };
  /** Per requested face: 'arrived' (declared and loaded), 'pending' (declared, not loaded on this scene), 'not-declared' (no @font-face for it — fonts.check() would still say true). */
  fonts: { loaded: Array<[string, string]>; checks: Record<string, 'arrived' | 'pending' | 'not-declared'> };
  bodyFontPx: number;
  tinyText: string[];
  smallTargets: string[];
  unlabeled: { buttons: string[]; inputs: string[] };
  headings: string[];
  landmarks: Record<string, number>;
  runningAnimations: number;
  reducedMotionAnimations: number | null;
  focusTrail: Array<{ el: string; visibleRing: boolean }> | null;
  overlay: { open: boolean; escapeCloses: boolean | null };
  contrast: Array<{ pair: string; fg: string; bg: string; ratio: number }>;
  /** axe-core scan when @axe-core/playwright is installed in the project; `skipped` says why otherwise. */
  a11y: { violations: Array<{ id: string; impact: string; help: string; nodes: number; sample: string }>; passes: number; skipped?: string };
  errors: string[];
  /** Requested direction (null when not asserted) and the direction the document rendered. */
  dir: { requested: 'ltr' | 'rtl' | null; rendered: 'ltr' | 'rtl' | null };
  /** `<id>.full.png` when --full-page was given, else empty. */
  fullPageScreenshot: string;
  columnEdges: ColumnEdges;
}

export interface ColumnEdgeFinding {
  container: string;
  row: string;
  role: 'number' | 'icon' | 'label';
  kind: 'offset' | 'absent';
  /** Set on an absent number whose row's text starts with a numeral: the number is printed inline. */
  inline?: boolean;
  dir: 'ltr' | 'rtl';
  expectedPx: number;
  actualPx: number | null;
  deltaPx: number | null;
}

/** Sibling column edges. `measured: false` with `skipped` when the evaluation failed; `groups: 0` never reads as aligned. */
export interface ColumnEdges {
  measured: boolean;
  skipped?: string;
  dir: 'ltr' | 'rtl' | null;
  groups: number;
  truncated: boolean;
  total: number;
  findings: ColumnEdgeFinding[];
}

const ENGINES: Record<string, BrowserType> = { chromium, firefox, webkit };

export function sceneId(engine: string, width: number, scheme: string, args: Pick<Args, 'locale' | 'dir'>, state: string): string {
  return [engine, String(width), scheme, ...(args.locale ? [args.locale] : []), ...(args.dir ? [args.dir] : []), state].join('-');
}

async function main(): Promise<number> {
  const args = parse(process.argv.slice(2));
  const selection = args.rootOnly ? 'root-only' : args.states ? 'states' : 'graph';
  fs.mkdirSync(args.outDir, { recursive: true });

  let nodes: StateNode[] = [];
  if (args.rootOnly) {
    // The root answers at its own address and needs no click repeated to get back to it.
    nodes = [{ hash: 'root', url: args.baseUrl, pathname: '/', overlayOpen: false, depth: 0, path: [], anchorUrl: args.baseUrl, suffix: [], screenshotPath: '', affordances: [], forms: [], timestamp: '' }];
  } else {
    const graph = JSON.parse(fs.readFileSync(args.graph!, 'utf-8')) as { nodes: StateNode[] };
    nodes = graph.nodes;
    if (args.states) nodes = nodes.filter((n) => args.states!.includes(n.hash));
  }
  const all: SceneFacts[] = [];
  // One live browser at a time: holding one instance per engine for the whole matrix caps the
  // machine's browser ceiling at N engines and has frozen shared hosts.
  for (const engine of args.engines) {
    const type = ENGINES[engine];
    if (!type) throw new Error(`unknown engine ${engine}`);
    const browser: Browser = await type.launch();
    try {
      for (const vp of args.viewports) {
        for (const scheme of args.schemes) {
          for (const node of nodes) {
            const id = sceneId(engine, vp.width, scheme, args, node.hash);
            const facts = await scene(browser, args, engine, vp, scheme, node, id);
            all.push(facts);
            console.log(`${id}: ${facts.replayFailedAt >= 0 ? `REPLAY FAILED at step ${facts.replayFailedAt}` : 'ok'} hscroll=${facts.hscroll.scrollWidth > facts.hscroll.innerWidth} smallTargets=${facts.smallTargets.length} errors=${facts.errors.length}`);
          }
        }
      }
    } finally {
      await browser.close().catch(() => {});
    }
  }
  // The login is recorded as a mode only: the state's file, cookies and storage never reach the facts.
  fs.writeFileSync(path.join(args.outDir, 'facts.json'), JSON.stringify({
    label: args.label, baseUrl: args.baseUrl, capturedAt: new Date().toISOString(),
    persona: args.persona || null, locale: args.locale ?? null, dirRequested: args.dir ?? null,
    fullPage: args.fullPage, selection, login: args.storageState ? 'saved-state' : args.loginLinkEnv ? 'link' : 'none', scenes: all,
  }, null, 2));
  fs.writeFileSync(path.join(args.outDir, 'facts.md'), factsMarkdown(all, args, selection));
  console.log(`\n${all.length} scenes → ${args.outDir}/facts.md`);
  const mismatched = all.filter((f) => f.dir.requested && f.dir.rendered !== f.dir.requested);
  if (mismatched.length) {
    console.error(`direction mismatch in ${mismatched.length} scene(s): requested ${args.dir}, rendered ${[...new Set(mismatched.map((f) => f.dir.rendered))].join('/')}`);
    return 1;
  }
  return 0;
}

/** Open the login link and return where it landed, without its query. A failure names no link. */
async function signInByLink(page: Page, name: string): Promise<string> {
  const response = await page.goto(process.env[name] as string, { waitUntil: 'domcontentloaded' }).catch(() => null);
  if (!response || !response.ok()) throw new Error(`the login link in ${name} did not sign in (${response ? `http ${response.status()}` : 'no answer'})`);
  const landed = new URL(page.url());
  return landed.origin + landed.pathname;
}

async function scene(browser: Browser, args: Args, engine: string, vp: { width: number; height: number }, scheme: 'light' | 'dark', node: StateNode, id: string): Promise<SceneFacts> {
  const context = await browser.newContext({
    viewport: vp, colorScheme: scheme, deviceScaleFactor: 1,
    ...(args.locale ? { locale: args.locale } : {}),
    ...(args.storageState ? { storageState: args.storageState } : {}),
  });
  const page = await context.newPage();
  const errors: string[] = [];
  // Signed in before any listener is attached: a failed request is recorded with its URL.
  const landed = args.loginLinkEnv ? await signInByLink(page, args.loginLinkEnv) : '';
  // Replaying a recorded path clicks real controls ("New case", "Save"): keep the explorer's mutation policy.
  await new MutationBlocker(args.mutations, () => ({ state: node.hash }), args.allowMutations).attach(page);
  page.on('console', (m) => { if (m.type() === 'error') errors.push(`console: ${m.text().slice(0, 200)}`); });
  page.on('pageerror', (e) => errors.push(`pageerror: ${String(e.message ?? e).slice(0, 200)}`));
  page.on('response', (r) => { if (r.status() >= 400) errors.push(`http ${r.status()} ${r.request().method()} ${r.url().slice(0, 160)}`); });

  const facts: SceneFacts = {
    id, engine, viewport: `${vp.width}x${vp.height}`, scheme, state: node.hash, pathname: node.pathname, path: node.path.map(describeSpec),
    replayFailedAt: -1, screenshot: `${id}.png`,
    hscroll: { scrollWidth: 0, innerWidth: vp.width, offenders: [] }, fonts: { loaded: [], checks: {} }, bodyFontPx: 0, tinyText: [], smallTargets: [],
    unlabeled: { buttons: [], inputs: [] }, headings: [], landmarks: {}, runningAnimations: 0, reducedMotionAnimations: null, focusTrail: null,
    overlay: { open: false, escapeCloses: null }, contrast: [], a11y: { violations: [], passes: 0 }, errors,
    dir: { requested: args.dir ?? null, rendered: null }, fullPageScreenshot: '',
    columnEdges: { measured: false, skipped: 'the scene did not render', dir: null, groups: 0, truncated: false, total: 0, findings: [] },
  };
  try {
    await page.goto(args.baseUrl || landed, { waitUntil: 'domcontentloaded' });
    await page.waitForTimeout(args.settleMs * 2);
    facts.replayFailedAt = await replayPath(page, node.path, args.settleMs);
    await page.evaluate(() => (document as unknown as { fonts?: { ready: Promise<unknown> } }).fonts?.ready).catch(() => {});
    await page.waitForTimeout(args.settleMs);
    await takeScreenshot(page, { path: path.join(args.outDir, facts.screenshot), fullPage: false });
    if (args.fullPage) {
      facts.fullPageScreenshot = `${id}.full.png`;
      await takeScreenshot(page, { path: path.join(args.outDir, facts.fullPageScreenshot), fullPage: true });
    }
    facts.dir.rendered = (await page.evaluate(() => getComputedStyle(document.documentElement).direction)) === 'rtl' ? 'rtl' : 'ltr';
    if (facts.dir.requested && facts.dir.rendered !== facts.dir.requested) {
      errors.push(`dir: requested ${facts.dir.requested}, rendered ${facts.dir.rendered}`);
    }
    facts.columnEdges = await page.evaluate(columnEdgesInPage, { tol: COLUMN_EDGE_TOLERANCE_PX, minRows: REPEAT_MIN_ROWS, maxGroups: MAX_REPEAT_GROUPS, maxFindings: MAX_EDGE_FINDINGS })
      .catch((e: Error) => ({ measured: false, skipped: `evaluation failed: ${e.message.split('\n')[0].slice(0, 120)}`, dir: null, groups: 0, truncated: false, total: 0, findings: [] } as ColumnEdges));

    const dom = await page.evaluate(
      ({ fonts, pairs }: { fonts: string[]; pairs: Array<[string, string]> }) => {
        (globalThis as unknown as { __name?: unknown }).__name ??= (fn: unknown) => fn;
        const vis = (el: Element) => {
          const h = el as HTMLElement;
          const cv = (h as HTMLElement & { checkVisibility?: (o: Record<string, boolean>) => boolean }).checkVisibility;
          if (typeof cv === 'function' && !cv.call(h, { contentVisibilityAuto: true, visibilityProperty: true, opacityProperty: true })) return false;
          const r = h.getBoundingClientRect();
          return r.width > 0 && r.height > 0;
        };
        const nameOf = (el: Element) => (el.getAttribute('aria-label') || (el as HTMLElement).innerText || el.getAttribute('title') || '').trim().replace(/\s+/g, ' ').slice(0, 50);
        const describe = (el: Element) => `${el.tagName.toLowerCase()}${el.id ? '#' + el.id : ''} "${nameOf(el)}"`;
        const iw = window.innerWidth;
        const offenders = Array.from(document.querySelectorAll<HTMLElement>('body *'))
          .filter((el) => vis(el) && el.getBoundingClientRect().right > iw + 1)
          .slice(0, 8)
          .map((el) => `${describe(el)} right=${Math.round(el.getBoundingClientRect().right)}`);
        const fontSet = (document as unknown as { fonts: Iterable<{ family: string; status: string }> & { check: (s: string) => boolean } }).fonts;
        const loaded = Array.from(fontSet).map((f) => [f.family.replace(/"/g, ''), f.status] as [string, string]);
        const checks: Record<string, 'arrived' | 'pending' | 'not-declared'> = {};
        for (const f of fonts) {
          const faces = loaded.filter(([fam]) => fam.toLowerCase() === f.toLowerCase());
          checks[f] = faces.length === 0 ? 'not-declared' : faces.some(([, st]) => st === 'loaded') && fontSet.check(`16px "${f}"`) ? 'arrived' : 'pending';
        }
        const bodyFontPx = parseFloat(getComputedStyle(document.body).fontSize);
        const textEls = Array.from(document.querySelectorAll<HTMLElement>('p, span, li, td, th, label, small, button, a, h1, h2, h3, h4, dt, dd, code'));
        const tinyText = textEls
          .filter((el) => vis(el) && el.innerText.trim().length > 2 && parseFloat(getComputedStyle(el).fontSize) < 12)
          .slice(0, 10)
          .map((el) => `${describe(el)} ${getComputedStyle(el).fontSize}`);
        const interactive = Array.from(document.querySelectorAll<HTMLElement>('button, a[href], [role="button"], [role="tab"], input:not([type="hidden"]), select, [role="switch"], [role="checkbox"], [role="menuitem"]')).filter(vis);
        const smallTargets = interactive
          .filter((el) => { const r = el.getBoundingClientRect(); const inline = el.tagName === 'A' && el.closest('p, li, td'); return !inline && (r.width < 44 || r.height < 44); })
          .slice(0, 20)
          .map((el) => { const r = el.getBoundingClientRect(); return `${describe(el)} ${Math.round(r.width)}x${Math.round(r.height)}`; });
        const buttons = interactive.filter((el) => (el.tagName === 'BUTTON' || el.getAttribute('role') === 'button') && !nameOf(el) && !el.getAttribute('aria-labelledby')).map(describe);
        const inputs = Array.from(document.querySelectorAll<HTMLInputElement>('input:not([type="hidden"]), textarea, select'))
          .filter(vis)
          .filter((el) => !el.getAttribute('aria-label') && !el.getAttribute('aria-labelledby') && !(el.id && document.querySelector(`label[for="${CSS.escape(el.id)}"]`)) && !el.closest('label'))
          .map((el) => `${el.tagName.toLowerCase()}${el.id ? '#' + el.id : ''} placeholder="${el.getAttribute('placeholder') ?? ''}"`);
        const headings = Array.from(document.querySelectorAll('h1, h2, h3')).filter(vis).map((h) => `${h.tagName.toLowerCase()}: ${(h as HTMLElement).innerText.trim().slice(0, 60)}`);
        const landmarks: Record<string, number> = {};
        for (const sel of ['main', 'nav', 'header', 'aside', 'footer', '[role="dialog"]']) landmarks[sel] = document.querySelectorAll(sel).length;
        const runningAnimations = document.getAnimations().filter((a) => a.playState === 'running').length;
        const overlay = Array.from(document.querySelectorAll('[role="dialog"], [role="alertdialog"], dialog[open], [aria-modal="true"]')).some(vis);
        const cs = getComputedStyle(document.documentElement);
        const toRgb = (v: string): [number, number, number] | null => {
          const s = v.trim();
          const m = s.match(/^#([0-9a-f]{3,8})$/i);
          if (m) {
            let h = m[1];
            if (h.length === 3 || h.length === 4) h = h.split('').map((c) => c + c).join('');
            return [parseInt(h.slice(0, 2), 16), parseInt(h.slice(2, 4), 16), parseInt(h.slice(4, 6), 16)];
          }
          const r = s.match(/rgba?\(\s*(\d+)[ ,]+(\d+)[ ,]+(\d+)/);
          return r ? [Number(r[1]), Number(r[2]), Number(r[3])] : null;
        };
        const lum = ([r, g, b]: [number, number, number]) => {
          const f = (c: number) => { const x = c / 255; return x <= 0.03928 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4); };
          return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
        };
        const contrast = pairs.map(([fg, bg]) => {
          const a = cs.getPropertyValue(`--${fg}`), b = cs.getPropertyValue(`--${bg}`);
          const ra = toRgb(a), rb = toRgb(b);
          const ratio = ra && rb ? (Math.max(lum(ra), lum(rb)) + 0.05) / (Math.min(lum(ra), lum(rb)) + 0.05) : 0;
          return { pair: `${fg}/${bg}`, fg: a.trim(), bg: b.trim(), ratio: Math.round(ratio * 100) / 100 };
        });
        return { hscroll: { scrollWidth: document.documentElement.scrollWidth, innerWidth: iw, offenders }, fonts: { loaded, checks }, bodyFontPx, tinyText, smallTargets, unlabeled: { buttons, inputs }, headings, landmarks, runningAnimations, overlay, contrast };
      },
      { fonts: args.fonts, pairs: args.pairs },
    );
    Object.assign(facts, { hscroll: dom.hscroll, fonts: dom.fonts, bodyFontPx: dom.bodyFontPx, tinyText: dom.tinyText, smallTargets: dom.smallTargets, unlabeled: dom.unlabeled, headings: dom.headings, landmarks: dom.landmarks, runningAnimations: dom.runningAnimations, contrast: dom.contrast });
    facts.overlay.open = dom.overlay;

    facts.a11y = await axeScan(page, args.axe);

    // keyboard: tab order + visible focus ring (chromium only — cheap and deterministic there)
    if (engine === 'chromium') {
      const trail: Array<{ el: string; visibleRing: boolean }> = [];
      // Start from the document (not from a stray click: a click outside an open dialog would dismiss it)
      if (!dom.overlay) await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());
      for (let i = 0; i < 10; i++) {
        await page.keyboard.press('Tab');
        const info = await page.evaluate(() => {
          const el = document.activeElement as HTMLElement | null;
          if (!el || el === document.body) return { el: 'body', visibleRing: false };
          const s = getComputedStyle(el);
          const ring = (s.outlineStyle !== 'none' && parseFloat(s.outlineWidth) > 0) || (s.boxShadow !== 'none' && s.boxShadow !== '');
          const name = (el.getAttribute('aria-label') || el.innerText || el.getAttribute('placeholder') || '').trim().replace(/\s+/g, ' ').slice(0, 40);
          return { el: `${el.tagName.toLowerCase()} "${name}"`, visibleRing: ring };
        });
        trail.push(info);
      }
      facts.focusTrail = trail;
      await page.emulateMedia({ reducedMotion: 'reduce' });
      await page.waitForTimeout(150);
      facts.reducedMotionAnimations = await page.evaluate(() => document.getAnimations().filter((a) => a.playState === 'running').length);
      await page.emulateMedia({ reducedMotion: 'no-preference' });
    }
    if (facts.overlay.open) {
      await page.keyboard.press('Escape');
      await page.waitForTimeout(args.settleMs);
      facts.overlay.escapeCloses = !(await page.evaluate(() => Array.from(document.querySelectorAll('[role="dialog"], [role="alertdialog"], dialog[open], [aria-modal="true"]')).some((el) => { const r = (el as HTMLElement).getBoundingClientRect(); return r.width > 0 && r.height > 0; })));
    }
  } catch (e) {
    errors.push(`capture: ${(e as Error).message.split('\n')[0].slice(0, 200)}`);
  } finally {
    await context.close().catch(() => {});
  }
  return facts;
}

/**
 * Runs in the page: do sibling rows share column edges? Two kinds of repeated structure are measured.
 * Sibling rows: a visible container's visible element children of one tag and first class token, at
 * least `minRows` of them (a modifier or state class after the base class keeps a row in its group).
 * Numbered entries: the visible entries of one list-like container (links, buttons and menu items not
 * inside another entry) whose number is printed in its own slot or inline at the start of their text,
 * at least `minRows` of them at any nesting depth, so a wrapper around one entry never splits the list.
 * Per row the number (the first element whose own text is a numeral or a dash placeholder), the icon
 * (svg, img, [role=img], text-less i) and the label (the first own text that is not the number, its
 * text run's rect) are measured from the row's inline-start edge: left in ltr, right in rtl. The
 * reference per role is the most common offset (0.5 px buckets, ties to the smaller offset). A row
 * deviates by more than `tol` px, or lacks a role more than half its group carries.
 */
function columnEdgesInPage({ tol, minRows, maxGroups, maxFindings }: { tol: number; minRows: number; maxGroups: number; maxFindings: number }): ColumnEdges {
  (globalThis as unknown as { __name?: unknown }).__name ??= (fn: unknown) => fn;
  const NUMERAL = /^\d{1,3}[.):]?$/;
  const PLACEHOLDER = /^[-–—·•]$/;
  const INLINE_NUMBER = /^\d{1,3}\s*[.):·•|–—-]?\s+\S/;
  const ENTRY = 'a[href], button, [role="link"], [role="button"], [role="menuitem"], [role="tab"], [role="treeitem"], [role="option"]';
  const LIST = 'nav, ul, ol, menu, aside, header, footer, table, [role="navigation"], [role="menu"], [role="menubar"], [role="list"], [role="tablist"], [role="tree"], [role="listbox"]';
  const vis = (el: Element) => {
    const cv = (el as HTMLElement & { checkVisibility?: (o: Record<string, boolean>) => boolean }).checkVisibility;
    if (typeof cv === 'function' && !cv.call(el, { contentVisibilityAuto: true, visibilityProperty: true, opacityProperty: true })) return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };
  const ownText = (el: Element) => Array.from(el.childNodes).filter((n) => n.nodeType === 3).map((n) => n.textContent ?? '').join('').trim().replace(/\s+/g, ' ');
  /** The rect of one text node's visible characters, leading and trailing white space left out. */
  const runRect = (node: Node): DOMRect => {
    const text = node.textContent ?? '';
    const range = document.createRange();
    range.setStart(node, text.search(/\S/));
    range.setEnd(node, text.replace(/\s+$/, '').length);
    return range.getBoundingClientRect();
  };
  /** A text's edge: its run, widened to the boxes of inline elements around it up to the row, so a
   * padded chip starts where its box starts and a label whose text sits off its box is still seen. */
  const textEdge = (node: Node, row: Element): DOMRect => {
    let { left, right, top, bottom } = runRect(node);
    for (let el = node.parentElement; el && el !== row && getComputedStyle(el).display === 'inline'; el = el.parentElement) {
      const r = el.getBoundingClientRect();
      left = Math.min(left, r.left);
      right = Math.max(right, r.right);
    }
    return new DOMRect(left, top, right - left, bottom - top);
  };
  /** A row's non-empty text nodes in document order, outside icons and hidden elements. */
  const texts = (row: Element): Text[] => {
    const out: Text[] = [];
    const walker = document.createTreeWalker(row, NodeFilter.SHOW_TEXT);
    for (let n = walker.nextNode(); n; n = walker.nextNode()) {
      const parent = n.parentElement;
      if (!parent || !(n.textContent ?? '').trim() || parent.closest('svg') || !vis(parent)) continue;
      out.push(n as Text);
    }
    return out;
  };
  const sig = (el: Element) => `${el.tagName.toLowerCase()}.${el.classList[0] ?? ''}`;
  const step = (el: Element) => {
    const tag = el.tagName.toLowerCase();
    if (el.id) return `${tag}#${CSS.escape(el.id)}`;
    const cls = el.classList[0] ? `.${CSS.escape(el.classList[0])}` : '';
    const parent = el.parentElement;
    const alike = parent ? Array.from(parent.children).filter((c) => sig(c) === sig(el)) : [];
    return alike.length > 1 ? `${tag}${cls}:nth-child(${Array.from(parent!.children).indexOf(el) + 1})` : `${tag}${cls}`;
  };
  const selector = (el: Element) => {
    const parts: string[] = [];
    for (let cur: Element | null = el; cur && cur !== document.body && cur !== document.documentElement && parts.length < 6; cur = cur.parentElement) {
      parts.unshift(step(cur));
      if (cur.id) break;
    }
    return parts.join(' > ') || el.tagName.toLowerCase();
  };
  type Slots = { number?: DOMRect; icon?: DOMRect; label?: DOMRect; inline: boolean };
  const slotsOf = (row: Element): Slots => {
    const out: Slots = { inline: false };
    for (const d of [row, ...Array.from(row.querySelectorAll('*'))]) {
      const tag = d.tagName.toLowerCase();
      if ((tag === 'svg' || tag === 'img' || d.getAttribute('role') === 'img' || (tag === 'i' && !(d.textContent ?? '').trim())) && vis(d)) {
        out.icon = d.getBoundingClientRect();
        break;
      }
    }
    // The number is the first text when it is a numeral or a dash alone: its element's box when the
    // element holds nothing else (a right-aligned numeral's run moves with its width; the column is
    // the box), else its own run. The label is the first text after it.
    const [first, second] = texts(row);
    if (!first) return out;
    const lead = (first.textContent ?? '').trim();
    let label: Text | undefined = first;
    if (NUMERAL.test(lead) || PLACEHOLDER.test(lead)) {
      const holder = first.parentElement!;
      out.number = holder !== row && ownText(holder) === lead && holder.children.length === 0 ? holder.getBoundingClientRect() : textEdge(first, row);
      label = second;
    } else if (INLINE_NUMBER.test(lead)) {
      out.inline = true;
    }
    if (label) out.label = textEdge(label, row);
    return out;
  };
  const numbered = (row: Element) => {
    const [first] = texts(row);
    const lead = (first?.textContent ?? '').trim();
    return NUMERAL.test(lead) || INLINE_NUMBER.test(lead);
  };
  // Candidates in order: numbered entries first, so a capped scan never drops the lists most likely
  // to carry a number column, then sibling rows. An icon's own shapes are never containers or rows.
  const candidates: Array<{ container: Element; rows: Element[] }> = [];
  const all = Array.from(document.querySelectorAll('body *')).filter((el) => !el.parentElement?.closest('svg') && vis(el));
  const lists = new Map<Element, Element[]>();
  for (const entry of all.filter((el) => el.matches(ENTRY) && !el.parentElement?.closest(ENTRY) && numbered(el))) {
    const list = entry.parentElement?.closest(LIST) ?? document.body;
    lists.set(list, [...(lists.get(list) ?? []), entry]);
  }
  for (const [container, rows] of lists) if (rows.length >= minRows) candidates.push({ container, rows });
  for (const container of [document.body, ...all]) {
    if (container.tagName.toLowerCase() === 'svg') continue;
    const groups = new Map<string, Element[]>();
    for (const child of Array.from(container.children)) {
      // Inline elements are runs of text inside a line, not rows of a structure.
      if (!vis(child) || getComputedStyle(child).display === 'inline') continue;
      groups.set(sig(child), [...(groups.get(sig(child)) ?? []), child]);
    }
    for (const rows of groups.values()) if (rows.length >= minRows) candidates.push({ container, rows });
  }
  const findings: Array<ColumnEdgeFinding & { el: Element }> = [];
  let total = 0;
  let groups = 0;
  let truncated = false;
  const half = (x: number) => Math.round(x * 2) / 2;
  for (const { container, rows } of candidates) {
    if (groups >= maxGroups) { truncated = true; break; }
    const dir = getComputedStyle(container).direction === 'rtl' ? 'rtl' : 'ltr';
    const measured = rows.map((row) => {
      const r = row.getBoundingClientRect();
      const s = slotsOf(row);
      const off = (rect?: DOMRect) => (rect ? half(dir === 'rtl' ? r.right - rect.right : rect.left - r.left) : null);
      return { row, inline: s.inline, number: off(s.number), icon: off(s.icon), label: off(s.label) };
    });
    // A structure is measured when at least one role is carried by more than half its rows.
    let compared = false;
    for (const role of ['number', 'icon', 'label'] as const) {
      const carried = measured.filter((m) => m[role] !== null).map((m) => m[role] as number);
      if (carried.length * 2 <= rows.length) continue;
      compared = true;
      const counts = new Map<number, number>();
      for (const v of carried) counts.set(v, (counts.get(v) ?? 0) + 1);
      const expected = [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0] - b[0])[0][0];
      for (const m of measured) {
        const actual = m[role];
        if (actual !== null && Math.abs(actual - expected) <= tol) continue;
        if (findings.some((f) => f.role === role && (f.el.contains(m.row) || m.row.contains(f.el)))) continue;
        total++;
        if (findings.length >= maxFindings) continue;
        findings.push({
          el: m.row, container: selector(container), row: selector(m.row), role, dir,
          kind: actual === null ? 'absent' : 'offset', ...(actual === null && role === 'number' && m.inline ? { inline: true } : {}),
          expectedPx: expected, actualPx: actual, deltaPx: actual === null ? null : half(actual - expected),
        });
      }
    }
    if (compared) groups++;
  }
  const docDir = getComputedStyle(document.documentElement).direction === 'rtl' ? 'rtl' : 'ltr';
  return { measured: true, dir: docDir, groups, truncated, total, findings: findings.map(({ el: _el, ...f }) => f) };
}

type AxeResult = { violations: Array<{ id: string; impact?: string; help: string; nodes: Array<{ target: unknown[] }> }>; passes: unknown[] };
let axeModule: { default?: new (o: { page: Page }) => { analyze(): Promise<AxeResult> } } | null | undefined;

/** axe-core WCAG scan of the current state; a missing package is reported, never faked as clean. */
async function axeScan(page: Page, enabled: boolean): Promise<SceneFacts['a11y']> {
  if (!enabled) return { violations: [], passes: 0, skipped: 'disabled with --no-axe' };
  if (axeModule === undefined) {
    try {
      // Non-literal specifier: keep tsc from resolving @axe-core/playwright in projects
      // that have not installed it (the scan is optional and reported as skipped).
      const spec = ['@axe-core', 'playwright'].join('/');
      axeModule = (await import(spec)) as unknown as typeof axeModule;
    } catch {
      axeModule = null;
    }
  }
  const AxeBuilder = axeModule?.default;
  if (!AxeBuilder) return { violations: [], passes: 0, skipped: '@axe-core/playwright not installed (npm i -D @axe-core/playwright)' };
  try {
    const r = await new AxeBuilder({ page }).analyze();
    return {
      passes: r.passes.length,
      violations: r.violations.map((v) => ({ id: v.id, impact: v.impact ?? 'unknown', help: v.help, nodes: v.nodes.length, sample: String(v.nodes[0]?.target?.[0] ?? '') })),
    };
  } catch (e) {
    return { violations: [], passes: 0, skipped: `axe failed: ${(e as Error).message.split('\n')[0].slice(0, 120)}` };
  }
}

/** The `Col edges` cell: measured groups and findings, `0 groups` (never an aligned verdict), or why it was skipped. */
export function columnEdgesCell(c: ColumnEdges): string {
  if (!c.measured) return `skipped: ${c.skipped ?? 'not measured'}`;
  if (c.groups === 0) return '0 groups';
  return `${c.groups} groups${c.truncated ? ' (truncated)' : ''}, ${c.total} FINDING`;
}

/** One readable line per column-edge finding: where it is, which role, expected and actual edges. */
export function columnEdgeLine(f: ColumnEdgeFinding): string {
  const what = f.kind === 'absent'
    ? `${f.role} absent${f.inline ? ' (printed inline in the row text)' : ''}, siblings at ${f.expectedPx}px`
    : `${f.role} at ${f.actualPx}px, expected ${f.expectedPx}px (delta ${f.deltaPx}px)`;
  return `FINDING column edges (${f.dir}): ${f.container} row ${f.row} ${what}`;
}

function factsMarkdown(all: SceneFacts[], args: Args, selection: string): string {
  const out: string[] = [];
  out.push(`# Capture facts${args.label ? ` — ${args.label}` : ''}`, '', `Base: ${args.baseUrl} · ${all.length} scenes · engines ${args.engines.join(', ')} · viewports ${args.viewports.map((v) => v.width).join(', ')} · schemes ${args.schemes.join(', ')}`, '');
  out.push(`Persona: ${args.persona || '(none)'} · locale ${args.locale ?? '(browser default)'} · direction ${args.dir ?? '(not asserted)'} · scenes chosen by ${selection} · full page ${args.fullPage ? 'yes' : 'no'} · login ${args.storageState ? 'saved state' : 'none'}`, '');
  out.push('| Scene | Path | Replay | H-scroll | Small targets | Unlabeled | Tiny text | Anim | Focus rings | Esc | A11y | Errors | Col edges |');
  out.push('|---|---|---|---|---|---|---|---|---|---|---|---|---|');
  for (const f of all) {
    const rings = f.focusTrail ? `${f.focusTrail.filter((t) => t.visibleRing).length}/${f.focusTrail.filter((t) => t.el !== 'body').length}` : '—';
    const a11y = f.a11y.skipped ? 'skipped' : f.a11y.violations.length === 0 ? `0 (${f.a11y.passes} pass)` : `${f.a11y.violations.length} (${f.a11y.violations.filter((v) => v.impact === 'critical' || v.impact === 'serious').length} serious+)`;
    out.push(`| ${f.id} | ${f.path.join(' → ') || '(root)'} | ${f.replayFailedAt >= 0 ? `FAILED@${f.replayFailedAt}` : 'ok'} | ${f.hscroll.scrollWidth > f.hscroll.innerWidth ? `YES ${f.hscroll.scrollWidth}>${f.hscroll.innerWidth}` : 'no'} | ${f.smallTargets.length} | ${f.unlabeled.buttons.length + f.unlabeled.inputs.length} | ${f.tinyText.length} | ${f.runningAnimations}${f.reducedMotionAnimations !== null ? `/${f.reducedMotionAnimations}` : ''} | ${rings} | ${f.overlay.open ? (f.overlay.escapeCloses ? 'closes' : 'STAYS') : '—'} | ${a11y} | ${f.errors.length} | ${columnEdgesCell(f.columnEdges)} |`);
  }
  out.push('', '## Details', '');
  for (const f of all) {
    const bits: string[] = [];
    if (f.hscroll.offenders.length) bits.push(`overflow: ${f.hscroll.offenders.join('; ')}`);
    if (f.smallTargets.length) bits.push(`small targets: ${f.smallTargets.join('; ')}`);
    if (f.unlabeled.buttons.length) bits.push(`unnamed buttons: ${f.unlabeled.buttons.join('; ')}`);
    if (f.unlabeled.inputs.length) bits.push(`unlabeled inputs: ${f.unlabeled.inputs.join('; ')}`);
    if (f.tinyText.length) bits.push(`tiny text: ${f.tinyText.join('; ')}`);
    if (f.focusTrail) bits.push(`tab order: ${f.focusTrail.map((t) => `${t.el}${t.visibleRing ? '' : ' (NO RING)'}`).join(' → ')}`);
    if (f.contrast.length) bits.push(`contrast: ${f.contrast.map((c) => `${c.pair}=${c.ratio}`).join(', ')}`);
    if (Object.keys(f.fonts.checks).length) bits.push(`fonts: ${Object.entries(f.fonts.checks).map(([k, v]) => `${k}=${v === 'arrived' ? 'arrived' : v.toUpperCase()}`).join(', ')}`);
    if (f.headings.length) bits.push(`headings: ${f.headings.join(' | ')}`);
    if (f.a11y.skipped) bits.push(`a11y: ${f.a11y.skipped}`);
    else if (f.a11y.violations.length) bits.push(`a11y violations: ${f.a11y.violations.map((v) => `${v.id} [${v.impact}] ×${v.nodes} e.g. ${v.sample} — ${v.help}`).join('; ')}`);
    if (f.errors.length) bits.push(`errors: ${f.errors.join('; ')}`);
    for (const e of f.columnEdges.findings) bits.push(columnEdgeLine(e));
    if (f.columnEdges.total > f.columnEdges.findings.length) bits.push(`column edges: ${f.columnEdges.total - f.columnEdges.findings.length} more FINDING lines not kept`);
    out.push(`### ${f.id}`, `path: ${f.path.join(' → ') || '(root)'} · body ${f.bodyFontPx}px · landmarks ${JSON.stringify(f.landmarks)}`, '', ...bits.map((b) => `- ${b}`), '');
  }
  return out.join('\n');
}

main().then((c) => process.exit(c), (e) => { console.error(e); process.exit(2); });
