// convient-vendored: cv-qa/references/autonomous-qa/explore.ts @ 0.4.9 digest=b401e270ce1b97bb5df9f4ace991e48ef1641b2d4d2d6e3e2fd5d561082176ed
/**
 * CLI for the autonomous explorer. Run with tsx (no build step):
 *
 *   convient qa explore --base-url http://127.0.0.1:3000 --out-dir qa
 *
 * Exit codes: 0 crawl completed · 1 findings present and --fail-on-findings given · 2 usage or target unreachable.
 */

import { chromium } from '@playwright/test';
import * as path from 'node:path';
import { ExplorationRunner, type ExplorationConfig } from './exploration_runner';
import { inventoryForms, driveForm, type InteractionPolicy } from './interactive';

const USAGE = `usage: explore.ts --base-url <url> [options]

  --base-url <url>          root URL to crawl (or BASE_URL env)
  --out-dir <dir>           where state-graph.md/json + proofs/ go (default: qa/artifacts/crawl)
  --max-depth <n>           click depth from the root (default: 4)
  --max-steps <n>           exploration actions budget (default: 40)
  --max-duration <ms>       wall-clock budget (default: 180000)
  --settle <ms>             idle wait after each action (default: 350)
  --viewport <WxH>          browser viewport (default: 1280x800)
  --storage-state <file>    Playwright storageState JSON for authenticated crawls
  --allow-origin <origin>   extra origin the crawl may enter (repeatable)
  --mutations <policy>      mock | abort | allow (default: mock)
  --allow-mutation <regex>  let mutations whose URL matches through (repeatable; e.g. '/api/cases$')
  --shell <selector>        a selector whose controls belong to the application shell: explored
                            once from the root, never part of a state's identity (repeatable).
                            Header, nav, aside and footer landmarks are shell already
  --content <selector>      a selector that is page CONTENT even inside a landmark; wins over
                            --shell (repeatable)
  --no-follow-links         stay on the start page's in-page states only
  --include-destructive     also click delete/remove/logout-looking controls
  --fail-on-findings        exit 1 when any finding was recorded
  --interact <policy>       forms: inventory (default) | fill | submit. fill/submit REQUIRE the
                            user's explicit yes on a test environment — the harness never decides that
  --upload <match=path>     map a file-input (accessible name / accept substring / '*') to a local file
                            (repeatable), used when --interact fill|submit reaches a file field
  --show-browser            open a visible, paced browser so you can watch the run
  --headed                  the same thing, spelled Playwright's way
  --slow-mo <ms>            pace between actions when the browser is shown (default 250)
  --quiet                   no progress output
`;

interface Cli {
  config: ExplorationConfig;
  viewport: { width: number; height: number };
  storageState?: string;
  headed: boolean;
  slowMo: number;
  failOnFindings: boolean;
  interact: InteractionPolicy;
  uploads: Record<string, string>;
}

function parseArgs(argv: string[]): Cli {
  const cfg: ExplorationConfig = { baseUrl: process.env.BASE_URL ?? '', verbose: true, allowedOrigins: [], allowMutations: [] };
  const cli: Cli = { config: cfg, viewport: { width: 1280, height: 800 }, headed: false, slowMo: 0, failOnFindings: false, interact: 'inventory', uploads: {} };
  const next = (i: number, flag: string): string => {
    const v = argv[i + 1];
    if (v === undefined || v.startsWith('--')) throw new Error(`${flag} needs a value`);
    return v;
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    switch (a) {
      case '--base-url': cfg.baseUrl = next(i, a); i++; break;
      case '--out-dir': cfg.outputDir = next(i, a); i++; break;
      case '--max-depth': cfg.maxDepth = Number(next(i, a)); i++; break;
      case '--max-steps': cfg.maxSteps = Number(next(i, a)); i++; break;
      case '--max-duration': cfg.maxDurationMs = Number(next(i, a)); i++; break;
      case '--settle': cfg.settleMs = Number(next(i, a)); i++; break;
      case '--viewport': {
        const [w, h] = next(i, a).split('x').map(Number);
        if (!w || !h) throw new Error('--viewport expects WxH');
        cli.viewport = { width: w, height: h };
        i++;
        break;
      }
      case '--storage-state': cli.storageState = next(i, a); i++; break;
      case '--allow-origin': cfg.allowedOrigins!.push(next(i, a)); i++; break;
      case '--allow-mutation': cfg.allowMutations!.push(next(i, a)); i++; break;
      case '--mutations': {
        const v = next(i, a);
        if (!['mock', 'abort', 'allow'].includes(v)) throw new Error('--mutations expects mock | abort | allow');
        cfg.mutationPolicy = v as ExplorationConfig['mutationPolicy'];
        i++;
        break;
      }
      case '--shell': (cfg.shellSelectors ??= []).push(next(i, a)); i++; break;
      case '--content': (cfg.contentSelectors ??= []).push(next(i, a)); i++; break;
      case '--no-follow-links': cfg.followLinks = false; break;
      case '--include-destructive': cfg.includeDestructive = true; break;
      case '--fail-on-findings': cli.failOnFindings = true; break;
      // One spelling across every cv-qa entry point, plus the environment so an owner can turn
      // it on for whichever agent is working without that agent remembering a flag.
      case '--show-browser':
      case '--headed': cli.headed = true; break;
      case '--slow-mo': cli.slowMo = Number(argv[++i]); break;
      case '--interact': {
        const v = next(i, a);
        if (!['inventory', 'fill', 'submit'].includes(v)) throw new Error('--interact expects inventory | fill | submit');
        cli.interact = v as InteractionPolicy;
        i++;
        break;
      }
      case '--upload': {
        const v = next(i, a); const eq = v.indexOf('=');
        if (eq < 1) throw new Error("--upload expects match=path");
        cli.uploads[v.slice(0, eq)] = v.slice(eq + 1);
        i++;
        break;
      }
      case '--quiet': cfg.verbose = false; break;
      case '-h':
      case '--help': console.log(USAGE); process.exit(0);
      default: throw new Error(`unknown argument ${a}`);
    }
  }
  if (!cfg.baseUrl) throw new Error('--base-url (or BASE_URL) is required');
  return cli;
}

async function main(): Promise<number> {
  let cli: Cli;
  try {
    cli = parseArgs(process.argv.slice(2));
  } catch (e) {
    console.error(`explore: ${(e as Error).message}\n\n${USAGE}`);
    return 2;
  }

  const showBrowser = cli.headed || /^(1|true|yes|on)$/i.test(process.env.CVQA_SHOW_BROWSER ?? '');
  if (showBrowser && process.platform === 'linux' && !process.env.DISPLAY && !process.env.WAYLAND_DISPLAY) {
    // A request to WATCH the run is not answered by a run nobody can see.
    console.error('--show-browser was asked for and there is no display to open a window on '
      + '(neither DISPLAY nor WAYLAND_DISPLAY is set). Run it where a display exists.');
    process.exit(2);
  }
  const slowMo = showBrowser ? (cli.slowMo || 250) : 0;
  const browser = await chromium.launch({ headless: !showBrowser, slowMo });
  try {
    const context = await browser.newContext({ viewport: cli.viewport, storageState: cli.storageState });
    const page = await context.newPage();
    const runner = new ExplorationRunner(cli.config);
    let result;
    try {
      result = await runner.explore(page);
    } catch (e) {
      const msg = (e as Error).message ?? String(e);
      if (/ERR_CONNECTION_REFUSED|ERR_NAME_NOT_RESOLVED|net::ERR_/.test(msg)) {
        console.error(`explore: cannot reach ${cli.config.baseUrl} — is the app running?\n${msg.split('\n')[0]}`);
        return 2;
      }
      throw e;
    }
    if (cli.interact !== 'inventory') {
      await page.goto(cli.config.baseUrl, { waitUntil: 'domcontentloaded' });
      await page.waitForTimeout(cli.config.settleMs ?? 400);
      const forms = await inventoryForms(page);
      console.log(`\ninteract (${cli.interact}) on ${forms.length} form(s) at the root state:`);
      for (const form of forms) {
        const r = await driveForm(page, form, { uploads: cli.uploads, defaultText: 'QA harness input' }, cli.interact);
        console.log(`  ${r.form}: filled ${r.filled.length}, uploaded ${r.uploaded.length}, submitted ${r.submitted}${r.note ? ` (${r.note})` : ''}`);
      }
    }
    const { markdownPath, jsonPath } = runner.writeReport();
    const rel = (p: string) => path.relative(process.cwd(), p) || p;
    console.log('');
    console.log(`states: ${result.nodes.length}  transitions: ${result.edges.length}  actions: ${result.steps}${result.truncated ? ' (budget hit)' : ''}`);
    console.log(`findings: ${result.findings.length}  blocked mutations: ${result.blockedMutations.length}`);
    for (const f of result.findings) console.log(`  - ${f.kind} @${f.state}${f.action ? ` ${f.action}` : ''}: ${f.detail}`);
    console.log(`report: ${rel(markdownPath)}  json: ${rel(jsonPath)}  proofs: ${rel(path.resolve(runner.config.screenshotDir))}/`);
    return cli.failOnFindings && result.findings.length > 0 ? 1 : 0;
  } finally {
    await browser.close();
  }
}

main().then(
  (code) => process.exit(code),
  (err) => {
    console.error(err);
    process.exit(2);
  },
);
