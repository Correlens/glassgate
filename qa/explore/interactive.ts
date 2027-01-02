// convient-vendored: cv-qa/references/autonomous-qa/interactive.ts @ 0.4.9 digest=ebf75e51bfcc5ddcce5c162c9ce4c953d408dbce993300a45f0c97314372118a
/**
 * Interactive primitives — the layer that turns the read-only explorer into one that
 * types, uploads and submits, the way a real user does.
 *
 * Permission is not this module's decision. The explorer and CLI expose an
 * `interactionPolicy`, and the SKILL (or cv-qa-bot) MUST ask the user before setting it
 * to anything past 'inventory':
 *
 *   'inventory'  — enumerate forms and fields, fill NOTHING, submit NOTHING (default)
 *   'fill'       — type safe generated/provided values into fields, but never submit
 *   'submit'     — fill AND submit; on a test environment only, with the user's yes
 *
 * `uploadFiles` maps a file-input's accessible name / accept type to a local path, so a
 * dropzone that takes a binary can be driven without hard-coding one selector.
 *
 * Library only: no side effects, no import.meta. Works under Playwright, tsx and tsc.
 */

import type { Page, Locator } from '@playwright/test';

export type InteractionPolicy = 'inventory' | 'fill' | 'submit';

export interface FieldDescriptor {
  kind: 'text' | 'textarea' | 'select' | 'checkbox' | 'radio' | 'file' | 'number' | 'email' | 'password' | 'other';
  name: string;
  selector: string;
  required: boolean;
  accept?: string;
  placeholder?: string;
  options?: string[];
}

export interface FormDescriptor {
  /** A printable id for the form (nearest heading, aria-label, or index). */
  id: string;
  selector: string;
  fields: FieldDescriptor[];
  submit?: { name: string; selector: string };
}

export interface FillPlan {
  /** Field accessible-name → value to type/select/check. */
  values?: Record<string, string | boolean>;
  /** File-input accessible-name (or accept substring) → local file path(s). */
  uploads?: Record<string, string | string[]>;
  /** Default text for any required text field without an explicit value. */
  defaultText?: string;
}

export interface InteractionResult {
  form: string;
  filled: string[];
  uploaded: string[];
  submitted: boolean;
  skipped: string[];
  note?: string;
}

/** Enumerate the visible forms and their fields in the current state (no mutation). */
export async function inventoryForms(page: Page): Promise<FormDescriptor[]> {
  return page.evaluate(() => {
    (globalThis as unknown as { __name?: unknown }).__name ??= (fn: unknown) => fn;
    const vis = (el: Element): boolean => {
      const h = el as HTMLElement;
      const cv = (h as HTMLElement & { checkVisibility?: (o: Record<string, boolean>) => boolean }).checkVisibility;
      if (typeof cv === 'function' && !cv.call(h, { contentVisibilityAuto: true, visibilityProperty: true, opacityProperty: true })) return false;
      const r = h.getBoundingClientRect();
      return r.width > 0 && r.height > 0;
    };
    const nameOf = (el: Element): string => {
      const h = el as HTMLElement;
      const al = h.getAttribute('aria-label');
      if (al?.trim()) return al.trim();
      const lb = h.getAttribute('aria-labelledby');
      if (lb) { const t = lb.split(/\s+/).map((id) => document.getElementById(id)?.innerText?.trim() ?? '').filter(Boolean).join(' '); if (t) return t; }
      if (h.id) { const lab = document.querySelector(`label[for="${CSS.escape(h.id)}"]`); if (lab) return (lab as HTMLElement).innerText.trim(); }
      const wrap = h.closest('label'); if (wrap) return (wrap as HTMLElement).innerText.trim().slice(0, 60);
      return (h.getAttribute('placeholder') || h.getAttribute('name') || h.id || '').trim();
    };
    const sel = (el: Element): string => {
      const h = el as HTMLElement;
      const tid = h.getAttribute('data-testid'); if (tid) return `[data-testid="${tid}"]`;
      const al = h.getAttribute('aria-label'); if (al) return `[aria-label="${al.replace(/"/g, '\\"')}"]`;
      if (h.id) return `#${CSS.escape(h.id)}`;
      const nm = h.getAttribute('name'); if (nm) return `${h.tagName.toLowerCase()}[name="${nm}"]`;
      return h.tagName.toLowerCase();
    };
    const kindOf = (el: HTMLElement): FieldDescriptor['kind'] => {
      const tag = el.tagName.toLowerCase();
      if (tag === 'textarea') return 'textarea';
      if (tag === 'select') return 'select';
      if (tag === 'input') {
        const t = (el as HTMLInputElement).type;
        if (['file', 'checkbox', 'radio', 'number', 'email', 'password'].includes(t)) return t as FieldDescriptor['kind'];
        return 'text';
      }
      return 'other';
    };
    const isVisibleOrFileInput = (el: Element): boolean => {
      if (vis(el)) return true;
      if (el.tagName.toLowerCase() === 'input' && (el as HTMLInputElement).type === 'file') {
        const parent = el.closest('form, section, div, [role="button"]');
        return parent !== null && vis(parent);
      }
      return false;
    };
    // A "form" is a <form>, or the nearest container of a cluster of inputs when the app uses none.
    const roots = new Set<Element>();
    document.querySelectorAll('form').forEach((f) => { if (vis(f)) roots.add(f); });
    if (roots.size === 0) {
      const inputs = Array.from(document.querySelectorAll('input:not([type=hidden]), textarea, select')).filter(isVisibleOrFileInput);
      inputs.forEach((i) => { const c = i.closest('section, dialog, [role=dialog], main, form, div[class*=panel], div[class*=card]') || document.body; roots.add(c); });
    }
    const out: FormDescriptor[] = [];
    let idx = 0;
    for (const root of roots) {
      const fieldEls = Array.from(root.querySelectorAll<HTMLElement>('input:not([type=hidden]), textarea, select')).filter(isVisibleOrFileInput);
      if (fieldEls.length === 0) continue;
      const fields: FieldDescriptor[] = fieldEls.map((el) => {
        const k = kindOf(el);
        return {
          kind: k, name: nameOf(el) || `${k}#${idx}`, selector: sel(el),
          required: el.hasAttribute('required') || el.getAttribute('aria-required') === 'true',
          accept: k === 'file' ? (el as HTMLInputElement).accept || undefined : undefined,
          placeholder: el.getAttribute('placeholder') || undefined,
          options: k === 'select' ? Array.from((el as HTMLSelectElement).options).map((o) => o.value) : undefined,
        };
      });
      const heading = root.querySelector('h1, h2, h3, legend, [role=heading]');
      const submitEl = Array.from(root.querySelectorAll<HTMLElement>('button[type=submit], input[type=submit], button')).find((b) => vis(b) && /save|submit|start|upload|send|add|apply|create|run|confirm|continue/i.test((b.innerText || (b as HTMLInputElement).value || '')));
      out.push({
        id: (root.getAttribute('aria-label') || (heading as HTMLElement)?.innerText || `form-${idx}`).trim().slice(0, 50),
        selector: sel(root),
        fields,
        submit: submitEl ? { name: (submitEl.innerText || (submitEl as HTMLInputElement).value).trim().slice(0, 40), selector: sel(submitEl) } : undefined,
      });
      idx++;
    }
    return out;
  });
}

const SAFE_VALUES: Record<FieldDescriptor['kind'], string> = {
  text: 'QA test input', textarea: 'QA test input from the autonomous harness.', number: '1', email: 'qa@example.com',
  password: 'Qa-Test-Passw0rd!', select: '', checkbox: '', radio: '', file: '', other: 'test',
};

/** Fill (and, when policy allows, submit) one form. Uploads are applied to matching file inputs. */
export async function driveForm(page: Page, form: FormDescriptor, plan: FillPlan, policy: InteractionPolicy): Promise<InteractionResult> {
  const res: InteractionResult = { form: form.id, filled: [], uploaded: [], submitted: false, skipped: [] };
  if (policy === 'inventory') { res.note = 'inventory only — no fields touched'; res.skipped = form.fields.map((f) => f.name); return res; }

  for (const field of form.fields) {
    const loc = page.locator(field.selector).first();
    try {
      if (field.kind === 'file') {
        const key = Object.keys(plan.uploads ?? {}).find((k) => field.name.toLowerCase().includes(k.toLowerCase()) || (field.accept ?? '').includes(k) || k === '*');
        if (key) {
          const files = plan.uploads![key];
          let uploaded = false;
          // Try fileChooser via dropzone trigger if present
          const dropBtn = page.locator(`${form.selector} [data-testid*="dropzone"], ${form.selector} [role="button"]:has-text("drop")`).first();
          if (await dropBtn.isVisible().catch(() => false)) {
            try {
              const [fileChooser] = await Promise.all([
                page.waitForEvent('filechooser', { timeout: 2_000 }),
                dropBtn.click({ timeout: 1_500 }),
              ]);
              await fileChooser.setFiles(files);
              uploaded = true;
            } catch {
              /* fallback below */
            }
          }
          if (!uploaded) {
            await loc.setInputFiles(files);
          }
          // Verify staging status if staged elements appear
          const staged = page.locator('[data-testid="staged-file"], [data-testid*="staged"], .staged-file').first();
          await staged.waitFor({ timeout: 5_000 }).catch(() => {});
          res.uploaded.push(field.name);
        }
        else res.skipped.push(field.name);
        continue;
      }
      const explicit = plan.values?.[field.name];
      if (field.kind === 'checkbox' || field.kind === 'radio') {
        if (typeof explicit === 'boolean') { await loc.setChecked(explicit); res.filled.push(field.name); } else res.skipped.push(field.name);
        continue;
      }
      if (field.kind === 'select') {
        const v = (explicit as string) ?? field.options?.find((o) => o) ?? '';
        if (v) { await loc.selectOption(v); res.filled.push(field.name); } else res.skipped.push(field.name);
        continue;
      }
      const value = (explicit as string) ?? (field.required ? plan.defaultText ?? SAFE_VALUES[field.kind] : undefined);
      if (value === undefined) { res.skipped.push(field.name); continue; }
      await loc.fill(value); res.filled.push(field.name);
    } catch { res.skipped.push(field.name); }
  }

  if (policy === 'submit' && form.submit) {
    const btn = page.locator(form.submit.selector).first();
    if (await btn.isEnabled().catch(() => false)) { await btn.click().catch(() => {}); res.submitted = true; }
    else res.note = `submit "${form.submit.name}" was disabled after fill`;
  }
  return res;
}

/** Wait until a text predicate holds on the page (content-based, morph-safe). */
export async function waitForText(page: Page, re: RegExp, timeoutMs = 15_000): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const t = await page.evaluate(() => document.body.innerText).catch(() => '');
    if (re.test(t)) return true;
    await page.waitForTimeout(400);
  }
  return false;
}

/** Upload files to the first file input whose name/accept matches `match`. Returns true on success. */
export async function uploadTo(page: Page, match: string, files: string | string[]): Promise<boolean> {
  const inputs = page.locator('input[type=file]');
  const n = await inputs.count();
  for (let i = 0; i < n; i++) {
    const inp = inputs.nth(i);
    const name = (await inp.getAttribute('aria-label')) || (await inp.getAttribute('data-testid')) || (await inp.getAttribute('accept')) || '';
    if (match === '*' || name.toLowerCase().includes(match.toLowerCase())) { await inp.setInputFiles(files).catch(() => {}); return true; }
  }
  return false;
}

/**
 * Upload a file via Playwright file-chooser API by triggering the dropzone click,
 * with fallback to direct input staging. Verifies staging status before proceeding.
 */
export async function uploadViaFileChooser(
  page: Page,
  dropzoneSelector: string,
  filePath: string | string[],
  options?: { stagedSelector?: string; timeoutMs?: number }
): Promise<boolean> {
  const timeoutMs = options?.timeoutMs ?? 15_000;
  const stagedSel = options?.stagedSelector ?? '[data-testid="staged-file"], [data-testid*="staged"], .staged-file';
  const dropzone = page.locator(dropzoneSelector).first();
  let uploaded = false;

  if (await dropzone.isVisible().catch(() => false)) {
    try {
      const [fileChooser] = await Promise.all([
        page.waitForEvent('filechooser', { timeout: 4_000 }),
        dropzone.click({ timeout: 2_000 }),
      ]);
      await fileChooser.setFiles(filePath);
      uploaded = true;
    } catch {
      // Fall through to input fallback
    }
  }

  if (!uploaded) {
    const fileInput = page.locator('input[type="file"], [data-testid^="dropzone-input"]').first();
    if ((await fileInput.count().catch(() => 0)) > 0) {
      await fileInput.setInputFiles(filePath).catch(() => {});
      uploaded = true;
    }
  }

  if (uploaded) {
    const staged = page.locator(stagedSel).first();
    await staged.waitFor({ timeout: timeoutMs }).catch(() => {});
    return (await staged.count().catch(() => 0)) > 0;
  }
  return false;
}

/**
 * Select a workflow goal by its exact ID or slug (e.g., 'vulnerability-assessment').
 * Avoids naive substring matching that can hit step limits on comparative flows like 'patch-diffing'.
 */
export async function selectGoalBySlug(
  page: Page,
  slug = 'vulnerability-assessment',
  options?: { fallbackSlugs?: string[]; timeoutMs?: number }
): Promise<string | null> {
  const timeout = options?.timeoutMs ?? 10_000;
  // First try direct exact testid matching: goal-chip-<slug>
  const exact = page.locator(`[data-testid="goal-chip-${slug}"]`).first();
  if (await exact.isVisible().catch(() => false)) {
    await exact.click({ timeout });
    return slug;
  }

  // Fallbacks in priority order (prefer single-file non-comparative analysis)
  const fallbacks = options?.fallbackSlugs ?? ['vulnerability-assessment', 'triage', 'malware-triage', 'ctf-exploitation', 'fuzzing-harness'];
  for (const s of fallbacks) {
    const chip = page.locator(`[data-testid="goal-chip-${s}"]`).first();
    if (await chip.isVisible().catch(() => false)) {
      await chip.click({ timeout });
      return s;
    }
  }

  // Fallback: locate any goal chip that is NOT comparative ('patch-diffing' or 'diff') and NOT custom
  const chips = page.locator('[data-testid^="goal-chip-"]:not([data-testid*="diff"]):not([data-testid="goal-chip-custom"])');
  const count = await chips.count().catch(() => 0);
  for (let i = 0; i < count; i++) {
    const chip = chips.nth(i);
    if (await chip.isVisible().catch(() => false)) {
      const id = (await chip.getAttribute('data-testid')) || '';
      await chip.click({ timeout });
      return id.replace('goal-chip-', '');
    }
  }
  return null;
}
