// convient-vendored: cv-qa/references/autonomous-qa/interaction-guards.ts @ 0.4.9 digest=6bbd1d30993708d4321fdd05e2aa712f1b41459489c2d69feacd6ba182454941
/**
 * Reusable interaction guards — mechanical asserts for defect CLASSES a critique found,
 * so they can never silently regress. Playwright helpers; call them from a project spec.
 *
 * The defect classes covered:
 *   - dependent inputs must follow their controlling toggle
 *   - a form's required fields must carry accessible names
 *   - an overlay must return focus and close on Escape (already in capture.ts)
 */

import type { Page, Locator } from '@playwright/test';

export interface ToggleDependency {
  /** Selector for the controlling checkbox/switch. */
  toggle: string;
  /** Selectors for the inputs that only apply when the toggle is on. */
  dependents: string[];
  /** When the toggle is CHECKED, are the dependents enabled? (default true) */
  enabledWhenChecked?: boolean;
}

export interface GuardViolation {
  guard: string;
  detail: string;
}

/**
 * Assert every dependent input's `disabled` state tracks its toggle. Returns [] when clean.
 * The guard drives the real control: it reads the state at the current toggle value, flips it,
 * re-reads, and flips back — so it proves the wiring, not just the initial render.
 */
export async function checkDependentInputsFollowToggle(page: Page, dep: ToggleDependency): Promise<GuardViolation[]> {
  const enabledWhenChecked = dep.enabledWhenChecked ?? true;
  const toggle = page.locator(dep.toggle).first();
  const violations: GuardViolation[] = [];
  const readDisabled = async (sel: string): Promise<boolean> => {
    const loc = page.locator(sel).first();
    const disabledAttr = await loc.isDisabled().catch(() => false);
    if (disabledAttr) return true;
    const ariaDisabled = await loc.getAttribute('aria-disabled').catch(() => null);
    return ariaDisabled === 'true';
  };
  const isChecked = async (): Promise<boolean> => {
    const isInput = await toggle.evaluate((el: HTMLElement) => el.tagName.toLowerCase() === 'input').catch(() => false);
    if (isInput) return toggle.isChecked().catch(() => false);
    const ariaChecked = await toggle.getAttribute('aria-checked').catch(() => null);
    if (ariaChecked !== null) return ariaChecked === 'true';
    return toggle.isChecked().catch(() => false);
  };
  const setToggleState = async (target: boolean): Promise<void> => {
    const current = await isChecked();
    if (current === target) return;
    try {
      await toggle.setChecked(target, { timeout: 1_500 });
    } catch {
      await toggle.click({ timeout: 1_500 });
    }
  };
  const expectFor = async (checked: boolean) => {
    const shouldBeEnabled = checked === enabledWhenChecked;
    for (const sel of dep.dependents) {
      const disabled = await readDisabled(sel);
      if (shouldBeEnabled && disabled) violations.push({ guard: 'dependent-inputs-follow-toggle', detail: `${sel} is disabled while ${dep.toggle} is ${checked ? 'checked' : 'unchecked'} (should be enabled)` });
      if (!shouldBeEnabled && !disabled) violations.push({ guard: 'dependent-inputs-follow-toggle', detail: `${sel} is ENABLED while ${dep.toggle} is ${checked ? 'checked' : 'unchecked'} (should be disabled — a setting that does nothing)` });
    }
  };
  const start = await isChecked();
  await expectFor(start);
  await setToggleState(!start);
  await page.waitForTimeout(150);
  await expectFor(!start);
  await setToggleState(start); // restore
  return violations;
}

/** Assert every required form field has an accessible name (label/aria). Returns [] when clean. */
export async function checkRequiredFieldsAreLabeled(page: Page, formSelector = 'form'): Promise<GuardViolation[]> {
  return page.evaluate((formSel: string) => {
    (globalThis as unknown as { __name?: unknown }).__name ??= (fn: unknown) => fn;
    const named = (el: Element): boolean => {
      const h = el as HTMLElement;
      if (h.getAttribute('aria-label')?.trim()) return true;
      const labelledBy = h.getAttribute('aria-labelledby');
      if (labelledBy) {
        const text = labelledBy.split(/\s+/).map((id) => document.getElementById(id)?.innerText?.trim() ?? '').filter(Boolean).join(' ');
        if (text) return true;
      }
      if (h.id) {
        const lab = document.querySelector(`label[for="${CSS.escape(h.id)}"]`);
        if (lab && (lab as HTMLElement).innerText?.trim()) return true;
      }
      const wrap = h.closest('label');
      if (wrap && (wrap as HTMLElement).innerText?.trim()) return true;
      if (h.getAttribute('title')?.trim()) return true;
      return false;
    };
    const out: Array<{ guard: string; detail: string }> = [];
    const roots = Array.from(document.querySelectorAll(formSel));
    if (roots.length === 0 && formSel === 'form') {
      roots.push(...Array.from(document.querySelectorAll('[role="form"]')));
    }
    for (const form of roots) {
      for (const el of Array.from(form.querySelectorAll<HTMLElement>('input[required], textarea[required], select[required], [aria-required=true]'))) {
        if (!named(el)) out.push({ guard: 'required-fields-labeled', detail: `required ${el.tagName.toLowerCase()}#${el.id || '?'} has no accessible name` });
      }
    }
    return out;
  }, formSelector);
}

export type { Locator };
