import { readdirSync, readFileSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const SRC_ROOT = resolve(__dirname, '..', 'src');

function collectSvelteFiles(dir: string): string[] {
  const results: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const fullPath = join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectSvelteFiles(fullPath));
    } else if (entry.isFile() && entry.name.endsWith('.svelte')) {
      results.push(fullPath);
    }
  }
  return results;
}

const LEGACY_CSS_VAR_REGEX =
  /var\(--(?:brand-|surface-|text-accent\b|text-secondary\b|text-tertiary\b|color-)/g;

describe('Design tokens & Svelte UI hygiene', () => {
  const svelteFiles = collectSvelteFiles(SRC_ROOT);

  it('discovers Svelte components in src', () => {
    expect(svelteFiles.length).toBeGreaterThan(0);
  });

  it('has zero raw {@html usages in Svelte templates', () => {
    const violations: string[] = [];
    for (const filePath of svelteFiles) {
      const content = readFileSync(filePath, 'utf8');
      if (content.includes('{@html')) {
        violations.push(relative(SRC_ROOT, filePath));
      }
    }
    expect(violations).toEqual([]);
  });

  it('has zero undefined legacy CSS custom properties', () => {
    const violations: Array<{ file: string; match: string }> = [];
    for (const filePath of svelteFiles) {
      const content = readFileSync(filePath, 'utf8');
      for (const match of content.matchAll(LEGACY_CSS_VAR_REGEX)) {
        violations.push({
          file: relative(SRC_ROOT, filePath),
          match: match[0],
        });
      }
    }
    expect(violations).toEqual([]);
  });

  it('has zero warning emoji characters in Svelte templates', () => {
    const violations: string[] = [];
    for (const filePath of svelteFiles) {
      const content = readFileSync(filePath, 'utf8');
      if (content.includes('\u26a0')) {
        violations.push(relative(SRC_ROOT, filePath));
      }
    }
    expect(violations).toEqual([]);
  });

  it('has zero hardcoded Cyrillic strings outside comments in Svelte files', () => {
    const violations: Array<{ file: string; line: number; text: string }> = [];
    for (const filePath of svelteFiles) {
      const lines = readFileSync(filePath, 'utf8').split(/\r?\n/);
      lines.forEach((line, index) => {
        if (/[\u0400-\u04ff]/.test(line) && !/^\s*(?:\/\/|<!--|\*|\/\*)/.test(line)) {
          violations.push({
            file: relative(SRC_ROOT, filePath),
            line: index + 1,
            text: line.trim(),
          });
        }
      });
    }
    expect(violations).toEqual([]);
  });

  it('uses themed bits-ui <Tooltip> instead of native HTML title= attributes in Svelte templates', () => {
    const violations: Array<{ file: string; line: number; tag: string }> = [];
    // Matches `<tag ... title=...` across lines, while ignoring component props on Modal/Collapsible/EmptyState/CopyButton
    const tagRegex = /<([A-Za-z][A-Za-z0-9._-]*)[^>]*?\btitle\s*=/gs;
    const allowedComponents = new Set([
      'Modal',
      'ConfirmModal',
      'Collapsible',
      'EmptyState',
      'CopyButton',
    ]);

    for (const filePath of svelteFiles) {
      const content = readFileSync(filePath, 'utf8');
      for (const match of content.matchAll(tagRegex)) {
        const tag = match[1] ?? '';
        if (allowedComponents.has(tag)) continue;
        const line = content.slice(0, match.index ?? 0).split(/\r?\n/).length;
        violations.push({
          file: relative(SRC_ROOT, filePath),
          line,
          tag,
        });
      }
    }
    expect(violations).toEqual([]);
  });
});
