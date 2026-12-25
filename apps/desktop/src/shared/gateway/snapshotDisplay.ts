import type { SnapshotRollbackOutcome } from '../../types/gateway';

type TranslateFn = (key: string, params?: Record<string, string | number>) => string;

const EXACT_SYSTEM_NOTE_KEYS: Record<string, string> = {
  'Initial configuration baseline': 'gateway.history.note.initial',
  'Synchronized routes with Caddy': 'gateway.history.note.syncedRoutes',
  'Applied Gateway configuration': 'gateway.history.note.appliedGateway',
  'Imported Caddy configuration': 'gateway.history.note.importedConfig',
  'Automatic checkpoint before backup restore': 'gateway.history.note.beforeBackupRestore',
  'Restored from LocOps backup bundle': 'gateway.history.note.restoredBackup',
};

/**
 * Translates well-known backend-generated English snapshot notes into the active UI locale,
 * while returning user-authored custom notes unchanged.
 */
export function formatSnapshotNote(
  note: string | null | undefined,
  translate: TranslateFn
): string {
  if (!note) return '';
  const trimmed = note.trim();
  if (!trimmed) return '';

  const exactKey = EXACT_SYSTEM_NOTE_KEYS[trimmed];
  if (exactKey) {
    return translate(exactKey);
  }

  let match = /^Created route (.+)$/.exec(trimmed);
  if (match?.[1]) {
    return translate('gateway.history.note.createdRoute', { domain: match[1] });
  }

  match = /^Updated route (.+)$/.exec(trimmed);
  if (match?.[1]) {
    return translate('gateway.history.note.updatedRoute', { domain: match[1] });
  }

  match = /^Deleted route (.+)$/.exec(trimmed);
  if (match?.[1]) {
    return translate('gateway.history.note.deletedRoute', { domain: match[1] });
  }

  match = /^Deleted project (.+) \((\d+) routes\)$/.exec(trimmed);
  if (match?.[1] && match?.[2]) {
    return translate('gateway.history.note.deletedProject', {
      name: match[1],
      count: Number(match[2]),
    });
  }

  match = /^Applied saved configuration '(.+)'$/.exec(trimmed);
  if (match?.[1]) {
    return translate('gateway.history.note.appliedSaved', { name: match[1] });
  }

  match = /^Saved before applying profile '(.+)'$/.exec(trimmed);
  if (match?.[1]) {
    return translate('gateway.history.note.beforeApplySaved', { name: match[1] });
  }

  match = /^Saved automatically before rollback to #([a-fA-F0-9]+)$/.exec(trimmed);
  if (match?.[1]) {
    return translate('gateway.history.note.beforeRollback', { hash: match[1] });
  }

  match = /^Checkpoint before restoring #([a-fA-F0-9]+)$/.exec(trimmed);
  if (match?.[1]) {
    return translate('gateway.history.note.checkpointBeforeRollback', { hash: match[1] });
  }

  return note;
}

/**
 * Formats rollback / saved-config outcome toast descriptions cleanly in the active UI locale.
 */
export function formatRollbackOutcomeMessage(
  outcome: Pick<
    SnapshotRollbackOutcome,
    'restored_routes_count' | 'active_routes_count' | 'caddy_applied'
  >,
  translate: TranslateFn
): string {
  if (outcome.caddy_applied) {
    return translate('gateway.rollbackOutcomeApplied', {
      total: outcome.restored_routes_count,
      active: outcome.active_routes_count,
    });
  }
  return translate('gateway.rollbackOutcomeSavedOnly', {
    total: outcome.restored_routes_count,
  });
}

export interface ParsedPreservedDirective {
  scope: string | null;
  directive: string;
}

/**
 * Parses internal preserved directive strings (`@global: ...` or `@site(domain): ...`) into clean
 * display entries and drops stray standalone brace lines (`{` / `}`).
 */
export function parsePreservedDirective(raw: string): ParsedPreservedDirective | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed === '{' || trimmed === '}') {
    return null;
  }

  if (trimmed.startsWith('@global:')) {
    const body = trimmed.slice('@global:'.length).trim();
    if (!body || body === '{' || body === '}') {
      return null;
    }
    return { scope: 'global', directive: body };
  }

  if (trimmed.startsWith('@site(')) {
    const closeIdx = trimmed.indexOf('):');
    if (closeIdx > '@site('.length) {
      const domain = trimmed.slice('@site('.length, closeIdx).trim();
      const body = trimmed.slice(closeIdx + 2).trim();
      if (!body || body === '{' || body === '}') {
        return null;
      }
      return { scope: domain || null, directive: body };
    }
  }

  return { scope: null, directive: trimmed };
}

/**
 * Formats preserved directives into clean display items for Inspect / Import Preview UI.
 */
export function formatPreservedDirectives(rawList: string[]): ParsedPreservedDirective[] {
  const out: ParsedPreservedDirective[] = [];
  for (const raw of rawList) {
    const parsed = parsePreservedDirective(raw);
    if (parsed) {
      out.push(parsed);
    }
  }
  return out;
}

const KNOWN_TRIGGER_KINDS = new Set([
  'initial',
  'apply',
  'import',
  'route_change',
  'pre_rollback',
  'pre_restore',
  'backup_restore',
  'rollback',
  'manual',
]);

/**
 * Formats a Unix epoch timestamp (seconds) in the active UI locale.
 */
export function formatGatewayLocalTime(epochS: number, locale?: string): string {
  if (!epochS) return '—';
  return new Intl.DateTimeFormat(locale || undefined, {
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  }).format(new Date(epochS * 1000));
}

/**
 * Translates well-known snapshot trigger kinds via localization, falling back to the raw string.
 */
export function getSnapshotTriggerLabel(kind: string, translate: TranslateFn): string {
  if (KNOWN_TRIGGER_KINDS.has(kind)) {
    return translate(`gateway.history.trigger.${kind}`);
  }
  return kind;
}
