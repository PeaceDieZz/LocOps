<script lang="ts">
  import { t } from '../i18n/localizationService.svelte';
  import { Badge, CopyButton, EmptyState, Icon, Tabs, cn } from '../ui';
  import type { BadgeVariant } from '../../types/tokens';
  import type { ConfigDiffReport, DiffChangeKind, LineDiffKind } from '../../types/gateway';

  interface Props {
    diff: ConfigDiffReport;
    testId?: string;
  }

  let { diff, testId = 'config-diff-viewer' }: Props = $props();

  let activeTab = $state<'structural' | 'caddyfile'>('structural');

  function badgeForChangeKind(kind: DiffChangeKind): BadgeVariant {
    switch (kind) {
      case 'added':
        return 'success';
      case 'removed':
        return 'danger';
      case 'modified':
        return 'warning';
    }
  }

  function prefixForChangeKind(kind: DiffChangeKind): string {
    switch (kind) {
      case 'added':
        return '+';
      case 'removed':
        return '-';
      case 'modified':
        return '~';
    }
  }

  function localizedFieldLabel(field: string): string {
    const key = `gateway.diff.field.${field}`;
    const translated = t(key);
    return translated === key ? field : translated;
  }

  function linePrefix(kind: LineDiffKind): string {
    switch (kind) {
      case 'added':
        return '+';
      case 'removed':
        return '-';
      case 'context':
        return ' ';
    }
  }
</script>

<div class="flex flex-col gap-3" data-testid={testId}>
  <!-- Summary Pill Bar -->
  <div class="flex flex-wrap items-center gap-1.5">
    {#if !diff.has_changes}
      <Badge variant="success" size="sm" dot>
        {t('gateway.diff.noChangesBadge')}
      </Badge>
    {:else}
      {#if diff.routes_added > 0}
        <Badge variant="success" size="sm">
          {t('gateway.diff.routesAdded', { count: diff.routes_added })}
        </Badge>
      {/if}
      {#if diff.routes_modified > 0}
        <Badge variant="warning" size="sm">
          {t('gateway.diff.routesModified', { count: diff.routes_modified })}
        </Badge>
      {/if}
      {#if diff.routes_removed > 0}
        <Badge variant="danger" size="sm">
          {t('gateway.diff.routesRemoved', { count: diff.routes_removed })}
        </Badge>
      {/if}
      {#if diff.projects_changed > 0}
        <Badge variant="info" size="sm">
          {t('gateway.diff.projectsChanged', { count: diff.projects_changed })}
        </Badge>
      {/if}
      {#if diff.domains_changed > 0}
        <Badge variant="info" size="sm">
          {t('gateway.diff.domainsChanged', { count: diff.domains_changed })}
        </Badge>
      {/if}
      {#if diff.caddyfile_lines_added > 0 || diff.caddyfile_lines_removed > 0}
        <Badge variant="neutral" size="sm">
          Caddyfile +{diff.caddyfile_lines_added} / -{diff.caddyfile_lines_removed}
        </Badge>
      {/if}
    {/if}

    {#if diff.redacted_headers_count > 0}
      <Badge variant="neutral" size="sm">
        <Icon name="shield" size={11} />
        <span>{t('gateway.diff.redactedNotice', { count: diff.redacted_headers_count })}</span>
      </Badge>
    {/if}
  </div>

  {#if !diff.has_changes}
    <EmptyState
      title={t('gateway.diff.noChangesTitle')}
      description={t('gateway.diff.noChangesDesc')}
      testId="config-diff-empty"
    >
      {#snippet icon()}
        <Icon name="check-circle" size={20} />
      {/snippet}
    </EmptyState>
  {:else}
    <!-- Mode Tabs -->
    <div class="flex flex-wrap items-center justify-between gap-2">
      <Tabs
        bind:activeId={activeTab}
        size="sm"
        variant="segmented"
        ariaLabel={t('gateway.diff.tabsLabel')}
        items={[
          { id: 'structural', label: t('gateway.diff.tabStructural') },
          { id: 'caddyfile', label: t('gateway.diff.tabCaddyfile') },
        ]}
      />

      {#if activeTab === 'caddyfile' && diff.unified_caddyfile_diff}
        <CopyButton text={diff.unified_caddyfile_diff} title={t('gateway.diff.copyUnified')} />
      {/if}
    </div>

    {#if activeTab === 'structural'}
      <div class="flex max-h-[380px] flex-col gap-3 overflow-y-auto pr-1">
        {#if diff.route_diffs.length > 0}
          <div class="flex flex-col gap-1.5">
            <span class="text-[11px] font-semibold tracking-wider text-muted-fg uppercase">
              {t('gateway.diff.sectionRoutes')}
            </span>
            <div class="flex flex-col gap-1.5">
              {#each diff.route_diffs as r (`${r.domain}-${r.change_kind}`)}
                <div
                  class="flex flex-col gap-1.5 rounded-[var(--radius-sm)] border border-border-subtle bg-background px-3 py-2 text-xs"
                >
                  <div class="flex flex-wrap items-center justify-between gap-2">
                    <div class="flex min-w-0 items-center gap-2">
                      <Badge variant={badgeForChangeKind(r.change_kind)} size="sm">
                        {prefixForChangeKind(r.change_kind)}
                        {t(`gateway.diff.kind.${r.change_kind}`)}
                      </Badge>
                      <code class="truncate font-mono font-medium text-foreground">{r.domain}</code>
                    </div>
                    <span class="font-mono text-[11px] text-muted-fg">
                      {#if r.change_kind === 'added'}
                        → {r.after_target ?? ''}
                      {:else if r.change_kind === 'removed'}
                        {r.before_target ?? ''}
                      {:else if r.before_target && r.after_target}
                        {r.before_target} → {r.after_target}
                      {/if}
                    </span>
                  </div>

                  {#if r.field_changes.length > 0}
                    <div class="flex flex-col gap-1 border-t border-border-subtle pt-1.5">
                      {#each r.field_changes as fc (fc.field)}
                        <div class="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
                          <span class="text-muted-fg">{localizedFieldLabel(fc.field)}:</span>
                          <span
                            class="rounded bg-danger-bg px-1.5 py-0.5 text-danger-fg line-through"
                          >
                            {fc.before}
                          </span>
                          <span class="text-muted-fg">→</span>
                          <span class="rounded bg-success-bg px-1.5 py-0.5 text-success-fg">
                            {fc.after}
                          </span>
                        </div>
                      {/each}
                    </div>
                  {/if}
                </div>
              {/each}
            </div>
          </div>
        {/if}

        {#if diff.project_diffs.length > 0}
          <div class="flex flex-col gap-1.5">
            <span class="text-[11px] font-semibold tracking-wider text-muted-fg uppercase">
              {t('gateway.diff.sectionProjects')}
            </span>
            <div class="flex flex-col gap-1.5">
              {#each diff.project_diffs as p (`${p.id}-${p.change_kind}`)}
                <div
                  class="flex flex-col gap-1.5 rounded-[var(--radius-sm)] border border-border-subtle bg-background px-3 py-2 text-xs"
                >
                  <div class="flex flex-wrap items-center gap-2">
                    <Badge variant={badgeForChangeKind(p.change_kind)} size="sm">
                      {prefixForChangeKind(p.change_kind)}
                      {t(`gateway.diff.kind.${p.change_kind}`)}
                    </Badge>
                    <Icon name="folder" size={13} class="text-muted-fg" />
                    <span class="font-medium text-foreground">{p.name}</span>
                  </div>
                  {#if p.field_changes.length > 0}
                    <div class="flex flex-col gap-1 border-t border-border-subtle pt-1.5">
                      {#each p.field_changes as fc (fc.field)}
                        <div class="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
                          <span class="text-muted-fg">{localizedFieldLabel(fc.field)}:</span>
                          <span class="rounded bg-danger-bg px-1.5 py-0.5 text-danger-fg">
                            {fc.before || '—'}
                          </span>
                          <span class="text-muted-fg">→</span>
                          <span class="rounded bg-success-bg px-1.5 py-0.5 text-success-fg">
                            {fc.after || '—'}
                          </span>
                        </div>
                      {/each}
                    </div>
                  {/if}
                </div>
              {/each}
            </div>
          </div>
        {/if}

        {#if diff.domain_diffs.length > 0}
          <div class="flex flex-col gap-1.5">
            <span class="text-[11px] font-semibold tracking-wider text-muted-fg uppercase">
              {t('gateway.diff.sectionDomains')}
            </span>
            <div class="flex flex-col gap-1.5">
              {#each diff.domain_diffs as d (`${d.domain}-${d.change_kind}`)}
                <div
                  class="flex flex-col gap-1.5 rounded-[var(--radius-sm)] border border-border-subtle bg-background px-3 py-2 text-xs"
                >
                  <div class="flex flex-wrap items-center gap-2">
                    <Badge variant={badgeForChangeKind(d.change_kind)} size="sm">
                      {prefixForChangeKind(d.change_kind)}
                      {t(`gateway.diff.kind.${d.change_kind}`)}
                    </Badge>
                    <Icon name="globe" size={13} class="text-muted-fg" />
                    <code class="font-mono text-foreground">{d.domain}</code>
                  </div>
                  {#if d.field_changes.length > 0}
                    <div class="flex flex-col gap-1 border-t border-border-subtle pt-1.5">
                      {#each d.field_changes as fc (fc.field)}
                        <div class="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
                          <span class="text-muted-fg">{localizedFieldLabel(fc.field)}:</span>
                          <span class="rounded bg-danger-bg px-1.5 py-0.5 text-danger-fg">
                            {fc.before || '—'}
                          </span>
                          <span class="text-muted-fg">→</span>
                          <span class="rounded bg-success-bg px-1.5 py-0.5 text-success-fg">
                            {fc.after || '—'}
                          </span>
                        </div>
                      {/each}
                    </div>
                  {/if}
                </div>
              {/each}
            </div>
          </div>
        {/if}

        {#if diff.route_diffs.length === 0 && diff.project_diffs.length === 0 && diff.domain_diffs.length === 0}
          <p class="m-0 text-xs text-muted-fg">{t('gateway.diff.onlyCaddyfileChanged')}</p>
        {/if}
      </div>
    {:else if diff.caddyfile_hunks.length === 0}
      <p class="m-0 py-3 text-xs text-muted-fg">{t('gateway.diff.noCaddyfileDiff')}</p>
    {:else}
      <div
        class="max-h-[380px] overflow-auto rounded-[var(--radius-md)] border border-border bg-background font-mono text-xs"
      >
        {#each diff.caddyfile_hunks as hunk, hIdx (`${hIdx}-${hunk.old_start}-${hunk.new_start}`)}
          <div
            class="border-b border-border-subtle bg-surface px-3 py-1 text-[11px] font-semibold text-muted-fg"
          >
            @@ -{hunk.old_start},{hunk.old_count} +{hunk.new_start},{hunk.new_count} @@
          </div>
          {#each hunk.lines as line, lIdx (`${hIdx}-${lIdx}`)}
            <div
              class={cn(
                'grid grid-cols-[2.5rem_2.5rem_1.25rem_minmax(0,1fr)] items-baseline border-b border-border-subtle/40 px-2 py-0.5 leading-5',
                line.kind === 'added' && 'bg-success-bg/50 text-success-fg',
                line.kind === 'removed' && 'bg-danger-bg/50 text-danger-fg',
                line.kind === 'context' && 'text-secondary-fg'
              )}
            >
              <span class="pr-2 text-right text-[10px] text-muted-fg select-none">
                {line.old_line ?? ''}
              </span>
              <span class="pr-2 text-right text-[10px] text-muted-fg select-none">
                {line.new_line ?? ''}
              </span>
              <span class="font-bold select-none">{linePrefix(line.kind)}</span>
              <span class="break-all whitespace-pre-wrap">{line.content || ' '}</span>
            </div>
          {/each}
        {/each}
      </div>
    {/if}
  {/if}
</div>
