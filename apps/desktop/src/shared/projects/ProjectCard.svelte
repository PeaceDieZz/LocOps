<script lang="ts">
  import { t } from '../i18n/localizationService.svelte';
  import { navigationStore } from '../layout/navigation.svelte';
  import { Badge, Button, CopyButton, Icon, Tooltip, cn } from '../ui';
  import { resolveProjectColorCss } from './projectColors';
  import { resolveProjectIcon } from './projectIcons';
  import type { Project } from '../../types/domain';
  import type { Route } from '../../types/route';

  interface Props {
    project: Project;
    projectRoutes: Route[];
    collapsed: boolean;
    reorderAllowed: boolean;
    isReordering: boolean;
    isTogglingRoutes: boolean;
    isDraggingThis: boolean;
    dragOffsetY: number;
    isDropBefore: boolean;
    isDropAfter: boolean;
    onReorderPointerDown: (event: PointerEvent, projectId: string) => void;
    onToggleCollapsed: (projectId: string) => void;
    onToggleAllRoutes: (project: Project, enable: boolean) => void | Promise<void>;
    onEdit: (project: Project) => void;
    onDelete: (project: Project) => void;
  }

  let {
    project,
    projectRoutes,
    collapsed,
    reorderAllowed,
    isReordering,
    isTogglingRoutes,
    isDraggingThis,
    dragOffsetY,
    isDropBefore,
    isDropAfter,
    onReorderPointerDown,
    onToggleCollapsed,
    onToggleAllRoutes,
    onEdit,
    onDelete,
  }: Props = $props();

  const activeProjectRoutes = $derived(projectRoutes.filter((r) => r.status === 'Active').length);
  const accentColor = $derived(resolveProjectColorCss(project.icon_color));
  const watermarkCompact = $derived(collapsed || projectRoutes.length === 0);

  function formatDate(epochS: number): string {
    if (!epochS) return '—';
    const d = new Date(epochS * 1000);
    return d.toISOString().split('T')[0] ?? '—';
  }

  function formatPath(path: string, maxLength = 42): string {
    if (!path || path.length <= maxLength) return path;
    const start = path.slice(0, 19);
    const end = path.slice(-19);
    return `${start}...${end}`;
  }
</script>

<article
  data-testid="project-item"
  data-project-card-id={project.id}
  style:--project-accent={accentColor}
  style:transform={isDraggingThis ? `translateY(${dragOffsetY}px)` : undefined}
  class={cn(
    'relative overflow-hidden rounded-[var(--radius-lg)] border border-border bg-surface p-4 transition-colors duration-200 hover:border-[color-mix(in_srgb,var(--project-accent)_75%,var(--border-default))]',
    isDraggingThis && 'z-30 select-none border-accent opacity-95 shadow-[var(--shadow-lg)]',
    isDropBefore && 'border-t-2 border-t-accent ring-2 ring-accent/30',
    isDropAfter && 'border-b-2 border-b-accent ring-2 ring-accent/30'
  )}
>
  <!-- Colored Left Stripe -->
  <div
    aria-hidden="true"
    class="pointer-events-none absolute inset-y-0 left-0 w-[3px]"
    style:background-color={accentColor}
  ></div>

  <!-- Organic Bottom-Right Tilted Watermark Accent (adapts smoothly to collapsed/expanded height) -->
  <div
    aria-hidden="true"
    class={cn(
      'pointer-events-none absolute origin-bottom-right select-none -rotate-12 transition-[scale,opacity,right,bottom] duration-300 ease-out',
      watermarkCompact
        ? '-bottom-5 right-3 scale-55 opacity-[0.07]'
        : '-bottom-6 right-4 scale-100 opacity-[0.09]'
    )}
    style:color={accentColor}
  >
    <Icon name={resolveProjectIcon(project.icon)} size={168} strokeWidth={1.15} />
  </div>
  <div
    aria-hidden="true"
    class={cn(
      'pointer-events-none absolute -bottom-12 -right-10 size-52 origin-bottom-right rounded-full blur-2xl transition-[scale,opacity] duration-300 ease-out',
      watermarkCompact ? 'scale-70 opacity-[0.05]' : 'scale-100 opacity-[0.07]'
    )}
    style:background-color={accentColor}
  ></div>

  <div class="relative z-10 flex flex-col pl-1.5">
    <!-- Card Header Row -->
    <div class="flex items-start justify-between gap-3">
      <div class="flex min-w-0 flex-1 flex-col gap-1.5">
        <div class="flex flex-wrap items-center gap-2">
          {#if reorderAllowed}
            <button
              type="button"
              data-reorder-handle={project.id}
              disabled={isReordering}
              onpointerdown={(e) => onReorderPointerDown(e, project.id)}
              aria-label={t('projects.reorderHint')}
              class="inline-flex size-6 shrink-0 touch-none cursor-grab items-center justify-center rounded-[var(--radius-xs)] text-muted-fg transition-colors hover:bg-surface-hover hover:text-foreground active:cursor-grabbing disabled:opacity-45"
            >
              <Icon name="grip-vertical" size={14} />
            </button>
          {/if}
          <span class="truncate text-[16px] font-semibold text-foreground">
            {project.name}
          </span>
          <Badge variant={activeProjectRoutes > 0 ? 'success' : 'neutral'} size="sm">
            {t('projects.activeRoutes')}: {activeProjectRoutes}
          </Badge>
          {#if projectRoutes.length > 0}
            <Tooltip text={collapsed ? t('projects.expandRoutes') : t('projects.collapseRoutes')}>
              <button
                type="button"
                onclick={() => onToggleCollapsed(project.id)}
                aria-expanded={!collapsed}
                class="inline-flex h-6 items-center gap-1 rounded-[var(--radius-xs)] border border-border-subtle bg-background/80 px-2 text-[11px] font-medium text-secondary-fg transition-colors hover:border-border-hover hover:bg-surface-hover hover:text-foreground"
              >
                <Icon
                  name="chevron-right"
                  size={12}
                  class={cn(
                    'transition-transform duration-200 ease-out',
                    !collapsed && 'rotate-90'
                  )}
                />
                <span>
                  {t('projects.routesCountLabel', { count: projectRoutes.length })}
                </span>
              </button>
            </Tooltip>
          {/if}
        </div>

        <div class="flex flex-wrap items-center gap-2.5 text-xs text-muted-fg">
          {#if project.root_path}
            <div
              class="inline-flex max-w-full items-center gap-1.5 rounded-[var(--radius-xs)] border border-border-subtle bg-background px-2 py-0.5 font-mono text-[11px] text-secondary-fg"
            >
              <Icon name="folder" size={11} class="shrink-0 text-muted-fg" />
              <Tooltip text={project.root_path} position="top" class="min-w-0 max-w-full">
                <span class="truncate">{formatPath(project.root_path)}</span>
              </Tooltip>
              <CopyButton
                text={project.root_path}
                title={t('common.copyPath')}
                toastNotice={t('projects.copiedPath')}
              />
            </div>
            <span aria-hidden="true">•</span>
          {/if}
          <span>
            {t('projects.createdDate', { date: formatDate(project.created_at_epoch_s) })}
          </span>
        </div>
      </div>

      <div class="flex shrink-0 items-center gap-1">
        {#if projectRoutes.length > 0}
          {@const hasActive = activeProjectRoutes > 0}
          <Tooltip
            text={hasActive ? t('projects.disableAllRoutes') : t('projects.enableAllRoutes')}
          >
            <Button
              variant="ghost"
              size="icon"
              loading={isTogglingRoutes}
              onclick={() => void onToggleAllRoutes(project, !hasActive)}
              ariaLabel={hasActive ? t('projects.disableAllRoutes') : t('projects.enableAllRoutes')}
            >
              <Icon
                name={hasActive ? 'ban' : 'play'}
                size={14}
                class={hasActive ? 'text-warning-fg' : 'text-success-fg'}
              />
            </Button>
          </Tooltip>
        {/if}
        <Tooltip text={t('projects.editAction')}>
          <Button
            variant="ghost"
            size="icon"
            onclick={() => onEdit(project)}
            ariaLabel={t('projects.editAction')}
          >
            <Icon name="edit" size={14} />
          </Button>
        </Tooltip>
        <Tooltip text={t('projects.deleteConfirmAction')}>
          <Button
            variant="ghost"
            size="icon"
            onclick={() => onDelete(project)}
            ariaLabel={t('projects.deleteConfirmAction')}
          >
            <Icon name="trash" size={14} class="text-danger-fg" />
          </Button>
        </Tooltip>
      </div>
    </div>

    <!-- Adaptive Route Cards Grid (Animated CSS Grid Collapse) -->
    {#if projectRoutes.length > 0}
      <div
        class={cn(
          'grid transition-[grid-template-rows,opacity] duration-300 ease-out',
          collapsed ? 'grid-rows-[0fr] opacity-0' : 'grid-rows-[1fr] opacity-100'
        )}
      >
        <div class="overflow-hidden" inert={collapsed}>
          <div class="grid grid-cols-1 gap-2 pt-3 sm:grid-cols-2 lg:grid-cols-3">
            {#each projectRoutes as pr (pr.id)}
              <button
                type="button"
                onclick={() => navigationStore.navigateToRoute(pr.id)}
                class="group flex flex-col gap-1.5 rounded-[var(--radius-md)] border border-border-subtle bg-background/85 px-3 py-2.5 text-left transition-colors hover:border-border-hover hover:bg-surface-hover/70"
              >
                <div class="flex items-center justify-between gap-2">
                  <div class="flex min-w-0 items-center gap-2">
                    <span
                      class={cn(
                        'size-2 shrink-0 rounded-full',
                        pr.status === 'Active' ? 'bg-success-fg' : 'bg-muted-fg'
                      )}
                    ></span>
                    <span class="truncate font-mono text-xs font-semibold text-foreground">
                      {pr.domain}
                    </span>
                  </div>
                  <span
                    class={cn(
                      'shrink-0 rounded-[4px] border px-1.5 py-0.5 font-mono text-[10px] font-medium leading-none',
                      pr.tls_mode === 'Disabled'
                        ? 'border-border-subtle bg-surface text-muted-fg'
                        : 'border-success-border bg-success-bg text-success-fg'
                    )}
                  >
                    {pr.tls_mode === 'Disabled' ? 'HTTP' : 'HTTPS'}
                  </span>
                </div>
                <div class="flex items-center justify-between gap-2">
                  <span class="truncate font-mono text-[11px] tabular-nums text-muted-fg">
                    → {pr.target.host}:{pr.target.port}
                  </span>
                  <Icon
                    name="chevron-right"
                    size={12}
                    class="shrink-0 text-muted-fg opacity-60 transition-transform duration-150 group-hover:translate-x-0.5 group-hover:opacity-100"
                  />
                </div>
              </button>
            {/each}
          </div>
        </div>
      </div>
    {:else}
      <div class="pt-2.5 text-xs text-muted-fg">
        {t('projects.noBoundRoutes')} ·
        <button
          type="button"
          class="font-medium text-accent hover:underline"
          onclick={() => navigationStore.setView('routes')}
        >
          {t('common.add')}
        </button>
      </div>
    {/if}
  </div>
</article>
