<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import { invoke } from '@tauri-apps/api/core';
  import { t, formatAppError } from '../shared/i18n/localizationService.svelte';
  import {
    Badge,
    Button,
    ColorPickerPopover,
    CopyButton,
    EmptyState,
    Icon,
    Input,
    Modal,
    SearchInput,
    Skeleton,
    Tooltip,
    cn,
  } from '../shared/ui';
  import { notificationService } from '../shared/notifications/notificationService.svelte';
  import { routeService } from '../shared/routes/routeService.svelte';
  import { navigationStore } from '../shared/layout/navigation.svelte';
  import {
    PROJECT_COLOR_PRESETS,
    normalizeProjectColor,
    resolveColorInputHex,
    resolveProjectColorCss,
  } from '../shared/projects/projectColors';
  import type { Project } from '../types/domain';
  import type { IconName } from '../types/tokens';

  const COLLAPSED_STORAGE_KEY = 'locops_collapsed_projects';

  const PROJECT_ICONS: { id: IconName; label: string }[] = [
    { id: 'folder', label: 'Folder' },
    { id: 'globe', label: 'Web' },
    { id: 'server', label: 'Server' },
    { id: 'database', label: 'Database' },
    { id: 'terminal', label: 'CLI' },
    { id: 'file-code', label: 'Code' },
    { id: 'git-merge', label: 'Repo' },
    { id: 'shield', label: 'Security' },
    { id: 'key-round', label: 'Auth' },
    { id: 'activity', label: 'Telemetry' },
    { id: 'network', label: 'Network' },
    { id: 'settings', label: 'Service' },
    { id: 'box', label: 'Box' },
    { id: 'cpu', label: 'Compute' },
    { id: 'cloud', label: 'Cloud' },
    { id: 'layers', label: 'Stack' },
    { id: 'package', label: 'Package' },
    { id: 'rocket', label: 'Deploy' },
    { id: 'braces', label: 'JSON / API' },
    { id: 'webhook', label: 'Webhook' },
    { id: 'container', label: 'Container' },
    { id: 'hard-drive', label: 'Storage' },
    { id: 'smartphone', label: 'Mobile' },
    { id: 'layout-grid', label: 'Dashboard' },
    { id: 'flame', label: 'Hot App' },
    { id: 'zap', label: 'Fast Worker' },
    { id: 'bot', label: 'AI / Bot' },
    { id: 'mail', label: 'Mail' },
  ];

  const ALLOWED_ICON_SET = new Set<string>(PROJECT_ICONS.map((item) => item.id));

  function resolveProjectIcon(icon?: string | null): IconName {
    if (icon && ALLOWED_ICON_SET.has(icon)) {
      return icon as IconName;
    }
    return 'folder';
  }

  function loadCollapsedState(): Record<string, boolean> {
    if (typeof window === 'undefined') return {};
    try {
      const raw = localStorage.getItem(COLLAPSED_STORAGE_KEY);
      if (!raw) return {};
      const parsed = JSON.parse(raw) as unknown;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        return parsed as Record<string, boolean>;
      }
    } catch {
      // ignore invalid stored state
    }
    return {};
  }

  let projects = $state<Project[]>([]);
  let isLoadingProjects = $state(true);
  let searchQuery = $state('');
  let isCreating = $state(false);
  let isSubmitting = $state(false);
  let editingProject = $state<Project | null>(null);
  let newProjectName = $state('');
  let newProjectRootPath = $state('');
  let newProjectIcon = $state<IconName>('folder');
  let newProjectColor = $state<string>('accent');
  let collapsedProjects = $state<Record<string, boolean>>(loadCollapsedState());
  let togglingProjectIds = $state<Record<string, boolean>>({});
  let pickingFolder = $state(false);
  let pointerDrag = $state<{
    projectId: string;
    pointerId: number;
    startY: number;
    currentY: number;
    activated: boolean;
    originIndex: number;
    targetIndex: number;
    cardMidpoints: number[];
  } | null>(null);
  let isReordering = $state(false);
  let errorMessage = $state<string | null>(null);
  let projectToDelete = $state<Project | null>(null);

  let routes = $derived(routeService.routes);
  let activeRoutesCount = $derived(routes.filter((r) => r.status === 'Active').length);
  const routesToDelete = $derived(projectToDelete ? getProjectRoutes(projectToDelete.id) : []);
  const reorderAllowed = $derived(!searchQuery.trim() && projects.length > 1);
  const isCustomProjectColor = $derived(
    !PROJECT_COLOR_PRESETS.some((preset) => preset.id === normalizeProjectColor(newProjectColor))
  );

  async function persistProjectOrder(
    nextOrder: Project[],
    previousOrder: Project[]
  ): Promise<void> {
    projects = nextOrder;
    isReordering = true;
    try {
      const saved = await invoke<Project[]>('storage_reorder_projects', {
        orderedIds: nextOrder.map((p) => p.id),
      });
      projects = saved;
      notificationService.success(t('projects.toast.reordered'));
    } catch (err) {
      projects = previousOrder;
      notificationService.error(t('projects.error.reorderFailed'), formatAppError(err));
    } finally {
      isReordering = false;
    }
  }

  function handleWindowPointerMove(event: PointerEvent): void {
    if (!pointerDrag || event.pointerId !== pointerDrag.pointerId) return;
    const deltaY = event.clientY - pointerDrag.startY;
    const activated = pointerDrag.activated || Math.abs(deltaY) >= 4;
    if (activated && !pointerDrag.activated && typeof document !== 'undefined') {
      document.body.style.userSelect = 'none';
      document.body.style.cursor = 'grabbing';
    }

    const originIdx = pointerDrag.originIndex;
    const targetIdx = pointerDrag.cardMidpoints.reduce(
      (count, mid, idx) => (idx !== originIdx && event.clientY > mid ? count + 1 : count),
      0
    );

    pointerDrag = {
      ...pointerDrag,
      currentY: event.clientY,
      activated,
      targetIndex: targetIdx,
    };
  }

  function cleanupPointerDrag(): void {
    if (typeof window !== 'undefined') {
      window.removeEventListener('pointermove', handleWindowPointerMove);
      window.removeEventListener('pointerup', handleWindowPointerUp);
      window.removeEventListener('pointercancel', handleWindowPointerCancel);
      window.removeEventListener('keydown', handleWindowDragKeyDown);
    }
    if (typeof document !== 'undefined') {
      document.body.style.userSelect = '';
      document.body.style.cursor = '';
    }
    pointerDrag = null;
  }

  function handleWindowPointerUp(event: PointerEvent): void {
    if (!pointerDrag || event.pointerId !== pointerDrag.pointerId) return;
    const current = pointerDrag;
    cleanupPointerDrag();

    if (current.activated && current.targetIndex !== current.originIndex) {
      const previous = [...projects];
      const next = [...projects];
      const [moved] = next.splice(current.originIndex, 1);
      if (!moved) return;
      next.splice(current.targetIndex, 0, moved);
      void persistProjectOrder(next, previous);
    }
  }

  function handleWindowPointerCancel(event: PointerEvent): void {
    if (!pointerDrag || event.pointerId !== pointerDrag.pointerId) return;
    cleanupPointerDrag();
  }

  function handleWindowDragKeyDown(event: KeyboardEvent): void {
    if (event.key === 'Escape' && pointerDrag) {
      event.preventDefault();
      cleanupPointerDrag();
    }
  }

  function handleReorderPointerDown(event: PointerEvent, projectId: string): void {
    if (event.button !== 0 || !reorderAllowed || isReordering) return;
    event.preventDefault();
    event.stopPropagation();

    const originIndex = projects.findIndex((p) => p.id === projectId);
    if (originIndex < 0) return;

    const cards = Array.from(document.querySelectorAll<HTMLElement>('[data-project-card-id]'));
    const cardMidpoints = cards.map((el) => {
      const rect = el.getBoundingClientRect();
      return rect.top + rect.height / 2;
    });

    const handleEl = event.currentTarget as HTMLElement | null;
    if (handleEl && typeof handleEl.setPointerCapture === 'function') {
      try {
        handleEl.setPointerCapture(event.pointerId);
      } catch {
        // Ignore synthetic or detached targets in non-DOM test envs
      }
    }

    cleanupPointerDrag();
    pointerDrag = {
      projectId,
      pointerId: event.pointerId,
      startY: event.clientY,
      currentY: event.clientY,
      activated: false,
      originIndex,
      targetIndex: originIndex,
      cardMidpoints,
    };

    if (typeof window !== 'undefined') {
      window.addEventListener('pointermove', handleWindowPointerMove);
      window.addEventListener('pointerup', handleWindowPointerUp);
      window.addEventListener('pointercancel', handleWindowPointerCancel);
      window.addEventListener('keydown', handleWindowDragKeyDown);
    }
  }

  onDestroy(() => {
    cleanupPointerDrag();
  });

  async function pickProjectFolder(): Promise<void> {
    if (pickingFolder) return;
    pickingFolder = true;
    try {
      const selected = await invoke<string | null>('storage_pick_project_folder', {
        initialPath: newProjectRootPath.trim() || null,
      });
      if (selected) {
        newProjectRootPath = selected;
      }
    } catch (err) {
      notificationService.error(t('projects.error.operationFailed'), formatAppError(err));
    } finally {
      pickingFolder = false;
    }
  }

  async function toggleAllProjectRoutes(project: Project, enable: boolean): Promise<void> {
    if (togglingProjectIds[project.id]) return;
    togglingProjectIds = { ...togglingProjectIds, [project.id]: true };
    try {
      await routeService.toggleProjectRoutes(project.id, enable, true);
      notificationService.success(
        enable
          ? t('projects.allRoutesEnabled', { name: project.name })
          : t('projects.allRoutesDisabled', { name: project.name })
      );
    } catch (err) {
      notificationService.error(t('projects.error.operationFailed'), formatAppError(err));
    } finally {
      togglingProjectIds = { ...togglingProjectIds, [project.id]: false };
    }
  }

  function getProjectRoutes(projectId: string) {
    return routes.filter((r) => r.project_id === projectId);
  }

  function isProjectCollapsed(projectId: string): boolean {
    return Boolean(collapsedProjects[projectId]);
  }

  function toggleProjectCollapsed(projectId: string): void {
    const next = {
      ...collapsedProjects,
      [projectId]: !collapsedProjects[projectId],
    };
    collapsedProjects = next;
    if (typeof window !== 'undefined') {
      try {
        localStorage.setItem(COLLAPSED_STORAGE_KEY, JSON.stringify(next));
      } catch {
        // ignore storage failures
      }
    }
  }

  const filteredProjects = $derived(
    projects.filter((p) => {
      if (!searchQuery.trim()) return true;
      const q = searchQuery.toLowerCase();
      return (
        p.name.toLowerCase().includes(q) || (p.root_path && p.root_path.toLowerCase().includes(q))
      );
    })
  );

  async function loadProjects(): Promise<void> {
    isLoadingProjects = true;
    try {
      const result = await invoke<Project[]>('storage_list_projects');
      projects = result;
      errorMessage = null;
    } catch (err) {
      errorMessage = formatAppError(err);
    } finally {
      isLoadingProjects = false;
    }
  }

  async function saveProject(): Promise<void> {
    const trimmed = newProjectName.trim();
    if (!trimmed) {
      errorMessage = t('errors.VALIDATION_FAILED');
      return;
    }

    const normalizedPath = newProjectRootPath.trim() || null;
    const normalizedColor = normalizeProjectColor(newProjectColor);

    try {
      isSubmitting = true;
      if (editingProject) {
        await invoke('storage_update_project', {
          id: editingProject.id,
          name: trimmed,
          rootPath: normalizedPath,
          icon: newProjectIcon,
          iconColor: normalizedColor,
        });
      } else {
        await invoke('storage_create_project', {
          name: trimmed,
          rootPath: normalizedPath,
          icon: newProjectIcon,
          iconColor: normalizedColor,
        });
      }
      const wasEditing = Boolean(editingProject);
      editingProject = null;
      newProjectName = '';
      newProjectRootPath = '';
      newProjectIcon = 'folder';
      newProjectColor = 'accent';
      isCreating = false;
      errorMessage = null;
      await loadProjects();
      notificationService.success(
        wasEditing ? t('projects.updated') : t('projects.created'),
        trimmed,
        notificationService.settings.notify_project_events
      );
    } catch (err) {
      errorMessage = formatAppError(err);
      notificationService.error(t('projects.error.operationFailed'), errorMessage);
    } finally {
      isSubmitting = false;
    }
  }

  function requestDeleteProject(project: Project): void {
    projectToDelete = project;
  }

  function cancelDeleteProject(): void {
    projectToDelete = null;
  }

  async function confirmDeleteProject(): Promise<void> {
    if (!projectToDelete) return;
    const project = projectToDelete;
    projectToDelete = null;

    try {
      await invoke('storage_delete_project', { id: project.id });
      await Promise.all([loadProjects(), routeService.loadRoutes()]);
      notificationService.info(
        t('projects.deleted'),
        undefined,
        notificationService.settings.notify_project_events
      );
    } catch (err) {
      errorMessage = formatAppError(err);
      notificationService.error(t('projects.error.operationFailed'), errorMessage);
    }
  }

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

  function openCreateDialog(): void {
    editingProject = null;
    newProjectName = '';
    newProjectRootPath = '';
    newProjectIcon = 'folder';
    newProjectColor = 'accent';
    errorMessage = null;
    isCreating = true;
  }

  function openEditDialog(project: Project): void {
    editingProject = project;
    newProjectName = project.name;
    newProjectRootPath = project.root_path ?? '';
    newProjectIcon = resolveProjectIcon(project.icon);
    newProjectColor = normalizeProjectColor(project.icon_color);
    errorMessage = null;
    isCreating = true;
  }

  onMount(() => {
    void loadProjects();
    void routeService.loadRoutes();
  });
</script>

<div
  class="h-full w-full overflow-y-auto px-6 py-6 lg:px-8"
  role="tabpanel"
  id="panel-projects"
  aria-labelledby="tab-projects"
>
  <div class="mx-auto flex max-w-[1160px] flex-col gap-5 pb-10">
    <!-- View Header -->
    <header
      class="flex flex-wrap items-start justify-between gap-4 border-b border-border-subtle pb-4"
    >
      <div class="flex min-w-0 flex-col gap-1">
        <div class="flex flex-wrap items-center gap-2.5">
          <h1 class="m-0 text-2xl font-bold tracking-tight text-foreground">
            {t('projects.title')}
          </h1>
          <Badge variant="neutral" size="sm" pill>{projects.length}</Badge>
          <Badge variant="info" size="sm" pill>
            {activeRoutesCount}
            {t('projects.activeRoutes')}
          </Badge>
        </div>
        <p class="m-0 text-sm text-secondary-fg">{t('projects.description')}</p>
      </div>

      <div class="flex flex-wrap items-center gap-2">
        {#if projects.length > 0}
          <SearchInput
            bind:value={searchQuery}
            size="sm"
            placeholder={t('projects.searchPlaceholder')}
          />
        {/if}
        <Button variant="soft" size="sm" testId="create-project-toggle" onclick={openCreateDialog}>
          <Icon name="plus" size={13} />
          <span>{t('projects.create')}</span>
        </Button>
      </div>
    </header>

    {#if !isCreating && errorMessage}
      <div
        role="alert"
        class="rounded-[var(--radius-md)] border border-danger-border bg-danger-bg px-4 py-2.5 text-[13px] text-danger-fg"
      >
        {errorMessage}
      </div>
    {/if}

    <!-- Projects List -->
    {#if isLoadingProjects && projects.length === 0}
      <div class="flex flex-col gap-3" aria-busy="true">
        <Skeleton height="112px" rounded="var(--radius-lg)" />
        <Skeleton height="112px" rounded="var(--radius-lg)" />
        <Skeleton height="112px" rounded="var(--radius-lg)" />
      </div>
    {:else if projects.length === 0}
      <EmptyState
        title={t('projects.emptyTitle')}
        description={t('projects.emptyDesc')}
        actionLabel={t('projects.create')}
        action={openCreateDialog}
        testId="empty-projects"
      >
        {#snippet icon()}
          <Icon name="folder" size={22} />
        {/snippet}
      </EmptyState>
    {:else if filteredProjects.length === 0}
      <div
        class="flex flex-col items-center justify-center gap-2 rounded-[var(--radius-md)] border border-border-subtle bg-surface px-5 py-8 text-center"
      >
        <p class="m-0 text-sm font-semibold text-foreground">{t('projects.searchEmptyTitle')}</p>
        <p class="m-0 mb-2 text-[13px] text-muted-fg">
          {t('projects.searchEmptyDesc', { query: searchQuery })}
        </p>
        <Button variant="outline" size="sm" onclick={() => (searchQuery = '')}>
          {t('projects.clearSearch')}
        </Button>
      </div>
    {:else}
      <div class="flex flex-col gap-3.5">
        {#each filteredProjects as project, index (project.id)}
          {@const projectRoutes = getProjectRoutes(project.id)}
          {@const activeProjectRoutes = projectRoutes.filter((r) => r.status === 'Active').length}
          {@const collapsed = isProjectCollapsed(project.id)}
          {@const accentColor = resolveProjectColorCss(project.icon_color)}
          {@const watermarkCompact = collapsed || projectRoutes.length === 0}
          {@const isDraggingThis = Boolean(
            pointerDrag?.activated && pointerDrag.projectId === project.id
          )}
          {@const dragOffsetY =
            isDraggingThis && pointerDrag ? pointerDrag.currentY - pointerDrag.startY : 0}
          {@const isDropBefore = Boolean(
            pointerDrag?.activated &&
            pointerDrag.targetIndex < pointerDrag.originIndex &&
            index === pointerDrag.targetIndex
          )}
          {@const isDropAfter = Boolean(
            pointerDrag?.activated &&
            pointerDrag.targetIndex > pointerDrag.originIndex &&
            index === pointerDrag.targetIndex
          )}
          <article
            data-testid="project-item"
            data-project-card-id={project.id}
            style:--project-accent={accentColor}
            style:transform={isDraggingThis ? `translateY(${dragOffsetY}px)` : undefined}
            class={cn(
              'relative overflow-hidden rounded-[var(--radius-lg)] border border-border bg-surface p-4 transition-colors duration-200 hover:border-[color-mix(in_srgb,var(--project-accent)_75%,var(--border-default))]',
              isDraggingThis &&
                'z-30 select-none border-accent opacity-95 shadow-[var(--shadow-lg)]',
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
                        onpointerdown={(e) => handleReorderPointerDown(e, project.id)}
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
                      <Tooltip
                        text={collapsed ? t('projects.expandRoutes') : t('projects.collapseRoutes')}
                      >
                        <button
                          type="button"
                          onclick={() => toggleProjectCollapsed(project.id)}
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
                      text={hasActive
                        ? t('projects.disableAllRoutes')
                        : t('projects.enableAllRoutes')}
                    >
                      <Button
                        variant="ghost"
                        size="icon"
                        loading={Boolean(togglingProjectIds[project.id])}
                        onclick={() => void toggleAllProjectRoutes(project, !hasActive)}
                        ariaLabel={hasActive
                          ? t('projects.disableAllRoutes')
                          : t('projects.enableAllRoutes')}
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
                      onclick={() => openEditDialog(project)}
                      ariaLabel={t('projects.editAction')}
                    >
                      <Icon name="edit" size={14} />
                    </Button>
                  </Tooltip>
                  <Tooltip text={t('projects.deleteConfirmAction')}>
                    <Button
                      variant="ghost"
                      size="icon"
                      onclick={() => requestDeleteProject(project)}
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
                              <span
                                class="truncate font-mono text-xs font-semibold text-foreground"
                              >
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
        {/each}
      </div>
    {/if}
  </div>
</div>

<!-- Create / Edit Project Modal -->
<Modal
  bind:open={isCreating}
  title={editingProject ? t('projects.editTitle') : t('projects.createTitle')}
  size="md"
  testId="create-project-form"
  onclose={() => {
    editingProject = null;
    errorMessage = null;
  }}
>
  <div class="flex flex-col gap-3.5">
    {#if errorMessage}
      <div
        role="alert"
        class="flex items-center gap-2 rounded-[var(--radius-sm)] border border-danger-border bg-danger-bg px-3 py-2 text-xs text-danger-fg"
      >
        <Icon name="alert-triangle" size={14} class="shrink-0" />
        <span>{errorMessage}</span>
      </div>
    {/if}

    <!-- Live Card Appearance Preview -->
    <div class="flex flex-col gap-1.5">
      <span class="text-xs font-medium text-secondary-fg">{t('projects.previewLabel')}</span>
      <div
        class="relative overflow-hidden rounded-[var(--radius-md)] border border-border bg-background px-4 py-3"
      >
        <div
          aria-hidden="true"
          class="pointer-events-none absolute inset-y-0 left-0 w-[3px]"
          style:background-color={resolveProjectColorCss(newProjectColor)}
        ></div>
        <div
          aria-hidden="true"
          class="pointer-events-none absolute -bottom-4 right-2 select-none -rotate-12 opacity-[0.12]"
          style:color={resolveProjectColorCss(newProjectColor)}
        >
          <Icon name={newProjectIcon} size={78} strokeWidth={1.2} />
        </div>
        <div class="relative z-10 flex flex-col gap-1 pl-1">
          <div class="flex flex-wrap items-center gap-2">
            <span class="truncate text-sm font-semibold text-foreground">
              {newProjectName.trim() || t('projects.namePlaceholder')}
            </span>
            <Badge variant="neutral" size="sm">
              {t('projects.routesCountLabel', {
                count: editingProject ? getProjectRoutes(editingProject.id).length : 0,
              })}
            </Badge>
          </div>
          {#if newProjectRootPath.trim()}
            <span class="truncate font-mono text-[11px] text-muted-fg">
              {formatPath(newProjectRootPath.trim())}
            </span>
          {/if}
        </div>
      </div>
    </div>

    <Input
      id="proj-name-input"
      label={t('projects.nameLabel')}
      placeholder={t('projects.namePlaceholder')}
      bind:value={newProjectName}
    />
    <div class="flex items-end gap-2">
      <div class="min-w-0 flex-1">
        <Input
          id="proj-path-input"
          mono
          label={t('projects.pathLabel')}
          placeholder={t('projects.pathPlaceholder')}
          bind:value={newProjectRootPath}
        />
      </div>
      <Tooltip text={t('projects.browseFolder')}>
        <Button
          variant="secondary"
          size="md"
          loading={pickingFolder}
          ariaLabel={t('projects.browseFolder')}
          onclick={() => void pickProjectFolder()}
        >
          <Icon name="folder" size={14} />
          <span>{t('projects.browseBtn')}</span>
        </Button>
      </Tooltip>
    </div>

    <!-- Icon Color Picker -->
    <div class="flex flex-col gap-1.5">
      <span class="text-xs font-medium text-secondary-fg">{t('projects.iconColorLabel')}</span>
      <div class="flex flex-wrap items-center gap-2">
        {#each PROJECT_COLOR_PRESETS as preset (preset.id)}
          {@const selected = normalizeProjectColor(newProjectColor) === preset.id}
          <Tooltip text={preset.label}>
            <button
              type="button"
              aria-label={preset.label}
              aria-pressed={selected}
              onclick={() => (newProjectColor = preset.id)}
              class={cn(
                'flex size-[28px] shrink-0 aspect-square items-center justify-center rounded-full border p-0 transition-all',
                selected
                  ? 'border-foreground ring-2 ring-accent/35 ring-offset-1 ring-offset-surface'
                  : 'border-border-subtle hover:scale-110 hover:border-border-hover'
              )}
              style:background-color={preset.cssColor}
            ></button>
          </Tooltip>
        {/each}

        <ColorPickerPopover
          value={resolveColorInputHex(newProjectColor)}
          isActive={isCustomProjectColor}
          label={t('projects.customColorLabel')}
          onchange={(hex) => {
            newProjectColor = hex;
          }}
        />
      </div>
    </div>

    <!-- 28 Curated Icons Picker -->
    <div class="flex flex-col gap-1.5">
      <span class="text-xs font-medium text-secondary-fg">{t('projects.iconLabel')}</span>
      <div
        class="grid max-h-48 grid-cols-7 gap-1.5 overflow-y-auto rounded-[var(--radius-sm)] border border-border-subtle bg-background/50 p-1.5"
        role="radiogroup"
        aria-label={t('projects.iconLabel')}
      >
        {#each PROJECT_ICONS as iconItem (iconItem.id)}
          {@const selected = newProjectIcon === iconItem.id}
          <Tooltip text={iconItem.label}>
            <button
              type="button"
              role="radio"
              aria-checked={selected}
              aria-label={iconItem.label}
              onclick={() => (newProjectIcon = iconItem.id)}
              class={cn(
                'flex h-8.5 w-full items-center justify-center rounded-[var(--radius-sm)] border transition-colors',
                selected
                  ? 'border-accent bg-accent-subtle text-foreground'
                  : 'border-border-subtle bg-background text-muted-fg hover:border-border-hover hover:bg-surface-hover hover:text-foreground'
              )}
              style:color={selected ? resolveProjectColorCss(newProjectColor) : undefined}
            >
              <Icon name={iconItem.id} size={15} />
            </button>
          </Tooltip>
        {/each}
      </div>
    </div>
  </div>

  {#snippet footer()}
    <Button
      variant="secondary"
      onclick={() => {
        isCreating = false;
        editingProject = null;
        errorMessage = null;
      }}
    >
      {t('projects.cancel')}
    </Button>
    <Button variant="primary" onclick={saveProject} disabled={isSubmitting} loading={isSubmitting}>
      {isSubmitting ? t('common.saving') : t('projects.saveButton')}
    </Button>
  {/snippet}
</Modal>

<!-- Delete Confirmation Modal -->
{#if projectToDelete}
  <Modal
    title={t('projects.deleteConfirmTitle')}
    open={true}
    onclose={cancelDeleteProject}
    size="sm"
  >
    <div class="flex flex-col gap-3">
      <p class="m-0 text-[13px] leading-relaxed text-secondary-fg">
        {t('projects.deleteConfirmDesc', { name: projectToDelete.name })}
      </p>

      {#if routesToDelete.length > 0}
        <div
          role="alert"
          class="flex items-start gap-2.5 rounded-[var(--radius-md)] border border-warning-border bg-warning-bg px-3.5 py-2.5 text-xs leading-relaxed text-warning-fg"
        >
          <Icon name="alert-triangle" size={15} class="mt-0.5 shrink-0" />
          <div class="flex min-w-0 flex-1 flex-col gap-1.5">
            <span>
              {t('projects.deleteConfirmRoutesWarning', { count: routesToDelete.length })}
            </span>
            <div class="flex flex-wrap items-center gap-1">
              {#each routesToDelete.slice(0, 5) as route (route.id)}
                <code
                  class="rounded-[var(--radius-xs)] border border-warning-border/60 bg-background/70 px-1.5 py-0.5 font-mono text-[11px] text-foreground"
                >
                  {route.domain}
                </code>
              {/each}
              {#if routesToDelete.length > 5}
                <span class="text-[11px] font-medium">
                  {t('projects.deleteConfirmRoutesMore', { count: routesToDelete.length - 5 })}
                </span>
              {/if}
            </div>
          </div>
        </div>
      {/if}
    </div>
    {#snippet footer()}
      <Button variant="secondary" onclick={cancelDeleteProject}>
        {t('projects.cancel')}
      </Button>
      <Button variant="danger" onclick={confirmDeleteProject}>
        {t('projects.deleteConfirmAction')}
      </Button>
    {/snippet}
  </Modal>
{/if}
