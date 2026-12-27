<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import { t, formatAppError } from '../shared/i18n/localizationService.svelte';
  import { Badge, Button, EmptyState, Icon, SearchInput, Skeleton } from '../shared/ui';
  import { notificationService } from '../shared/notifications/notificationService.svelte';
  import { projectService } from '../shared/projects/projectService.svelte';
  import { routeService } from '../shared/routes/routeService.svelte';
  import { normalizeProjectColor } from '../shared/projects/projectColors';
  import { resolveProjectIcon } from '../shared/projects/projectIcons';
  import ProjectCard from '../shared/projects/ProjectCard.svelte';
  import ProjectFormModal from '../shared/projects/ProjectFormModal.svelte';
  import ProjectDeleteModal from '../shared/projects/ProjectDeleteModal.svelte';
  import type { Project } from '../types/domain';
  import type { IconName } from '../types/tokens';

  const COLLAPSED_STORAGE_KEY = 'locops_collapsed_projects';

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

  async function persistProjectOrder(
    nextOrder: Project[],
    previousOrder: Project[]
  ): Promise<void> {
    projects = nextOrder;
    isReordering = true;
    try {
      const saved = await projectService.reorderProjects(nextOrder.map((p) => p.id));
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
      const selected = await projectService.pickProjectFolder(newProjectRootPath.trim() || null);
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
      const result = await projectService.listProjects();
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
        await projectService.updateProject({
          id: editingProject.id,
          name: trimmed,
          rootPath: normalizedPath,
          icon: newProjectIcon,
          iconColor: normalizedColor,
        });
      } else {
        await projectService.createProject({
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
      await projectService.deleteProject(project.id);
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
          {@const collapsed = isProjectCollapsed(project.id)}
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
          <ProjectCard
            {project}
            {projectRoutes}
            {collapsed}
            {reorderAllowed}
            {isReordering}
            isTogglingRoutes={Boolean(togglingProjectIds[project.id])}
            {isDraggingThis}
            {dragOffsetY}
            {isDropBefore}
            {isDropAfter}
            onReorderPointerDown={handleReorderPointerDown}
            onToggleCollapsed={toggleProjectCollapsed}
            onToggleAllRoutes={toggleAllProjectRoutes}
            onEdit={openEditDialog}
            onDelete={requestDeleteProject}
          />
        {/each}
      </div>
    {/if}
  </div>
</div>

<ProjectFormModal
  bind:open={isCreating}
  {editingProject}
  editingRoutesCount={editingProject ? getProjectRoutes(editingProject.id).length : 0}
  bind:projectName={newProjectName}
  bind:projectRootPath={newProjectRootPath}
  bind:projectIcon={newProjectIcon}
  bind:projectColor={newProjectColor}
  {errorMessage}
  {pickingFolder}
  {isSubmitting}
  onpickfolder={() => void pickProjectFolder()}
  onsave={saveProject}
  oncancel={() => {
    isCreating = false;
    editingProject = null;
    errorMessage = null;
  }}
/>

{#if projectToDelete}
  <ProjectDeleteModal
    project={projectToDelete}
    {routesToDelete}
    oncancel={cancelDeleteProject}
    onconfirm={confirmDeleteProject}
  />
{/if}
