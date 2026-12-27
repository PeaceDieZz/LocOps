<script lang="ts">
  import { t } from '../i18n/localizationService.svelte';
  import { Badge, Button, ColorPickerPopover, Icon, Input, Modal, Tooltip, cn } from '../ui';
  import {
    PROJECT_COLOR_PRESETS,
    normalizeProjectColor,
    resolveColorInputHex,
    resolveProjectColorCss,
  } from './projectColors';
  import { PROJECT_ICONS } from './projectIcons';
  import type { Project } from '../../types/domain';
  import type { IconName } from '../../types/tokens';

  interface Props {
    open?: boolean;
    editingProject: Project | null;
    editingRoutesCount: number;
    projectName: string;
    projectRootPath: string;
    projectIcon: IconName;
    projectColor: string;
    errorMessage: string | null;
    pickingFolder: boolean;
    isSubmitting: boolean;
    onpickfolder: () => void;
    onsave: () => void;
    oncancel: () => void;
  }

  let {
    open = $bindable(false),
    editingProject,
    editingRoutesCount,
    projectName = $bindable(''),
    projectRootPath = $bindable(''),
    projectIcon = $bindable<IconName>('folder'),
    projectColor = $bindable<string>('accent'),
    errorMessage,
    pickingFolder,
    isSubmitting,
    onpickfolder,
    onsave,
    oncancel,
  }: Props = $props();

  const isCustomProjectColor = $derived(
    !PROJECT_COLOR_PRESETS.some((preset) => preset.id === normalizeProjectColor(projectColor))
  );

  function formatPath(path: string, maxLength = 42): string {
    if (!path || path.length <= maxLength) return path;
    const start = path.slice(0, 19);
    const end = path.slice(-19);
    return `${start}...${end}`;
  }
</script>

<Modal
  bind:open
  title={editingProject ? t('projects.editTitle') : t('projects.createTitle')}
  size="md"
  testId="create-project-form"
  onclose={oncancel}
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
          style:background-color={resolveProjectColorCss(projectColor)}
        ></div>
        <div
          aria-hidden="true"
          class="pointer-events-none absolute -bottom-4 right-2 select-none -rotate-12 opacity-[0.12]"
          style:color={resolveProjectColorCss(projectColor)}
        >
          <Icon name={projectIcon} size={78} strokeWidth={1.2} />
        </div>
        <div class="relative z-10 flex flex-col gap-1 pl-1">
          <div class="flex flex-wrap items-center gap-2">
            <span class="truncate text-sm font-semibold text-foreground">
              {projectName.trim() || t('projects.namePlaceholder')}
            </span>
            <Badge variant="neutral" size="sm">
              {t('projects.routesCountLabel', {
                count: editingProject ? editingRoutesCount : 0,
              })}
            </Badge>
          </div>
          {#if projectRootPath.trim()}
            <span class="truncate font-mono text-[11px] text-muted-fg">
              {formatPath(projectRootPath.trim())}
            </span>
          {/if}
        </div>
      </div>
    </div>

    <Input
      id="proj-name-input"
      label={t('projects.nameLabel')}
      placeholder={t('projects.namePlaceholder')}
      bind:value={projectName}
    />
    <div class="flex items-end gap-2">
      <div class="min-w-0 flex-1">
        <Input
          id="proj-path-input"
          mono
          label={t('projects.pathLabel')}
          placeholder={t('projects.pathPlaceholder')}
          bind:value={projectRootPath}
        />
      </div>
      <Tooltip text={t('projects.browseFolder')}>
        <Button
          variant="secondary"
          size="md"
          loading={pickingFolder}
          ariaLabel={t('projects.browseFolder')}
          onclick={onpickfolder}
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
          {@const selected = normalizeProjectColor(projectColor) === preset.id}
          <Tooltip text={preset.label}>
            <button
              type="button"
              aria-label={preset.label}
              aria-pressed={selected}
              onclick={() => (projectColor = preset.id)}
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
          value={resolveColorInputHex(projectColor)}
          isActive={isCustomProjectColor}
          label={t('projects.customColorLabel')}
          onchange={(hex) => {
            projectColor = hex;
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
          {@const selected = projectIcon === iconItem.id}
          <Tooltip text={iconItem.label}>
            <button
              type="button"
              role="radio"
              aria-checked={selected}
              aria-label={iconItem.label}
              onclick={() => (projectIcon = iconItem.id)}
              class={cn(
                'flex h-8.5 w-full items-center justify-center rounded-[var(--radius-sm)] border transition-colors',
                selected
                  ? 'border-accent bg-accent-subtle text-foreground'
                  : 'border-border-subtle bg-background text-muted-fg hover:border-border-hover hover:bg-surface-hover hover:text-foreground'
              )}
              style:color={selected ? resolveProjectColorCss(projectColor) : undefined}
            >
              <Icon name={iconItem.id} size={15} />
            </button>
          </Tooltip>
        {/each}
      </div>
    </div>
  </div>

  {#snippet footer()}
    <Button variant="secondary" onclick={oncancel}>
      {t('projects.cancel')}
    </Button>
    <Button variant="primary" onclick={onsave} disabled={isSubmitting} loading={isSubmitting}>
      {isSubmitting ? t('common.saving') : t('projects.saveButton')}
    </Button>
  {/snippet}
</Modal>
