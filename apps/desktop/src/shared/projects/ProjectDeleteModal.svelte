<script lang="ts">
  import { t } from '../i18n/localizationService.svelte';
  import { Button, Icon, Modal } from '../ui';
  import type { Project } from '../../types/domain';
  import type { Route } from '../../types/route';

  interface Props {
    project: Project;
    routesToDelete: Route[];
    oncancel: () => void;
    onconfirm: () => void;
  }

  let { project, routesToDelete, oncancel, onconfirm }: Props = $props();
</script>

<Modal title={t('projects.deleteConfirmTitle')} open={true} onclose={oncancel} size="sm">
  <div class="flex flex-col gap-3">
    <p class="m-0 text-[13px] leading-relaxed text-secondary-fg">
      {t('projects.deleteConfirmDesc', { name: project.name })}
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
    <Button variant="secondary" onclick={oncancel}>
      {t('projects.cancel')}
    </Button>
    <Button variant="danger" onclick={onconfirm}>
      {t('projects.deleteConfirmAction')}
    </Button>
  {/snippet}
</Modal>
