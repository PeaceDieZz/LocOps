<script lang="ts">
  import { t } from '../i18n/localizationService.svelte';
  import { Button, Icon, Select, Tooltip } from '../ui';
  import type { HeaderRule } from '../../types/route';

  interface Props {
    customHeaders: HeaderRule[];
    onadd: () => void;
    onremove: (index: number) => void;
  }

  let { customHeaders = $bindable([]), onadd, onremove }: Props = $props();

  const headerDirectionItems = $derived([
    { value: 'request', label: t('routes.headerDirectionRequest') },
    { value: 'response', label: t('routes.headerDirectionResponse') },
  ]);
</script>

<div
  class="flex flex-col gap-2.5 rounded-[var(--radius-md)] border border-border-subtle bg-surface p-3.5"
>
  <div class="flex items-center justify-between gap-2">
    <div>
      <h4 class="m-0 text-xs font-semibold text-foreground">{t('routes.headersTitle')}</h4>
      <p class="m-0 text-xs text-muted-fg">{t('routes.headersSubtitle')}</p>
    </div>
    <Button variant="outline" size="sm" onclick={onadd}>
      <Icon name="plus" size={13} />
      <span>{t('routes.addHeader')}</span>
    </Button>
  </div>

  {#if customHeaders.length > 0}
    <div class="flex flex-col gap-2 pt-1">
      {#each customHeaders as header, idx (idx)}
        <div class="grid grid-cols-1 gap-2 sm:grid-cols-[120px_1fr_1fr_auto] sm:items-center">
          <Select
            size="sm"
            items={headerDirectionItems}
            value={header.direction}
            onchange={(next) => {
              header.direction = next as HeaderRule['direction'];
            }}
          />
          <input
            type="text"
            bind:value={header.name}
            placeholder="X-Custom-Header"
            class="h-[var(--density-control-height-sm)] rounded-[var(--radius-sm)] border border-border bg-background px-2.5 font-mono text-xs text-foreground placeholder:text-muted-fg focus:border-accent focus:outline-none"
          />
          <input
            type="text"
            bind:value={header.value}
            placeholder={t('routes.headerValuePlaceholder')}
            class="h-[var(--density-control-height-sm)] rounded-[var(--radius-sm)] border border-border bg-background px-2.5 font-mono text-xs text-foreground placeholder:text-muted-fg focus:border-accent focus:outline-none"
          />
          <Tooltip text={t('routes.removeHeaderTitle')}>
            <Button
              variant="ghost"
              size="icon"
              ariaLabel={t('routes.removeHeaderTitle')}
              onclick={() => onremove(idx)}
            >
              <Icon name="trash" size={13} class="text-danger-fg" />
            </Button>
          </Tooltip>
        </div>
      {/each}
    </div>
  {/if}
</div>
