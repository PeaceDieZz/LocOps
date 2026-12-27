<script lang="ts">
  import { t } from '../i18n/localizationService.svelte';
  import { Button, CopyButton, Icon, Modal } from '../ui';
  import type { DockerPortBinding, DockerQuickRouteReasonCode } from '../../types/docker';

  interface Props {
    containerName: string;
    binding: DockerPortBinding;
    reasonCode: DockerQuickRouteReasonCode;
    cliExample: string | null;
    composeExample: string | null;
    onclose: () => void;
  }

  let { containerName, binding, reasonCode, cliExample, composeExample, onclose }: Props = $props();

  const composeYamlSnippet = $derived(`ports:\n  - "${composeExample ?? ''}"`);
</script>

<Modal
  open={true}
  title={t('docker.quickRoute.explainTitle')}
  description={`${containerName} · ${binding.container_port}/${binding.protocol.toUpperCase()}`}
  {onclose}
  size="md"
  testId="docker-ineligible-modal"
>
  <div class="flex flex-col gap-3.5 text-xs">
    <div
      class="flex items-start gap-2.5 rounded-[var(--radius-md)] border border-warning-border bg-warning-bg px-3.5 py-2.5 text-warning-fg"
    >
      <Icon name="alert-triangle" size={15} class="mt-0.5 shrink-0" />
      <div class="flex flex-col gap-1">
        <span class="font-semibold">
          {t(`docker.quickRoute.reason.${reasonCode}.title`)}
        </span>
        <p class="m-0 leading-relaxed">
          {t(`docker.quickRoute.reason.${reasonCode}.desc`, {
            containerPort: binding.container_port,
            protocol: binding.protocol.toUpperCase(),
          })}
        </p>
      </div>
    </div>

    {#if cliExample}
      <div class="flex flex-col gap-1.5">
        <span class="font-medium text-secondary-fg">
          {t('docker.quickRoute.publishCliLabel')}
        </span>
        <div
          class="flex items-center justify-between gap-2 rounded-[var(--radius-sm)] border border-border-subtle bg-background px-3 py-2"
        >
          <code class="font-mono text-xs text-foreground">
            {cliExample}
          </code>
          <CopyButton text={cliExample} title={t('docker.quickRoute.copySnippet')} />
        </div>
      </div>
    {/if}

    {#if composeExample}
      <div class="flex flex-col gap-1.5">
        <span class="font-medium text-secondary-fg">
          {t('docker.quickRoute.publishComposeLabel')}
        </span>
        <div
          class="flex items-start justify-between gap-2 rounded-[var(--radius-sm)] border border-border-subtle bg-background px-3 py-2"
        >
          <pre
            class="m-0 font-mono text-xs leading-relaxed text-foreground">{composeYamlSnippet}</pre>
          <CopyButton text={composeYamlSnippet} title={t('docker.quickRoute.copySnippet')} />
        </div>
        <p class="m-0 text-[11px] leading-relaxed text-muted-fg">
          {t('docker.quickRoute.composeLoopbackHint')}
        </p>
      </div>
    {/if}

    <p class="m-0 text-[11px] leading-relaxed text-muted-fg">
      {t('docker.quickRoute.readOnlyNote')}
    </p>
  </div>

  {#snippet footer()}
    <Button variant="outline" size="sm" onclick={onclose}>
      {t('common.close')}
    </Button>
  {/snippet}
</Modal>
