<script lang="ts">
  import { t } from '../i18n/localizationService.svelte';
  import { Button, Checkbox, Icon, Modal } from '../ui';
  import type { CaddyDiscoveryResult } from '../../types/gateway';

  interface Props {
    discovery: CaddyDiscoveryResult | null;
    isOperating: boolean;
    operatingAction:
      'start' | 'stop' | 'restart' | 'install' | 'uninstall' | 'remove_files' | 'download' | null;
    isDownloadModalOpen: boolean;
    downloadInstallService: boolean;
    downloadAutoStart: boolean;
    onConfirmDownload: () => void;
    isInstallModalOpen: boolean;
    installAutoStart: boolean;
    onConfirmInstall: () => void;
    isUninstallModalOpen: boolean;
    uninstallRemoveFiles: boolean;
    onConfirmUninstall: () => void;
    isRemoveFilesModalOpen: boolean;
    onConfirmRemoveFiles: () => void;
  }

  let {
    discovery,
    isOperating,
    operatingAction,
    isDownloadModalOpen = $bindable(false),
    downloadInstallService = $bindable(true),
    downloadAutoStart = $bindable(true),
    onConfirmDownload,
    isInstallModalOpen = $bindable(false),
    installAutoStart = $bindable(true),
    onConfirmInstall,
    isUninstallModalOpen = $bindable(false),
    uninstallRemoveFiles = $bindable(false),
    onConfirmUninstall,
    isRemoveFilesModalOpen = $bindable(false),
    onConfirmRemoveFiles,
  }: Props = $props();
</script>

<!-- Download & Install Bundled Caddy Modal -->
<Modal
  bind:open={isDownloadModalOpen}
  title={t('gateway.downloadModalTitle')}
  description={t('gateway.downloadModalDesc')}
  size="sm"
  testId="gateway-download-caddy-modal"
>
  <div class="flex flex-col gap-3">
    <Checkbox
      bind:checked={downloadInstallService}
      label={t('gateway.downloadInstallServiceLabel')}
      description={t('gateway.downloadInstallServiceDesc')}
      disabled={isOperating}
      testId="gateway-download-install-service-checkbox"
    />
    <Checkbox
      bind:checked={downloadAutoStart}
      label={t('gateway.downloadAutoStartLabel')}
      description={t('gateway.downloadAutoStartDesc')}
      disabled={isOperating || !downloadInstallService}
      testId="gateway-download-autostart-checkbox"
    />
  </div>
  {#snippet footer()}
    <div class="flex justify-end gap-2">
      <Button
        variant="outline"
        size="sm"
        disabled={isOperating}
        onclick={() => (isDownloadModalOpen = false)}
      >
        {t('common.cancel')}
      </Button>
      <Button
        variant="primary"
        size="sm"
        loading={operatingAction === 'download'}
        disabled={isOperating}
        onclick={onConfirmDownload}
      >
        {operatingAction === 'download'
          ? t('gateway.downloadDownloading')
          : t('gateway.downloadConfirmBtn')}
      </Button>
    </div>
  {/snippet}
</Modal>

<!-- Install Managed Caddy Service Modal -->
<Modal
  bind:open={isInstallModalOpen}
  title={t('gateway.installModalTitle')}
  description={t('gateway.installModalDesc')}
  size="sm"
  testId="gateway-install-service-modal"
>
  <div class="flex flex-col gap-3">
    <Checkbox
      bind:checked={installAutoStart}
      label={t('gateway.installAutoStartLabel')}
      description={t('gateway.installAutoStartDesc')}
      disabled={isOperating}
      testId="gateway-install-autostart-checkbox"
    />
  </div>
  {#snippet footer()}
    <div class="flex justify-end gap-2">
      <Button
        variant="outline"
        size="sm"
        disabled={isOperating}
        onclick={() => (isInstallModalOpen = false)}
      >
        {t('common.cancel')}
      </Button>
      <Button
        variant="primary"
        size="sm"
        loading={operatingAction === 'install'}
        disabled={isOperating}
        onclick={onConfirmInstall}
      >
        {operatingAction === 'install' ? t('gateway.operating') : t('gateway.installConfirmBtn')}
      </Button>
    </div>
  {/snippet}
</Modal>

<!-- Uninstall Caddy Service Modal -->
<Modal
  bind:open={isUninstallModalOpen}
  title={t('gateway.uninstallModalTitle')}
  description={t('gateway.uninstallModalDesc', {
    serviceName: discovery?.service_name ?? 'locops-caddy',
  })}
  size="sm"
  testId="gateway-uninstall-service-modal"
>
  <div class="flex flex-col gap-3">
    {#if discovery?.bundled_binary_path}
      <Checkbox
        bind:checked={uninstallRemoveFiles}
        label={t('gateway.uninstallRemoveFilesLabel')}
        disabled={isOperating}
        testId="gateway-uninstall-remove-files-checkbox"
      />
    {/if}
    {#if !discovery?.is_bundled_binary}
      <div
        class="flex items-start gap-2 rounded-[var(--radius-md)] border border-warning-border bg-warning-bg px-3 py-2.5 text-xs text-warning-fg"
      >
        <Icon name="alert-triangle" size={14} class="mt-0.5 shrink-0" />
        <span>{t('gateway.uninstallExternalNote')}</span>
      </div>
    {/if}
  </div>
  {#snippet footer()}
    <div class="flex justify-end gap-2">
      <Button
        variant="outline"
        size="sm"
        disabled={isOperating}
        onclick={() => (isUninstallModalOpen = false)}
      >
        {t('common.cancel')}
      </Button>
      <Button
        variant="danger"
        size="sm"
        loading={operatingAction === 'uninstall'}
        disabled={isOperating}
        onclick={onConfirmUninstall}
      >
        {operatingAction === 'uninstall'
          ? t('gateway.operating')
          : t('gateway.uninstallConfirmBtn')}
      </Button>
    </div>
  {/snippet}
</Modal>

<!-- Remove Bundled Caddy Files Modal -->
<Modal
  bind:open={isRemoveFilesModalOpen}
  title={t('gateway.removeFilesModalTitle')}
  description={t('gateway.removeFilesModalDesc', {
    path: discovery?.bundled_binary_path ?? '',
  })}
  size="sm"
  testId="gateway-remove-files-modal"
>
  {#snippet footer()}
    <div class="flex justify-end gap-2">
      <Button
        variant="outline"
        size="sm"
        disabled={isOperating}
        onclick={() => (isRemoveFilesModalOpen = false)}
      >
        {t('common.cancel')}
      </Button>
      <Button
        variant="danger"
        size="sm"
        loading={operatingAction === 'remove_files'}
        disabled={isOperating}
        onclick={onConfirmRemoveFiles}
      >
        {operatingAction === 'remove_files'
          ? t('gateway.operating')
          : t('gateway.removeFilesConfirmBtn')}
      </Button>
    </div>
  {/snippet}
</Modal>
