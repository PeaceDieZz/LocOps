<script lang="ts">
  import { t } from '../i18n/localizationService.svelte';
  import { Checkbox, ConfirmModal } from '../ui';
  import type { Route } from '../../types/route';

  interface Props {
    route: Route;
    hasManagedHosts: boolean;
    removeManagedHosts?: boolean;
    loading?: boolean;
    oncancel: () => void;
    onconfirm: () => void | Promise<void>;
  }

  let {
    route,
    hasManagedHosts,
    removeManagedHosts = $bindable(false),
    loading = false,
    oncancel,
    onconfirm,
  }: Props = $props();
</script>

<ConfirmModal
  title={t('routes.deleteConfirmTitle')}
  description={t('routes.deleteConfirmDesc', { domain: route.domain })}
  {loading}
  testId="delete-route-modal"
  {oncancel}
  {onconfirm}
>
  {#if hasManagedHosts}
    <div class="rounded-[var(--radius-sm)] border border-border-subtle bg-surface px-3 py-2">
      <Checkbox
        bind:checked={removeManagedHosts}
        label={t('routes.deleteManagedHostsCheck', { domain: route.domain })}
      />
    </div>
  {/if}
</ConfirmModal>
