<script lang="ts">
  import { t, formatAppError } from '../i18n/localizationService.svelte';
  import { Button, Icon, Input, Modal, Textarea } from '../ui';
  import { certificateService } from './certificateService.svelte';
  import { notificationService } from '../notifications/notificationService.svelte';
  import type { CertificateMetadata } from '../../types/certificate';

  interface Props {
    isOpen: boolean;
    onClose: () => void;
    onSuccess: (cert: CertificateMetadata) => void;
  }

  let { isOpen, onClose, onSuccess }: Props = $props();

  let certificatePem = $state('');
  let privateKeyPem = $state('');
  let description = $state('');
  let isSaving = $state(false);
  let errorMessage = $state('');

  let certFileInput: HTMLInputElement | null = null;
  let keyFileInput: HTMLInputElement | null = null;

  function resetForm() {
    certificatePem = '';
    privateKeyPem = '';
    description = '';
    errorMessage = '';
    isSaving = false;
  }

  function handleClose() {
    resetForm();
    onClose();
  }

  async function handleFileRead(file: File, target: 'cert' | 'key') {
    try {
      const text = await file.text();
      if (target === 'cert') {
        certificatePem = text;
      } else {
        privateKeyPem = text;
      }
    } catch (e) {
      errorMessage = String(e);
    }
  }

  async function handleSave() {
    errorMessage = '';
    if (!certificatePem.trim()) {
      errorMessage = t('certificates.certRequired');
      return;
    }
    if (!privateKeyPem.trim()) {
      errorMessage = t('certificates.keyRequired');
      return;
    }

    isSaving = true;
    try {
      const imported = await certificateService.importCertificate({
        certificatePem: certificatePem.trim(),
        privateKeyPem: privateKeyPem.trim(),
        description: description.trim() || undefined,
      });

      notificationService.success(
        t('certificates.importSuccess', { cn: imported.subject_cn }),
        t('certificates.importDesc')
      );

      onSuccess(imported);
      handleClose();
    } catch (err: unknown) {
      errorMessage = formatAppError(err);
    } finally {
      isSaving = false;
    }
  }
</script>

<Modal open={isOpen} onclose={handleClose} title={t('certificates.importTitle')} size="lg">
  <div class="flex flex-col gap-4">
    <p class="m-0 text-[13px] text-secondary-fg">{t('certificates.importDesc')}</p>

    {#if errorMessage}
      <div
        role="alert"
        class="flex items-center gap-2 rounded-[var(--radius-sm)] border border-danger-border bg-danger-bg px-3 py-2 text-xs text-danger-fg"
      >
        <Icon name="alert-triangle" size={15} />
        <span>{errorMessage}</span>
      </div>
    {/if}

    <!-- Certificate PEM -->
    <div class="flex flex-col gap-1.5">
      <div class="flex items-center justify-between gap-2">
        <label for="cert-pem-input" class="text-xs font-semibold text-secondary-fg">
          {t('certificates.certPemLabel')}
        </label>
        <button
          type="button"
          class="text-xs font-medium text-accent hover:underline"
          onclick={() => certFileInput?.click()}
        >
          {t('certificates.loadCertFile')}
        </button>
        <input
          type="file"
          accept=".crt,.pem,.cer"
          class="hidden"
          bind:this={certFileInput}
          onchange={(e) => {
            const files = (e.target as HTMLInputElement).files;
            if (files && files[0]) handleFileRead(files[0], 'cert');
          }}
        />
      </div>
      <Textarea
        id="cert-pem-input"
        mono
        rows={5}
        bind:value={certificatePem}
        placeholder={t('certificates.certPemPlaceholder')}
      />
    </div>

    <!-- Private Key PEM -->
    <div class="flex flex-col gap-1.5">
      <div class="flex items-center justify-between gap-2">
        <label for="key-pem-input" class="text-xs font-semibold text-secondary-fg">
          {t('certificates.keyPemLabel')}
        </label>
        <button
          type="button"
          class="text-xs font-medium text-accent hover:underline"
          onclick={() => keyFileInput?.click()}
        >
          {t('certificates.loadKeyFile')}
        </button>
        <input
          type="file"
          accept=".key,.pem"
          class="hidden"
          bind:this={keyFileInput}
          onchange={(e) => {
            const files = (e.target as HTMLInputElement).files;
            if (files && files[0]) handleFileRead(files[0], 'key');
          }}
        />
      </div>
      <Textarea
        id="key-pem-input"
        mono
        rows={5}
        bind:value={privateKeyPem}
        placeholder={t('certificates.keyPemPlaceholder')}
      />
      <span class="inline-flex items-center gap-1.5 text-xs text-muted-fg">
        <Icon name="key-round" size={12} />
        <span>{t('certificates.keySafetyNotice')}</span>
      </span>
    </div>

    <!-- Description -->
    <Input
      id="desc-input"
      label={t('certificates.descLabel')}
      bind:value={description}
      placeholder={t('certificates.descPlaceholder')}
    />
  </div>

  {#snippet footer()}
    <Button variant="ghost" onclick={handleClose} disabled={isSaving}>
      {t('projects.cancel')}
    </Button>
    <Button variant="primary" loading={isSaving} onclick={handleSave} disabled={isSaving}>
      {isSaving ? t('common.saving') : t('certificates.saveImport')}
    </Button>
  {/snippet}
</Modal>
