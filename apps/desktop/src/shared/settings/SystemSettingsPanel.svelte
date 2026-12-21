<script lang="ts">
  import { t } from '../i18n/localizationService.svelte';
  import { Button, Card, Icon, Switch } from '../ui';
  import { notificationService } from '../notifications/notificationService.svelte';
  import UpdatesSettingsPanel from './UpdatesSettingsPanel.svelte';

  let testingDesktop = $state(false);

  async function handleTestDesktopNotification(): Promise<void> {
    if (testingDesktop) return;
    testingDesktop = true;
    try {
      const sent = await notificationService.sendTestDesktopNotification(
        t('settings.system.testDesktopTitle'),
        t('settings.system.testDesktopMessage')
      );
      if (sent) {
        notificationService.success(
          t('settings.system.desktopTestSentTitle'),
          t('settings.system.desktopTestSentDesc')
        );
      } else {
        notificationService.warning(
          t('settings.system.desktopTestBlockedTitle'),
          t('settings.system.desktopTestBlockedDesc')
        );
      }
    } finally {
      testingDesktop = false;
    }
  }
</script>

<div class="flex flex-col gap-6">
  <!-- Updates Section -->
  <UpdatesSettingsPanel />

  <!-- Tray Section -->
  <Card>
    <div class="flex flex-col gap-3">
      <h4 class="m-0 text-xs font-semibold tracking-wider text-muted-fg uppercase">
        {t('settings.system.trayTitle')}
      </h4>

      <div class="flex items-center justify-between gap-4 border-t border-border-subtle pt-3">
        <div class="flex flex-col gap-0.5">
          <span class="text-[13px] font-medium text-foreground">
            {t('settings.system.minimizeToTray')}
          </span>
          <span class="text-xs text-muted-fg">{t('settings.system.minimizeToTrayDesc')}</span>
        </div>
        <Switch
          checked={notificationService.settings.minimize_to_tray}
          ariaLabel={t('settings.system.minimizeToTray')}
          testId="toggle-minimize-to-tray"
          onchange={(checked) => {
            void notificationService.updateSettings({ minimize_to_tray: checked });
          }}
        />
      </div>
    </div>
  </Card>

  <!-- Notifications Section -->
  <Card>
    <div class="flex flex-col gap-3">
      <h4 class="m-0 text-xs font-semibold tracking-wider text-muted-fg uppercase">
        {t('settings.system.notificationsTitle')}
      </h4>

      <div
        class="flex items-start gap-2 rounded-[var(--radius-sm)] border border-info-border bg-info-bg px-3 py-2 text-xs text-info-fg"
      >
        <Icon name="info" size={14} class="mt-0.5 shrink-0" />
        <span>{t('settings.system.desktopTriggerHint')}</span>
      </div>

      <div class="divide-y divide-border-subtle border-t border-border-subtle">
        <div class="flex items-center justify-between gap-4 py-3">
          <div class="flex flex-col gap-0.5">
            <span class="text-[13px] font-medium text-foreground">
              {t('settings.system.enableDesktop')}
            </span>
            <span class="text-xs text-muted-fg">{t('settings.system.enableDesktopDesc')}</span>
          </div>
          <Switch
            checked={notificationService.settings.enable_desktop_notifications}
            ariaLabel={t('settings.system.enableDesktop')}
            testId="toggle-desktop-notifications"
            onchange={(checked) => {
              void notificationService.updateSettings({ enable_desktop_notifications: checked });
            }}
          />
        </div>

        <div class="flex items-center justify-between gap-4 py-3">
          <div class="flex flex-col gap-0.5">
            <span class="text-[13px] font-medium text-foreground">
              {t('settings.system.notifyGateway')}
            </span>
            <span class="text-xs text-muted-fg">{t('settings.system.notifyGatewayDesc')}</span>
          </div>
          <Switch
            checked={notificationService.settings.notify_gateway_status}
            ariaLabel={t('settings.system.notifyGateway')}
            testId="toggle-notify-gateway"
            onchange={(checked) => {
              void notificationService.updateSettings({ notify_gateway_status: checked });
            }}
          />
        </div>

        <div class="flex items-center justify-between gap-4 py-3">
          <div class="flex flex-col gap-0.5">
            <span class="text-[13px] font-medium text-foreground">
              {t('settings.system.notifyProjects')}
            </span>
            <span class="text-xs text-muted-fg">{t('settings.system.notifyProjectsDesc')}</span>
          </div>
          <Switch
            checked={notificationService.settings.notify_project_events}
            ariaLabel={t('settings.system.notifyProjects')}
            testId="toggle-notify-projects"
            onchange={(checked) => {
              void notificationService.updateSettings({ notify_project_events: checked });
            }}
          />
        </div>
      </div>

      <div class="flex flex-wrap items-center gap-2 pt-1">
        <Button
          variant="secondary"
          size="sm"
          onclick={() => {
            notificationService.info(
              t('settings.system.testToastTitle'),
              t('settings.system.testToastMessage')
            );
          }}
          testId="send-test-notification-btn"
        >
          <Icon name="bell" size={13} />
          <span>{t('settings.system.testNotification')}</span>
        </Button>

        <Button
          variant="outline"
          size="sm"
          loading={testingDesktop}
          disabled={testingDesktop}
          onclick={handleTestDesktopNotification}
          testId="send-test-desktop-notification-btn"
        >
          <Icon name="external-link" size={13} />
          <span>{t('settings.system.testDesktopNotification')}</span>
        </Button>
      </div>
    </div>
  </Card>
</div>
