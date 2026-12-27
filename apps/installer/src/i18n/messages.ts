import type { InstallerLocale } from '../types/installer';

const en = {
  'title.setup': 'LocOps Setup',
  'title.uninstall': 'LocOps Uninstall',
  'titlebar.language': 'Language',
  'titlebar.minimize': 'Minimize',
  'titlebar.close': 'Close',
  'stepper.progress': 'Progress',
  'nav.back': 'Back',
  'nav.next': 'Continue',
  'nav.install': 'Install LocOps',
  'nav.reinstall': 'Update / Reinstall',
  'nav.uninstall': 'Uninstall',
  'nav.finish': 'Finish',
  'nav.cancel': 'Close',
  'nav.retry': 'Retry',
  'loading.context': 'Inspecting system environment...',

  'step.welcome': 'Overview',
  'step.scope': 'Folder',
  'step.components': 'Components',
  'step.install': 'Install',
  'step.finish': 'Done',
  'step.maintenance': 'Start',
  'step.update': 'Update',
  'step.uninstallOptions': 'Options',
  'step.uninstallProgress': 'Uninstall',

  'welcome.title': 'Welcome to LocOps v{version}',
  'welcome.subtitle':
    'A clean desktop workspace for local development: friendly HTTPS domains for your projects, built-in Caddy server, port management, and Docker container overview in one window.',
  'welcome.feature1Title': 'Local Domains & HTTPS in Clicks',
  'welcome.feature1Desc':
    'Open local projects at clean addresses like app.localhost instead of juggling port numbers.',
  'welcome.feature2Title': 'Ready Out of the Box',
  'welcome.feature2Desc':
    'Built-in Caddy server, Windows port controls, and live Docker container discovery work right after setup.',
  'welcome.feature3Title': 'Your Projects Stay Safe',
  'welcome.feature3Desc':
    'Updates and reinstalls automatically keep all your routes, settings, themes, and backups intact.',
  'welcome.metaVersion': 'Package version',
  'welcome.metaCaddy': 'Bundled Caddy',
  'welcome.metaPlatform': 'Target platform',
  'welcome.metaPlatformValue': 'Windows x64',
  'welcome.noPayloadWarning':
    'This binary is running without an embedded installation payload (uninstaller/dev stub mode). Use a packaged Setup executable to install LocOps.',

  'maintenance.title': 'Existing LocOps Installation Detected',
  'maintenance.subtitle':
    'LocOps {installed} is already installed on this machine ({scope}). Choose how to proceed:',
  'maintenance.upgradeBadge': 'Upgrade to v{version}',
  'maintenance.sameBadge': 'Same version installed (v{version})',
  'maintenance.downgradeBadge': 'Newer version already installed (v{installed})',
  'maintenance.existingBadge': 'Existing installation detected',
  'maintenance.downgradeWarn':
    'Warning: this installer contains v{version}, which is older than installed v{installed}. Installing an older version is not recommended.',
  'maintenance.downgradeAllowCheck': 'I understand and want to proceed with downgrading anyway',
  'maintenance.scopeAllUsers': 'All Users',
  'maintenance.scopeCurrentUser': 'Current User',
  'maintenance.optionReinstallTitle': 'Update / Reinstall LocOps v{version}',
  'maintenance.optionReinstallDesc':
    'Update application files, bundled Caddy (if selected), and shortcuts while preserving all user data and databases.',
  'maintenance.optionUninstallTitle': 'Uninstall LocOps',
  'maintenance.optionUninstallDesc':
    'Launch the uninstaller to remove LocOps programs and optionally clean up service, Firewall, or CA entries.',
  'maintenance.summaryHeading': 'Current installation',
  'maintenance.summaryVersion': 'Version',
  'maintenance.summaryScope': 'Scope',
  'maintenance.summaryPath': 'Install folder',
  'maintenance.summaryCaddy': 'Bundled Caddy',
  'maintenance.summaryService': 'Background web server',
  'maintenance.statusInstalled': 'Installed',
  'maintenance.statusNotInstalled': 'Not installed',

  'scope.title': 'Installation Scope & Folder',
  'scope.subtitle': 'Choose how LocOps should be installed and where to place its files.',
  'scope.currentUserTitle': 'Current User only',
  'scope.currentUserDesc':
    'Installs into your user profile without administrator rights. Background auto-start for the web server is unavailable — you will need to start it manually inside the app.',
  'scope.allUsersTitle': 'All Users (Recommended)',
  'scope.allUsersDesc':
    'Full setup with automatic background start for the built-in web server when Windows boots, so your local domains and HTTPS work right away. You can choose any folder outside your user profile.',
  'scope.uacBadge': 'Admin rights',
  'scope.folderLabel': 'Destination Folder',
  'scope.browseBtn': 'Browse...',
  'scope.dataNote':
    'Your database, settings, themes, and backups are always stored separately in AppData.',

  'components.title': 'Components & Shortcuts',
  'components.subtitle': 'Select optional components to include with your installation.',
  'components.coreTitle': 'LocOps App & System Helper',
  'components.coreDesc': 'Core desktop app, interface, local project database, and system helper.',
  'components.requiredBadge': 'Required',
  'components.caddyTitle': 'Bundled Caddy Gateway v{version}',
  'components.caddyTitleGeneric': 'Bundled Caddy Gateway',
  'components.caddyDesc':
    'Built-in Caddy web server and reverse proxy for local domains and HTTPS.',
  'components.serviceTitle': 'Start built-in Caddy web server automatically with Windows',
  'components.serviceDesc':
    'Runs the local web server in the background on startup so your project domains and HTTPS work automatically.',
  'components.serviceDisabledHint':
    'Available when installing for All Users with the built-in Caddy server enabled.',
  'components.startMenu': 'Create Start Menu shortcut',
  'components.desktopShortcut': 'Create Desktop shortcut',
  'components.summaryHeading': 'Destination',
  'components.summaryScope': 'Mode',

  'progress.installingTitle': 'Installing LocOps v{version}',
  'progress.uninstallingTitle': 'Uninstalling LocOps',
  'progress.logHeading': 'Operation log',
  'progress.waitingLogs': 'Waiting for details...',
  'progress.cancelledTitle': 'Operation Cancelled',
  'progress.cancelledDesc':
    'Administrator confirmation (UAC) was cancelled. No changes were finalized.',
  'progress.errorTitle': 'Operation Failed',

  'finish.title': 'LocOps v{version} Installed',
  'finish.subtitle': 'Installation completed cleanly inside {dir}.',
  'finish.summaryHeading': 'Installation summary',
  'finish.summaryPath': 'Install folder',
  'finish.summaryScope': 'Installation mode',
  'finish.summaryCaddy': 'Bundled Caddy',
  'finish.summaryService': 'Background auto-start',
  'finish.summaryShortcuts': 'Shortcuts',
  'finish.valueIncluded': 'Installed',
  'finish.valueSkipped': 'Not included',
  'finish.valueRegistered': 'Registered & enabled',
  'finish.valueNotRegistered': 'Not registered',
  'finish.shortcutsBoth': 'Start Menu & Desktop',
  'finish.shortcutsStartMenu': 'Start Menu only',
  'finish.shortcutsDesktop': 'Desktop only',
  'finish.shortcutsNone': 'None',
  'finish.launchCheck': 'Launch LocOps now',

  'uninstall.title': 'Uninstall LocOps',
  'uninstall.subtitle': 'Installed location: {dir}',
  'uninstall.preserveBannerTitle': 'Your personal data is preserved by default',
  'uninstall.preserveBannerDesc':
    'Database (locops.db), settings, custom themes, locale packs, logs, and backups remain untouched unless you explicitly opt in below.',
  'uninstall.optionalHeading': 'Optional cleanup (unchecked by default)',
  'uninstall.optCaddyServiceTitle': 'Remove locops-caddy Windows service',
  'uninstall.optCaddyServiceDesc':
    'Stops and unregisters the background locops-caddy Windows service (requires UAC).',
  'uninstall.optCaddyFilesTitle': 'Delete bundled Caddy files installed by LocOps',
  'uninstall.optCaddyFilesDesc':
    'Removes Caddy binaries installed by LocOps without touching any external Caddy.',
  'uninstall.optFirewallTitle': 'Remove Windows Firewall rules created by LocOps',
  'uninstall.optFirewallDesc':
    'Deletes inbound/outbound Windows Firewall rules prefixed with "LocOps: " (requires UAC).',
  'uninstall.optCaTrustTitle': 'Revoke trusted local Caddy Root CA certificate',
  'uninstall.optCaTrustDesc':
    'Removes "Caddy Local Authority" from Windows Root certificate trust stores.',
  'uninstall.optManagedHostsTitle': 'Remove LocOps-managed hosts entries ({count})',
  'uninstall.optManagedHostsDesc':
    'Removes only the isolated LocOps marker block from Windows hosts without touching custom lines (requires UAC).',
  'uninstall.optAppDataTitle': 'Delete application data, database, settings, and backups',
  'uninstall.optAppDataDesc':
    'Permanently deletes %APPDATA%\\com.locops.desktop and %LOCALAPPDATA%\\com.locops.desktop.',
  'uninstall.optAppDataConfirm':
    'I confirm permanent deletion of all LocOps databases, backups, themes, and settings',
  'uninstall.confirmDataRequiredHint': 'Confirm permanent data deletion above to continue',
  'uninstall.doneTitle': 'LocOps Uninstalled',
  'uninstall.doneDesc': 'LocOps application files and shortcuts have been removed.',
  'uninstall.doneSummaryHeading': 'Completed actions',
  'uninstall.doneItemCore':
    'Application binaries, uninstaller, registry metadata, and shortcuts removed',
  'uninstall.doneItemCaddyService': 'locops-caddy Windows service stopped and unregistered',
  'uninstall.doneItemCaddyFiles': 'Bundled Caddy files removed',
  'uninstall.doneItemFirewall': 'Windows Firewall rules created by LocOps removed',
  'uninstall.doneItemCa': 'Trusted Caddy Local Authority certificate revoked',
  'uninstall.doneItemManagedHosts': 'LocOps-managed entries removed from hosts file',
  'uninstall.doneItemAppDataRemoved':
    'Database, settings, themes, logs, and backups permanently deleted',
  'uninstall.doneItemAppDataKept':
    'Your personal database, settings, themes, and backups were preserved',
} as const;

export type MessageKey = keyof typeof en;

const ru: Record<MessageKey, string> = {
  'title.setup': 'Установка LocOps',
  'title.uninstall': 'Удаление LocOps',
  'titlebar.language': 'Язык интерфейса',
  'titlebar.minimize': 'Свернуть',
  'titlebar.close': 'Закрыть',
  'stepper.progress': 'Этапы',
  'nav.back': 'Назад',
  'nav.next': 'Далее',
  'nav.install': 'Установить LocOps',
  'nav.reinstall': 'Обновить / Переустановить',
  'nav.uninstall': 'Удалить',
  'nav.finish': 'Готово',
  'nav.cancel': 'Закрыть',
  'nav.retry': 'Повторить',
  'loading.context': 'Проверка окружения системы...',

  'step.welcome': 'Обзор',
  'step.scope': 'Папка',
  'step.components': 'Компоненты',
  'step.install': 'Установка',
  'step.finish': 'Готово',
  'step.maintenance': 'Начало',
  'step.update': 'Обновление',
  'step.uninstallOptions': 'Параметры',
  'step.uninstallProgress': 'Удаление',

  'welcome.title': 'Добро пожаловать в LocOps v{version}',
  'welcome.subtitle':
    'Удобное приложение для локальной разработки: понятные HTTPS-домены для ваших проектов, встроенный сервер Caddy, управление портами и обзор контейнеров Docker в одном окне.',
  'welcome.feature1Title': 'Локальные домены и HTTPS за пару кликов',
  'welcome.feature1Desc':
    'Открывайте проекты по удобным адресам вроде app.localhost вместо запоминания номеров портов.',
  'welcome.feature2Title': 'Всё необходимое уже внутри',
  'welcome.feature2Desc':
    'Встроенный сервер Caddy, управление портами Windows и просмотр запущенных контейнеров Docker готовы к работе сразу после установки.',
  'welcome.feature3Title': 'Ваши проекты в сохранности',
  'welcome.feature3Desc':
    'Обновление и переустановка автоматически сохраняют все маршруты, настройки, темы оформления и резервные копии.',
  'welcome.metaVersion': 'Версия пакета',
  'welcome.metaCaddy': 'Встроенный Caddy',
  'welcome.metaPlatform': 'Платформа',
  'welcome.metaPlatformValue': 'Windows x64',
  'welcome.noPayloadWarning':
    'Этот файл запущен без встроенного пакета установки (режим деинсталлятора / отладки). Для установки запустите полный Setup-файл.',

  'maintenance.title': 'Обнаружена установленная версия LocOps',
  'maintenance.subtitle':
    'На этом компьютере уже установлен LocOps {installed} ({scope}). Выберите действие:',
  'maintenance.upgradeBadge': 'Обновление до v{version}',
  'maintenance.sameBadge': 'Установлена та же версия (v{version})',
  'maintenance.downgradeBadge': 'Установлена более новая версия (v{installed})',
  'maintenance.existingBadge': 'Обнаружена существующая установка',
  'maintenance.downgradeWarn':
    'Внимание: в этом установщике версия v{version}, она старше установленной v{installed}. Откат версии не рекомендуется.',
  'maintenance.downgradeAllowCheck':
    'Я понимаю риски и всё равно хочу установить более старую версию',
  'maintenance.scopeAllUsers': 'Для всех пользователей',
  'maintenance.scopeCurrentUser': 'Для текущего пользователя',
  'maintenance.optionReinstallTitle': 'Обновить / Переустановить LocOps v{version}',
  'maintenance.optionReinstallDesc':
    'Обновит файлы приложения, встроенный Caddy (при выборе) и ярлыки с сохранением всех данных и базы.',
  'maintenance.optionUninstallTitle': 'Удалить LocOps',
  'maintenance.optionUninstallDesc':
    'Перейти к удалению программы с опциональной очисткой службы, брандмауэра и сертификатов.',
  'maintenance.summaryHeading': 'Текущая установка',
  'maintenance.summaryVersion': 'Версия',
  'maintenance.summaryScope': 'Режим',
  'maintenance.summaryPath': 'Каталог',
  'maintenance.summaryCaddy': 'Встроенный Caddy',
  'maintenance.summaryService': 'Фоновый веб-сервер',
  'maintenance.statusInstalled': 'Установлен',
  'maintenance.statusNotInstalled': 'Не установлен',

  'scope.title': 'Режим установки и папка',
  'scope.subtitle': 'Выберите способ установки и папку, в которой будут храниться файлы программы.',
  'scope.currentUserTitle': 'Только для текущего пользователя',
  'scope.currentUserDesc':
    'Установка в ваш профиль без прав администратора. Автозапуск веб-сервера в фоне будет недоступен — его нужно будет запускать вручную из приложения.',
  'scope.allUsersTitle': 'Для всех пользователей (рекомендуется)',
  'scope.allUsersDesc':
    'Полная установка с автоматическим запуском встроенного веб-сервера в фоне при старте Windows — локальные домены и HTTPS будут работать сразу. Можно выбрать любую папку вне профиля пользователя.',
  'scope.uacBadge': 'Права администратора',
  'scope.folderLabel': 'Папка установки',
  'scope.browseBtn': 'Обзор...',
  'scope.dataNote': 'База данных, настройки, темы и бэкапы всегда хранятся отдельно в AppData.',

  'components.title': 'Компоненты и ярлыки',
  'components.subtitle': 'Выберите дополнительные компоненты установки.',
  'components.coreTitle': 'Приложение LocOps и системный помощник',
  'components.coreDesc':
    'Основное приложение, интерфейс, локальная база проектов и модуль системных операций.',
  'components.requiredBadge': 'Обязательно',
  'components.caddyTitle': 'Встроенный Caddy Gateway v{version}',
  'components.caddyTitleGeneric': 'Встроенный Caddy Gateway',
  'components.caddyDesc':
    'Встроенный веб-сервер и обратный прокси Caddy для локальных доменов и HTTPS.',
  'components.serviceTitle': 'Автозапуск встроенного веб-сервера Caddy вместе с Windows',
  'components.serviceDesc':
    'Запускает встроенный веб-сервер в фоне при включении компьютера, чтобы локальные домены и HTTPS работали сразу.',
  'components.serviceDisabledHint':
    'Доступно при установке «Для всех пользователей» со встроенным сервером Caddy.',
  'components.startMenu': 'Создать ярлык в меню «Пуск»',
  'components.desktopShortcut': 'Создать ярлык на рабочем столе',
  'components.summaryHeading': 'Куда будет установлен',
  'components.summaryScope': 'Режим',

  'progress.installingTitle': 'Установка LocOps v{version}',
  'progress.uninstallingTitle': 'Удаление LocOps',
  'progress.logHeading': 'Журнал операций',
  'progress.waitingLogs': 'Ожидание журнала операций...',
  'progress.cancelledTitle': 'Операция отменена',
  'progress.cancelledDesc':
    'Подтверждение прав администратора (UAC) отменено. Система не изменена.',
  'progress.errorTitle': 'Ошибка выполнения',

  'finish.title': 'LocOps v{version} установлен',
  'finish.subtitle': 'Установка успешно завершена в каталог {dir}.',
  'finish.summaryHeading': 'Итог установки',
  'finish.summaryPath': 'Папка установки',
  'finish.summaryScope': 'Режим установки',
  'finish.summaryCaddy': 'Встроенный Caddy',
  'finish.summaryService': 'Автозапуск в фоне',
  'finish.summaryShortcuts': 'Ярлыки',
  'finish.valueIncluded': 'Установлен',
  'finish.valueSkipped': 'Не устанавливался',
  'finish.valueRegistered': 'Зарегистрирована',
  'finish.valueNotRegistered': 'Не устанавливалась',
  'finish.shortcutsBoth': 'Меню «Пуск» и рабочий стол',
  'finish.shortcutsStartMenu': 'Только меню «Пуск»',
  'finish.shortcutsDesktop': 'Только рабочий стол',
  'finish.shortcutsNone': 'Не создавались',
  'finish.launchCheck': 'Запустить LocOps после закрытия',

  'uninstall.title': 'Удаление LocOps',
  'uninstall.subtitle': 'Каталог установки: {dir}',
  'uninstall.preserveBannerTitle': 'Ваши данные сохраняются по умолчанию',
  'uninstall.preserveBannerDesc':
    'База данных (locops.db), настройки, темы, языковые пакеты, логи и резервные копии останутся нетронутыми, если не отметить их ниже.',
  'uninstall.optionalHeading': 'Дополнительная очистка (по умолчанию выключено)',
  'uninstall.optCaddyServiceTitle': 'Удалить службу Windows locops-caddy',
  'uninstall.optCaddyFilesTitle': 'Удалить файлы встроенного Caddy, установленного LocOps',
  'uninstall.optCaddyServiceDesc':
    'Останавливает и удаляет фоновую службу Windows locops-caddy (требуется UAC).',
  'uninstall.optCaddyFilesDesc':
    'Удаляет бинарники Caddy, установленные LocOps, не затрагивая внешний Caddy.',
  'uninstall.optFirewallTitle': 'Удалить правила брандмауэра Windows, созданные LocOps',
  'uninstall.optFirewallDesc':
    'Удаляет входящие/исходящие правила Windows Firewall с префиксом «LocOps: » (требуется UAC).',
  'uninstall.optCaTrustTitle': 'Отозвать доверие локальному корневому сертификату Caddy',
  'uninstall.optCaTrustDesc':
    'Удаляет сертификат «Caddy Local Authority» из доверенных корневых хранилищ Windows.',
  'uninstall.optManagedHostsTitle': 'Удалить управляемые записи LocOps из файла hosts ({count})',
  'uninstall.optManagedHostsDesc':
    'Удаляет только изолированный блок LocOps из системного файла hosts, сохраняя все ваши записи (требуется UAC).',
  'uninstall.optAppDataTitle': 'Удалить данные приложения, базу, настройки и бэкапы',
  'uninstall.optAppDataDesc':
    'Безвозвратно удаляет %APPDATA%\\com.locops.desktop и %LOCALAPPDATA%\\com.locops.desktop.',
  'uninstall.optAppDataConfirm':
    'Подтверждаю безвозвратное удаление всех баз, бэкапов, тем и настроек LocOps',
  'uninstall.confirmDataRequiredHint': 'Подтвердите удаление данных выше, чтобы продолжить',
  'uninstall.doneTitle': 'LocOps удалён',
  'uninstall.doneDesc': 'Файлы программы LocOps и ярлыки успешно удалены с компьютера.',
  'uninstall.doneSummaryHeading': 'Выполненные действия',
  'uninstall.doneItemCore': 'Исполняемые файлы, деинсталлятор, записи реестра и ярлыки удалены',
  'uninstall.doneItemCaddyService': 'Служба Windows locops-caddy остановлена и удалена',
  'uninstall.doneItemCaddyFiles': 'Файлы встроенного Caddy удалены',
  'uninstall.doneItemFirewall': 'Правила брандмауэра Windows, созданные LocOps, удалены',
  'uninstall.doneItemCa': 'Доверие локальному корневому сертификату Caddy отозвано',
  'uninstall.doneItemManagedHosts': 'Управляемые записи LocOps удалены из файла hosts',
  'uninstall.doneItemAppDataRemoved':
    'База данных, настройки, темы, логи и бэкапы безвозвратно удалены',
  'uninstall.doneItemAppDataKept': 'Ваша база данных, настройки, темы и резервные копии сохранены',
};

export const MESSAGES: Record<InstallerLocale, Record<MessageKey, string>> = {
  en,
  ru,
};

export function formatMessage(
  locale: InstallerLocale,
  key: MessageKey,
  params?: Record<string, string | number>
): string {
  let template = MESSAGES[locale][key] ?? MESSAGES.en[key];
  if (!params) return template;
  for (const [paramKey, paramValue] of Object.entries(params)) {
    template = template.replaceAll(`{${paramKey}}`, String(paramValue));
  }
  return template;
}
