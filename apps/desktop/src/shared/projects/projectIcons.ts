import type { IconName } from '../../types/tokens';

export const PROJECT_ICONS: { id: IconName; label: string }[] = [
  { id: 'folder', label: 'Folder' },
  { id: 'globe', label: 'Web' },
  { id: 'server', label: 'Server' },
  { id: 'database', label: 'Database' },
  { id: 'terminal', label: 'CLI' },
  { id: 'file-code', label: 'Code' },
  { id: 'git-merge', label: 'Repo' },
  { id: 'shield', label: 'Security' },
  { id: 'key-round', label: 'Auth' },
  { id: 'activity', label: 'Telemetry' },
  { id: 'network', label: 'Network' },
  { id: 'settings', label: 'Service' },
  { id: 'box', label: 'Box' },
  { id: 'cpu', label: 'Compute' },
  { id: 'cloud', label: 'Cloud' },
  { id: 'layers', label: 'Stack' },
  { id: 'package', label: 'Package' },
  { id: 'rocket', label: 'Deploy' },
  { id: 'braces', label: 'JSON / API' },
  { id: 'webhook', label: 'Webhook' },
  { id: 'container', label: 'Container' },
  { id: 'hard-drive', label: 'Storage' },
  { id: 'smartphone', label: 'Mobile' },
  { id: 'layout-grid', label: 'Dashboard' },
  { id: 'flame', label: 'Hot App' },
  { id: 'zap', label: 'Fast Worker' },
  { id: 'bot', label: 'AI / Bot' },
  { id: 'mail', label: 'Mail' },
];

const ALLOWED_ICON_SET = new Set<string>(PROJECT_ICONS.map((item) => item.id));

export function resolveProjectIcon(icon?: string | null): IconName {
  if (icon && ALLOWED_ICON_SET.has(icon)) {
    return icon as IconName;
  }
  return 'folder';
}
