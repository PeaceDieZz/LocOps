/**
 * LocOps UI Primitives & Design Tokens Types (LOC-0015 / Stage 2)
 */

export type DensityMode = 'comfortable' | 'compact';

export type ButtonVariant = 'primary' | 'soft' | 'secondary' | 'outline' | 'ghost' | 'danger';

export type ButtonSize = 'sm' | 'md' | 'lg' | 'icon';

export type BadgeVariant = 'neutral' | 'success' | 'warning' | 'danger' | 'info';

export type BadgeSize = 'sm' | 'md';

export type StatusType =
  'active' | 'inactive' | 'warning' | 'blocked' | 'unknown' | 'error' | 'pending';

export type CardVariant = 'default' | 'elevated' | 'interactive';

export type SwitchSize = 'sm' | 'md';

export type SwitchTone = 'accent' | 'status';

export type IconName =
  | 'check'
  | 'check-circle'
  | 'x'
  | 'x-circle'
  | 'alert-triangle'
  | 'alert-circle'
  | 'info'
  | 'circle'
  | 'circle-dot'
  | 'ban'
  | 'clock'
  | 'help-circle'
  | 'more-vertical'
  | 'search'
  | 'copy'
  | 'copy-check'
  | 'shield'
  | 'folder'
  | 'git-merge'
  | 'network'
  | 'lock'
  | 'unlock'
  | 'refresh-cw'
  | 'rotate-cw'
  | 'trash'
  | 'edit'
  | 'plus'
  | 'external-link'
  | 'settings'
  | 'activity'
  | 'globe'
  | 'chevron-right'
  | 'chevron-down'
  | 'eye'
  | 'server'
  | 'sliders-horizontal'
  | 'file-code'
  | 'download'
  | 'upload'
  | 'key-round'
  | 'terminal'
  | 'database'
  | 'bell'
  | 'palette'
  | 'languages'
  | 'minus'
  | 'square'
  | 'link'
  | 'play'
  | 'box'
  | 'cpu'
  | 'cloud'
  | 'layers'
  | 'package'
  | 'rocket'
  | 'braces'
  | 'webhook'
  | 'container'
  | 'hard-drive'
  | 'smartphone'
  | 'layout-grid'
  | 'flame'
  | 'zap'
  | 'bot'
  | 'mail'
  | 'grip-vertical';

export interface TabItem {
  id: string;
  label: string;
  count?: number;
  icon?: IconName;
  disabled?: boolean;
}

export interface SelectOption {
  value: string;
  label: string;
  description?: string;
  disabled?: boolean;
}

export interface RadioOption {
  value: string;
  label: string;
  description?: string;
  disabled?: boolean;
}

export interface DropdownMenuItem {
  id: string;
  label: string;
  icon?: IconName;
  danger?: boolean;
  disabled?: boolean;
  shortcut?: string;
}
