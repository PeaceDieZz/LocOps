<script lang="ts">
  import type { IconName } from '../../types/tokens';
  import { cn } from './utils';
  import Activity from '@lucide/svelte/icons/activity';
  import AlertCircle from '@lucide/svelte/icons/alert-circle';
  import AlertTriangle from '@lucide/svelte/icons/alert-triangle';
  import Ban from '@lucide/svelte/icons/ban';
  import Bell from '@lucide/svelte/icons/bell';
  import Bot from '@lucide/svelte/icons/bot';
  import Box from '@lucide/svelte/icons/box';
  import Braces from '@lucide/svelte/icons/braces';
  import Check from '@lucide/svelte/icons/check';
  import CheckCircle2 from '@lucide/svelte/icons/check-circle-2';
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import Circle from '@lucide/svelte/icons/circle';
  import CircleDot from '@lucide/svelte/icons/circle-dot';
  import Clock from '@lucide/svelte/icons/clock';
  import Cloud from '@lucide/svelte/icons/cloud';
  import Container from '@lucide/svelte/icons/container';
  import Copy from '@lucide/svelte/icons/copy';
  import CopyCheck from '@lucide/svelte/icons/copy-check';
  import Cpu from '@lucide/svelte/icons/cpu';
  import Database from '@lucide/svelte/icons/database';
  import Download from '@lucide/svelte/icons/download';
  import ExternalLink from '@lucide/svelte/icons/external-link';
  import Eye from '@lucide/svelte/icons/eye';
  import FileCode2 from '@lucide/svelte/icons/file-code-2';
  import Flame from '@lucide/svelte/icons/flame';
  import Folder from '@lucide/svelte/icons/folder';
  import GitMerge from '@lucide/svelte/icons/git-merge';
  import Globe from '@lucide/svelte/icons/globe';
  import GripVertical from '@lucide/svelte/icons/grip-vertical';
  import HardDrive from '@lucide/svelte/icons/hard-drive';
  import HelpCircle from '@lucide/svelte/icons/help-circle';
  import Info from '@lucide/svelte/icons/info';
  import KeyRound from '@lucide/svelte/icons/key-round';
  import Languages from '@lucide/svelte/icons/languages';
  import Layers from '@lucide/svelte/icons/layers';
  import LayoutGrid from '@lucide/svelte/icons/layout-grid';
  import Link2 from '@lucide/svelte/icons/link-2';
  import Lock from '@lucide/svelte/icons/lock';
  import Mail from '@lucide/svelte/icons/mail';
  import Minus from '@lucide/svelte/icons/minus';
  import MoreVertical from '@lucide/svelte/icons/more-vertical';
  import Network from '@lucide/svelte/icons/network';
  import Package from '@lucide/svelte/icons/package';
  import Palette from '@lucide/svelte/icons/palette';
  import Pencil from '@lucide/svelte/icons/pencil';
  import Play from '@lucide/svelte/icons/play';
  import Plus from '@lucide/svelte/icons/plus';
  import RefreshCw from '@lucide/svelte/icons/refresh-cw';
  import Rocket from '@lucide/svelte/icons/rocket';
  import RotateCw from '@lucide/svelte/icons/rotate-cw';
  import Search from '@lucide/svelte/icons/search';
  import Server from '@lucide/svelte/icons/server';
  import Settings from '@lucide/svelte/icons/settings';
  import Shield from '@lucide/svelte/icons/shield';
  import SlidersHorizontal from '@lucide/svelte/icons/sliders-horizontal';
  import Smartphone from '@lucide/svelte/icons/smartphone';
  import Square from '@lucide/svelte/icons/square';
  import Terminal from '@lucide/svelte/icons/terminal';
  import Trash2 from '@lucide/svelte/icons/trash-2';
  import Unlock from '@lucide/svelte/icons/unlock';
  import Upload from '@lucide/svelte/icons/upload';
  import Webhook from '@lucide/svelte/icons/webhook';
  import X from '@lucide/svelte/icons/x';
  import XCircle from '@lucide/svelte/icons/x-circle';
  import Zap from '@lucide/svelte/icons/zap';

  const ICON_MAP: Record<IconName, typeof Activity> = {
    activity: Activity,
    'alert-circle': AlertCircle,
    'alert-triangle': AlertTriangle,
    ban: Ban,
    bell: Bell,
    check: Check,
    'check-circle': CheckCircle2,
    'chevron-down': ChevronDown,
    'chevron-right': ChevronRight,
    circle: Circle,
    'circle-dot': CircleDot,
    clock: Clock,
    copy: Copy,
    'copy-check': CopyCheck,
    database: Database,
    download: Download,
    edit: Pencil,
    'external-link': ExternalLink,
    eye: Eye,
    'file-code': FileCode2,
    folder: Folder,
    'git-merge': GitMerge,
    globe: Globe,
    'help-circle': HelpCircle,
    info: Info,
    'key-round': KeyRound,
    languages: Languages,
    link: Link2,
    lock: Lock,
    minus: Minus,
    'more-vertical': MoreVertical,
    network: Network,
    palette: Palette,
    play: Play,
    plus: Plus,
    'refresh-cw': RefreshCw,
    'rotate-cw': RotateCw,
    search: Search,
    server: Server,
    settings: Settings,
    shield: Shield,
    'sliders-horizontal': SlidersHorizontal,
    square: Square,
    terminal: Terminal,
    trash: Trash2,
    unlock: Unlock,
    upload: Upload,
    x: X,
    'x-circle': XCircle,
    box: Box,
    cpu: Cpu,
    cloud: Cloud,
    layers: Layers,
    package: Package,
    rocket: Rocket,
    braces: Braces,
    webhook: Webhook,
    container: Container,
    'hard-drive': HardDrive,
    smartphone: Smartphone,
    'layout-grid': LayoutGrid,
    flame: Flame,
    zap: Zap,
    bot: Bot,
    mail: Mail,
    'grip-vertical': GripVertical,
  };

  interface Props {
    name: IconName;
    size?: number;
    strokeWidth?: number;
    class?: string;
    ariaHidden?: boolean;
    ariaLabel?: string;
  }

  let {
    name,
    size = 16,
    strokeWidth = 2,
    class: className = '',
    ariaHidden = true,
    ariaLabel,
  }: Props = $props();

  const IconComponent = $derived(ICON_MAP[name]);
</script>

<IconComponent
  {size}
  {strokeWidth}
  class={cn('inline-block shrink-0 align-middle', className)}
  aria-hidden={ariaLabel ? undefined : ariaHidden}
  aria-label={ariaLabel}
  role={ariaLabel ? 'img' : undefined}
/>
