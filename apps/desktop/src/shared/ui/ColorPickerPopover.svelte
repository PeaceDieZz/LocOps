<script lang="ts">
  import { Popover } from 'bits-ui';
  import { t } from '../i18n/localizationService.svelte';
  import { cn } from './utils';

  interface Props {
    value: string;
    isActive?: boolean;
    label: string;
    hexLabel?: string;
    ariaLabel?: string;
    onchange?: (hex: string) => void;
    class?: string;
  }

  let {
    value = $bindable('#2f81f7'),
    isActive = false,
    label,
    hexLabel = 'HEX',
    ariaLabel,
    onchange,
    class: className = '',
  }: Props = $props();

  let open = $state(false);
  let hue = $state(215);
  let sat = $state(81);
  let val = $state(97);
  let hexInput = $state('#2f81f7');
  let svBoxEl: HTMLDivElement | null = $state(null);
  let draggingSv = $state(false);

  function clamp(n: number, min: number, max: number): number {
    return Math.min(max, Math.max(min, n));
  }

  function hexToHsv(hex: string): { h: number; s: number; v: number } | null {
    const clean = hex.trim().replace(/^#/, '');
    if (!/^[0-9a-fA-F]{6}$/.test(clean)) return null;
    const r = parseInt(clean.slice(0, 2), 16) / 255;
    const g = parseInt(clean.slice(2, 4), 16) / 255;
    const b = parseInt(clean.slice(4, 6), 16) / 255;
    const max = Math.max(r, g, b);
    const min = Math.min(r, g, b);
    const d = max - min;
    let h = 0;
    if (d !== 0) {
      if (max === r) h = ((g - b) / d) % 6;
      else if (max === g) h = (b - r) / d + 2;
      else h = (r - g) / d + 4;
      h = Math.round(h * 60);
      if (h < 0) h += 360;
    }
    const s = max === 0 ? 0 : Math.round((d / max) * 100);
    const v = Math.round(max * 100);
    return { h, s, v };
  }

  function hsvToHex(h: number, s: number, v: number): string {
    const sn = clamp(s, 0, 100) / 100;
    const vn = clamp(v, 0, 100) / 100;
    const hn = ((h % 360) + 360) % 360;
    const c = vn * sn;
    const x = c * (1 - Math.abs(((hn / 60) % 2) - 1));
    const m = vn - c;

    let rp = 0;
    let gp = 0;
    let bp = 0;
    if (hn < 60) {
      rp = c;
      gp = x;
    } else if (hn < 120) {
      rp = x;
      gp = c;
    } else if (hn < 180) {
      gp = c;
      bp = x;
    } else if (hn < 240) {
      gp = x;
      bp = c;
    } else if (hn < 300) {
      rp = x;
      bp = c;
    } else {
      rp = c;
      bp = x;
    }

    const toHex = (n: number) =>
      Math.round((n + m) * 255)
        .toString(16)
        .padStart(2, '0');
    return `#${toHex(rp)}${toHex(gp)}${toHex(bp)}`;
  }

  $effect(() => {
    const clean = value.trim().toLowerCase();
    if (/^#[0-9a-f]{6}$/.test(clean) && !draggingSv) {
      hexInput = clean;
      const parsed = hexToHsv(clean);
      if (parsed) {
        hue = parsed.h;
        sat = parsed.s;
        val = parsed.v;
      }
    }
  });

  function commitHsv(nextH: number, nextS: number, nextV: number): void {
    hue = clamp(Math.round(nextH), 0, 360);
    sat = clamp(Math.round(nextS), 0, 100);
    val = clamp(Math.round(nextV), 0, 100);
    const nextHex = hsvToHex(hue, sat, val);
    hexInput = nextHex;
    value = nextHex;
    onchange?.(nextHex);
  }

  function updateFromPointer(clientX: number, clientY: number): void {
    if (!svBoxEl) return;
    const rect = svBoxEl.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;
    const ratioX = clamp((clientX - rect.left) / rect.width, 0, 1);
    const ratioY = clamp((clientY - rect.top) / rect.height, 0, 1);
    commitHsv(hue, ratioX * 100, (1 - ratioY) * 100);
  }

  function handleHexInput(raw: string): void {
    hexInput = raw;
    const trimmed = raw.trim().toLowerCase();
    const withHash = trimmed.startsWith('#') ? trimmed : `#${trimmed}`;
    if (/^#[0-9a-f]{6}$/.test(withHash)) {
      value = withHash;
      const parsed = hexToHsv(withHash);
      if (parsed) {
        hue = parsed.h;
        sat = parsed.s;
        val = parsed.v;
      }
      onchange?.(withHash);
    }
  }
</script>

<Popover.Root bind:open>
  <Popover.Trigger
    type="button"
    aria-label={ariaLabel ?? label}
    class={cn(
      'inline-flex h-[28px] shrink-0 cursor-pointer items-center gap-1.5 rounded-full border pl-1.5 pr-3 text-xs font-medium transition-all',
      isActive
        ? 'border-foreground bg-surface-active text-foreground ring-2 ring-accent/35 ring-offset-1 ring-offset-surface'
        : 'border-border-subtle bg-background text-secondary-fg hover:border-border-hover hover:bg-surface-hover hover:text-foreground',
      className
    )}
  >
    <span
      class="block size-4 shrink-0 aspect-square rounded-full border border-border-subtle shadow-inner"
      style:background={isActive
        ? value
        : 'conic-gradient(from 90deg, #f43f5e, #f59e0b, #10b981, #06b6d4, #3b82f6, #8b5cf6, #f43f5e)'}
    ></span>
    <span>{isActive ? value.toUpperCase() : label}</span>
  </Popover.Trigger>

  <Popover.Portal>
    <Popover.Content
      side="top"
      sideOffset={8}
      align="start"
      class="z-[1200] w-60 animate-[locops-popover-in_150ms_ease-out] rounded-[var(--radius-md)] border border-border bg-elevated p-3 text-foreground shadow-[var(--shadow-lg)] outline-none"
    >
      <div class="flex flex-col gap-3">
        <!-- 2D Saturation/Value Picker -->
        <div
          bind:this={svBoxEl}
          role="slider"
          tabindex="0"
          aria-label={label}
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={sat}
          class="relative h-32 w-full cursor-crosshair select-none overflow-hidden rounded-[var(--radius-sm)] border border-border-subtle"
          style:background-color={`hsl(${hue} 100% 50%)`}
          onpointerdown={(e) => {
            draggingSv = true;
            (e.currentTarget as HTMLDivElement).setPointerCapture(e.pointerId);
            updateFromPointer(e.clientX, e.clientY);
          }}
          onpointermove={(e) => {
            if (draggingSv) {
              updateFromPointer(e.clientX, e.clientY);
            }
          }}
          onpointerup={(e) => {
            draggingSv = false;
            try {
              (e.currentTarget as HTMLDivElement).releasePointerCapture(e.pointerId);
            } catch {
              // ignore
            }
          }}
          onkeydown={(e) => {
            const step = e.shiftKey ? 10 : 3;
            if (e.key === 'ArrowRight') {
              e.preventDefault();
              commitHsv(hue, sat + step, val);
            } else if (e.key === 'ArrowLeft') {
              e.preventDefault();
              commitHsv(hue, sat - step, val);
            } else if (e.key === 'ArrowUp') {
              e.preventDefault();
              commitHsv(hue, sat, val + step);
            } else if (e.key === 'ArrowDown') {
              e.preventDefault();
              commitHsv(hue, sat, val - step);
            }
          }}
        >
          <div
            class="pointer-events-none absolute inset-0"
            style="background: linear-gradient(to right, #ffffff, transparent);"
          ></div>
          <div
            class="pointer-events-none absolute inset-0"
            style="background: linear-gradient(to top, #000000, transparent);"
          ></div>
          <div
            aria-hidden="true"
            class="pointer-events-none absolute size-3.5 -translate-x-1/2 translate-y-1/2 rounded-full border-2 border-white shadow-[0_0_0_1px_rgba(0,0,0,0.45)]"
            style:left={`${sat}%`}
            style:bottom={`${val}%`}
          ></div>
        </div>

        <!-- Hue Slider -->
        <div class="flex items-center gap-2.5">
          <span
            class="size-6 shrink-0 rounded-[var(--radius-xs)] border border-border"
            style:background-color={value}
          ></span>
          <input
            type="range"
            min="0"
            max="359"
            value={hue}
            aria-label={t('projects.colorHueLabel')}
            oninput={(e) => commitHsv(Number(e.currentTarget.value), sat, val)}
            class="h-2.5 w-full cursor-pointer appearance-none rounded-full border border-border-subtle outline-none"
            style="background: linear-gradient(to right, #ff0000, #ffff00, #00ff00, #00ffff, #0000ff, #ff00ff, #ff0000);"
          />
        </div>

        <!-- Hex Input -->
        <div class="flex items-center gap-2">
          <span class="text-[11px] font-semibold uppercase tracking-wider text-muted-fg">
            {hexLabel}
          </span>
          <input
            type="text"
            value={hexInput}
            maxlength={7}
            spellcheck={false}
            oninput={(e) => handleHexInput(e.currentTarget.value)}
            class="h-7 min-w-0 flex-1 rounded-[var(--radius-xs)] border border-border bg-background px-2 font-mono text-xs text-foreground outline-none focus:border-accent"
          />
        </div>
      </div>
    </Popover.Content>
  </Popover.Portal>
</Popover.Root>
