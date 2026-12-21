<script lang="ts">
  import { useId } from 'bits-ui';
  import { CODE_TOKEN_CLASSES, tokenizeCodeRaw, type CodeLanguage } from './codeTokenizer';
  import { cn } from './utils';

  interface Props {
    value?: string;
    language?: CodeLanguage;
    placeholder?: string;
    label?: string;
    error?: string;
    hint?: string;
    id?: string;
    rows?: number;
    disabled?: boolean;
    class?: string;
    ariaLabel?: string;
    testId?: string;
  }

  let {
    value = $bindable(''),
    language = 'auto',
    placeholder = '',
    label,
    error,
    hint,
    id,
    rows = 9,
    disabled = false,
    class: className = '',
    ariaLabel,
    testId,
  }: Props = $props();

  const generatedId = useId();
  const controlId = $derived(id ?? generatedId);

  let textareaEl = $state<HTMLTextAreaElement | null>(null);
  let highlightEl = $state<HTMLPreElement | null>(null);
  let gutterEl = $state<HTMLDivElement | null>(null);

  let lines = $derived(tokenizeCodeRaw(value || '', language));
  let lineCount = $derived(Math.max(1, lines.length));
  let minHeightPx = $derived(Math.max(rows, 4) * 19.2 + 24);

  function syncScroll(): void {
    if (!textareaEl) return;
    if (highlightEl) {
      highlightEl.scrollTop = textareaEl.scrollTop;
      highlightEl.scrollLeft = textareaEl.scrollLeft;
    }
    if (gutterEl) {
      gutterEl.scrollTop = textareaEl.scrollTop;
    }
  }

  function handleKeyDown(event: KeyboardEvent): void {
    if (event.key !== 'Tab' || disabled || !textareaEl) return;
    event.preventDefault();
    const start = textareaEl.selectionStart;
    const end = textareaEl.selectionEnd;
    const next = `${value.slice(0, start)}  ${value.slice(end)}`;
    value = next;
    requestAnimationFrame(() => {
      if (!textareaEl) return;
      textareaEl.selectionStart = start + 2;
      textareaEl.selectionEnd = start + 2;
      syncScroll();
    });
  }
</script>

<div class={cn('flex flex-col gap-1.5', className)}>
  {#if label}
    <label for={controlId} class="text-xs font-medium text-secondary-fg">
      {label}
    </label>
  {/if}

  <div
    class={cn(
      'relative flex overflow-hidden rounded-[var(--radius-sm)] border bg-background transition-colors duration-150',
      'focus-within:border-accent focus-within:ring-2 focus-within:ring-accent-subtle',
      error ? 'border-danger-border' : 'border-border',
      disabled && 'opacity-55'
    )}
    style:min-height={`${minHeightPx}px`}
    style:max-height="360px"
  >
    <!-- Line-number gutter -->
    <div
      bind:this={gutterEl}
      aria-hidden="true"
      class="w-10 shrink-0 overflow-hidden border-r border-border-subtle bg-canvas/50 py-3 pr-2 text-right font-mono text-[11px] leading-[19.2px] text-muted-fg/60 select-none tabular-nums"
    >
      {#each { length: lineCount } as _, idx (idx)}
        <div class="h-[19.2px] leading-[19.2px]">{idx + 1}</div>
      {/each}
    </div>

    <!-- Layered Highlight <pre> + Transparent Input <textarea> -->
    <div class="relative min-w-0 flex-1">
      <pre
        bind:this={highlightEl}
        aria-hidden="true"
        class="pointer-events-none absolute inset-0 m-0 overflow-hidden p-3 font-mono text-xs leading-[19.2px] text-foreground select-none"><code
          class="block whitespace-pre"
          >{#each lines as line, lineIndex (lineIndex)}<div
              class="h-[19.2px] leading-[19.2px]">{#if line.length === 0}&#8203;{:else}{#each line as token, tokenIdx (tokenIdx)}<span
                    class={CODE_TOKEN_CLASSES[token.kind]}>{token.text}</span
                  >{/each}{/if}</div>{/each}</code
        ></pre>

      <textarea
        bind:this={textareaEl}
        id={controlId}
        bind:value
        {rows}
        {placeholder}
        {disabled}
        wrap="off"
        spellcheck={false}
        autocapitalize="off"
        autocomplete="off"
        data-testid={testId}
        aria-label={ariaLabel || label || 'Code editor'}
        aria-invalid={error ? 'true' : undefined}
        onscroll={syncScroll}
        onkeydown={handleKeyDown}
        class={cn(
          'relative z-10 h-full w-full resize-none overflow-auto border-0 bg-transparent p-3 font-mono text-xs leading-[19.2px] text-transparent caret-foreground outline-none',
          'whitespace-pre placeholder:text-muted-fg/60 disabled:cursor-not-allowed'
        )}></textarea>
    </div>
  </div>

  {#if error}
    <span class="text-xs text-danger-fg" role="alert">{error}</span>
  {:else if hint}
    <span class="text-xs text-muted-fg">{hint}</span>
  {/if}
</div>
