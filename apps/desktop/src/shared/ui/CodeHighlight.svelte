<script lang="ts">
  import { CODE_TOKEN_CLASSES, tokenizeCode, type CodeLanguage } from './codeTokenizer';
  import { cn } from './utils';

  interface Props {
    code: string;
    language?: CodeLanguage;
    showLineNumbers?: boolean;
    class?: string;
  }

  let { code, language = 'auto', showLineNumbers = true, class: className = '' }: Props = $props();

  let lines = $derived(tokenizeCode(code || '', language));
</script>

<pre class={cn('m-0 font-mono text-xs leading-relaxed text-foreground', className)}><code
    class="block"
    >{#each lines as line, lineIndex (lineIndex)}<div
        class="flex min-w-max items-baseline gap-3">{#if showLineNumbers}<span
            aria-hidden="true"
            class="w-7 shrink-0 text-right text-[11px] text-muted-fg/55 select-none tabular-nums"
            >{lineIndex + 1}</span
          >{/if}<span class="whitespace-pre"
          >{#if line.length === 0}&#8203;{:else}{#each line as token, tokenIdx (tokenIdx)}<span
                class={CODE_TOKEN_CLASSES[token.kind]}>{token.text}</span
              >{/each}{/if}</span
        ></div>{/each}</code
  ></pre>
