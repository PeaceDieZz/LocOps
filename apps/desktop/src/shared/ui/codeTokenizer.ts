export type CodeLanguage = 'caddyfile' | 'json' | 'auto';

export type CodeTokenKind =
  | 'comment'
  | 'site'
  | 'directive'
  | 'key'
  | 'string'
  | 'number'
  | 'boolean'
  | 'null'
  | 'punctuation'
  | 'plain';

export interface CodeToken {
  kind: CodeTokenKind;
  text: string;
}

const CADDY_DIRECTIVES = new Set([
  'reverse_proxy',
  'tls',
  'encode',
  'header',
  'header_up',
  'header_down',
  'handle',
  'handle_path',
  'route',
  'respond',
  'redir',
  'file_server',
  'root',
  'log',
  'import',
  'rewrite',
  'uri',
  'try_files',
  'basic_auth',
  'transport',
  'flush_interval',
  'dial_timeout',
  'versions',
  'protocols',
  'ca',
  'internal',
  'on_demand',
  'gzip',
  'zstd',
  'br',
  'lb_policy',
  'health_uri',
  'tls_insecure_skip_verify',
  'auto_https',
  'local_certs',
  'admin',
  'email',
  'debug',
  'http_port',
  'https_port',
  'browse',
  'php_fastcgi',
  'templates',
  'push',
]);

export const CODE_TOKEN_CLASSES: Record<CodeTokenKind, string> = {
  comment: 'text-muted-fg italic',
  site: 'text-info-fg font-semibold',
  directive: 'text-accent font-medium',
  key: 'text-info-fg font-medium',
  string: 'text-success-fg',
  number: 'text-warning-fg',
  boolean: 'text-warning-fg font-medium',
  null: 'text-danger-fg font-medium',
  punctuation: 'text-muted-fg',
  plain: 'text-foreground',
};

export function detectCodeLanguage(source: string): 'caddyfile' | 'json' {
  const trimmed = source.trimStart();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    // Caddyfile global options blocks look like "{\n  admin ...\n}", whereas JSON has quotes after '{'
    if (trimmed.startsWith('[')) return 'json';
    const afterBrace = trimmed.slice(1).trimStart();
    if (afterBrace.startsWith('"') || afterBrace.startsWith('}')) {
      return 'json';
    }
  }
  return 'caddyfile';
}

export function formatCodeForDisplay(
  source: string,
  language: CodeLanguage
): {
  formatted: string;
  resolvedLanguage: 'caddyfile' | 'json';
} {
  const resolved = language === 'auto' ? detectCodeLanguage(source) : language;
  if (resolved === 'json') {
    try {
      const parsed = JSON.parse(source);
      return {
        formatted: JSON.stringify(parsed, null, 2),
        resolvedLanguage: 'json',
      };
    } catch {
      return { formatted: source, resolvedLanguage: 'json' };
    }
  }
  return { formatted: source, resolvedLanguage: 'caddyfile' };
}

function tokenizeJsonLine(line: string): CodeToken[] {
  const tokens: CodeToken[] = [];
  const regex =
    /("(?:\\.|[^"\\])*")(\s*:)?|(\btrue\b|\bfalse\b)|(\bnull\b)|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)|([{}[\],:])/g;
  let lastIndex = 0;
  let match: RegExpExecArray | null;

  while ((match = regex.exec(line)) !== null) {
    if (match.index > lastIndex) {
      tokens.push({ kind: 'plain', text: line.slice(lastIndex, match.index) });
    }

    if (match[1] !== undefined) {
      if (match[2] !== undefined) {
        tokens.push({ kind: 'key', text: match[1] });
        tokens.push({ kind: 'punctuation', text: match[2] });
      } else {
        tokens.push({ kind: 'string', text: match[1] });
      }
    } else if (match[3] !== undefined) {
      tokens.push({ kind: 'boolean', text: match[3] });
    } else if (match[4] !== undefined) {
      tokens.push({ kind: 'null', text: match[4] });
    } else if (match[5] !== undefined) {
      tokens.push({ kind: 'number', text: match[5] });
    } else if (match[6] !== undefined) {
      tokens.push({ kind: 'punctuation', text: match[6] });
    }

    lastIndex = regex.lastIndex;
  }

  if (lastIndex < line.length) {
    tokens.push({ kind: 'plain', text: line.slice(lastIndex) });
  }
  return tokens;
}

function tokenizeCaddyInline(segment: string, preferDirective: boolean): CodeToken[] {
  const tokens: CodeToken[] = [];
  const regex =
    /("(?:\\.|[^"\\])*")|(\{[^}]*\})|([{}])|(\b(?:https?:\/\/)?(?:localhost|(?:\d{1,3}\.){3}\d{1,3})(?::\d{1,5})?\b|:\d{1,5}\b)|(\S+)/g;
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  let firstWordSeen = false;

  while ((match = regex.exec(segment)) !== null) {
    if (match.index > lastIndex) {
      tokens.push({ kind: 'plain', text: segment.slice(lastIndex, match.index) });
    }

    if (match[1] !== undefined) {
      tokens.push({ kind: 'string', text: match[1] });
    } else if (match[2] !== undefined) {
      tokens.push({ kind: 'boolean', text: match[2] });
    } else if (match[3] !== undefined) {
      tokens.push({ kind: 'punctuation', text: match[3] });
    } else if (match[4] !== undefined) {
      tokens.push({ kind: 'number', text: match[4] });
      firstWordSeen = true;
    } else if (match[5] !== undefined) {
      const word = match[5];
      if (!firstWordSeen && !preferDirective && word.includes('.')) {
        tokens.push({ kind: 'site', text: word });
      } else if ((!firstWordSeen && preferDirective) || CADDY_DIRECTIVES.has(word)) {
        tokens.push({ kind: 'directive', text: word });
      } else if (word === 'on' || word === 'off' || word === 'http' || word === 'https') {
        tokens.push({ kind: 'boolean', text: word });
      } else if (/^\d+(?:ms|s|m|h)?$/.test(word)) {
        tokens.push({ kind: 'number', text: word });
      } else {
        tokens.push({ kind: 'plain', text: word });
      }
      firstWordSeen = true;
    }

    lastIndex = regex.lastIndex;
  }

  if (lastIndex < segment.length) {
    tokens.push({ kind: 'plain', text: segment.slice(lastIndex) });
  }
  return tokens;
}

function tokenizeCaddyLine(
  line: string,
  depthBefore: number
): {
  tokens: CodeToken[];
  depthAfter: number;
} {
  const tokens: CodeToken[] = [];
  const trimmed = line.trimStart();
  const indent = line.slice(0, line.length - trimmed.length);
  if (indent) {
    tokens.push({ kind: 'plain', text: indent });
  }

  if (!trimmed) {
    return { tokens, depthAfter: depthBefore };
  }

  if (trimmed.startsWith('#')) {
    tokens.push({ kind: 'comment', text: trimmed });
    return { tokens, depthAfter: depthBefore };
  }

  // Split trailing # comment outside quotes
  let inQuotes = false;
  let commentIdx = -1;
  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i];
    if (ch === '"' && trimmed[i - 1] !== '\\') {
      inQuotes = !inQuotes;
    } else if (!inQuotes && ch === '#' && (i === 0 || /\s/.test(trimmed[i - 1] ?? ''))) {
      commentIdx = i;
      break;
    }
  }

  const codePart = commentIdx >= 0 ? trimmed.slice(0, commentIdx) : trimmed;
  const commentPart = commentIdx >= 0 ? trimmed.slice(commentIdx) : '';

  const isTopLevelSiteHeader =
    depthBefore === 0 && codePart.trimEnd().endsWith('{') && !codePart.trimStart().startsWith('{');

  if (isTopLevelSiteHeader) {
    const braceIdx = codePart.lastIndexOf('{');
    const addrPart = codePart.slice(0, braceIdx);
    const trailingSpace = addrPart.length - addrPart.trimEnd().length;
    tokens.push({ kind: 'site', text: addrPart.trimEnd() });
    if (trailingSpace > 0) {
      tokens.push({ kind: 'plain', text: addrPart.slice(addrPart.length - trailingSpace) });
    }
    tokens.push({ kind: 'punctuation', text: '{' });
    const restAfterBrace = codePart.slice(braceIdx + 1);
    if (restAfterBrace) {
      tokens.push({ kind: 'plain', text: restAfterBrace });
    }
  } else {
    tokens.push(...tokenizeCaddyInline(codePart, depthBefore > 0));
  }

  if (commentPart) {
    tokens.push({ kind: 'comment', text: commentPart });
  }

  let nextDepth = depthBefore;
  let quoted = false;
  for (let i = 0; i < codePart.length; i++) {
    const c = codePart[i];
    if (c === '"' && codePart[i - 1] !== '\\') quoted = !quoted;
    if (!quoted) {
      if (c === '{') nextDepth++;
      else if (c === '}' && nextDepth > 0) nextDepth--;
    }
  }

  return { tokens, depthAfter: nextDepth };
}

export function tokenizeCodeRaw(source: string, language: CodeLanguage = 'auto'): CodeToken[][] {
  const resolvedLanguage = language === 'auto' ? detectCodeLanguage(source) : language;
  const lines = source.split(/\r?\n/);

  if (resolvedLanguage === 'json') {
    return lines.map((line) => tokenizeJsonLine(line));
  }

  let depth = 0;
  return lines.map((line) => {
    const res = tokenizeCaddyLine(line, depth);
    depth = res.depthAfter;
    return res.tokens;
  });
}

export function tokenizeCode(source: string, language: CodeLanguage = 'auto'): CodeToken[][] {
  const { formatted, resolvedLanguage } = formatCodeForDisplay(source, language);
  return tokenizeCodeRaw(formatted, resolvedLanguage);
}
