/** Glob matching for source approval lists (AR-GND-04). Supports *, ** and ?. */
export function matchGlob(pattern: string, path: string): boolean {
  if (!pattern || !path) return false;

  // Convert glob pattern to regex
  let regex = '^';
  let i = 0;
  while (i < pattern.length) {
    const c = pattern[i];
    if (c === '*') {
      if (pattern[i + 1] === '*') {
        // ** matches any depth
        regex += '.*';
        i += 2;
        // consume following slash if present
        if (pattern[i] === '/') i++;
      } else {
        // * matches within one path segment (no slashes)
        regex += '[^/]*';
        i++;
      }
    } else if (c === '?') {
      regex += '[^/]';
      i++;
    } else if ('.+^${}()|[]\\'.includes(c)) {
      regex += '\\' + c;
      i++;
    } else {
      regex += c;
      i++;
    }
  }
  regex += '$';

  try {
    return new RegExp(regex).test(path);
  } catch {
    return false;
  }
}

/** Normalize whitespace and quotes for quote matching. */
function normalizeText(text: string): string {
  return text
    .replace(/[‘’]/g, "'") // curly single quotes
    .replace(/[“”]/g, '"') // curly double quotes
    .replace(/\s+/g, ' ') // collapse whitespace
    .trim();
}

export interface SourceQuoteResult {
  found: boolean;
  reason?: string;
  control?: string;
}

/**
 * Verify that a quote appears in an approved source file (AR-GND-02, AR-GND-04).
 * - Source must match one of the approved patterns.
 * - File must exist in the repo.
 * - Quote must appear in the file after normalization.
 * - Quotes under 12 characters are too weak to prove grounding.
 */
export function verifySourceQuote(
  source: string,
  quote: string,
  approvedSources: string[],
  readFile: (path: string) => string | null
): SourceQuoteResult {
  if (!quote || quote.length < 12) {
    return { found: false, reason: 'quote too short (minimum 12 characters)', control: 'AR-GND-02' };
  }

  if (!source) {
    return { found: false, reason: 'source not specified', control: 'AR-GND-04' };
  }

  // Check if source matches any approved pattern
  const approved = approvedSources.some(pattern => matchGlob(pattern, source));
  if (!approved) {
    return { found: false, reason: 'source not in approved list', control: 'AR-GND-04' };
  }

  // Read the file
  const content = readFile(source);
  if (content === null) {
    return { found: false, reason: 'source file not found', control: 'AR-GND-04' };
  }

  // Normalize and search
  const normalizedContent = normalizeText(content);
  const normalizedQuote = normalizeText(quote);

  if (normalizedContent.includes(normalizedQuote)) {
    return { found: true };
  }

  return { found: false, reason: 'quote not found in source', control: 'AR-GND-02' };
}
