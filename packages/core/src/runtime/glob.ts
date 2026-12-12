// Minimal glob matcher for tool names and paths. Supports *, **, ?
// OWNER: worker A (runtime engine).

/**
 * Match a glob pattern against a value.
 * - * matches any sequence except /
 * - ** matches any sequence including /
 * - ? matches any single character except /
 * - Literal characters must match exactly
 */
export function matchGlob(pattern: string, value: string): boolean {
  const regex = globToRegex(pattern);
  return regex.test(value);
}

function globToRegex(pattern: string): RegExp {
  let regex = '^';
  let i = 0;

  while (i < pattern.length) {
    const char = pattern[i];

    if (char === '*') {
      if (pattern[i + 1] === '*') {
        // ** matches everything including /
        regex += '.*';
        i += 2;
        // Skip optional trailing /
        if (pattern[i] === '/') {
          i++;
        }
      } else {
        // * matches anything except /
        regex += '[^/]*';
        i++;
      }
    } else if (char === '?') {
      // ? matches any single character except /
      regex += '[^/]';
      i++;
    } else if (/[.+^${}()|[\]\\]/.test(char)) {
      // Escape regex special characters
      regex += '\\' + char;
      i++;
    } else {
      regex += char;
      i++;
    }
  }

  regex += '$';
  return new RegExp(regex);
}
