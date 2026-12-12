// Path canonicalization and security checks.

import { realpathSync, existsSync, statSync } from 'fs';
import { resolve, normalize, sep, basename, dirname } from 'path';

/**
 * Canonicalize a path for security checks:
 * - Resolve relative to root
 * - Normalize (remove . and ..)
 * - Resolve symlinks if path exists
 * - Normalize Unicode to NFC
 * - Return both given path and real path for matching
 */
export interface CanonicalPath {
  given: string;
  real?: string;
  error?: string;
}

export function canonicalizePath(path: string, root: string): CanonicalPath {
  // Reject NUL bytes
  if (path.includes('\0')) {
    return { given: path, error: 'path contains NUL byte' };
  }

  // Normalize Unicode to NFC
  const normalized = path.normalize('NFC');

  // Resolve relative to root and normalize
  const resolved = normalize(resolve(root, normalized));

  // Try to resolve symlinks
  let real: string | undefined;
  try {
    if (existsSync(resolved)) {
      real = realpathSync(resolved);
    } else {
      // Try parent directory
      const parent = dirname(resolved);
      if (existsSync(parent)) {
        const realParent = realpathSync(parent);
        real = normalize(resolve(realParent, basename(resolved)));
      }
    }
  } catch (err) {
    // Permission denied or other error; use resolved path only
  }

  return { given: resolved, real: real && real !== resolved ? real : undefined };
}

/**
 * Check if a path escapes the root directory.
 */
export function escapesRoot(path: string, root: string): boolean {
  const normalizedRoot = normalize(resolve(root));
  const normalizedPath = normalize(resolve(root, path));

  // Path must start with root
  return !normalizedPath.startsWith(normalizedRoot + sep) && normalizedPath !== normalizedRoot;
}

/**
 * Case-insensitive path comparison on macOS and Windows.
 */
export function pathMatches(pattern: string, path: string, platform: string = process.platform): boolean {
  if (platform === 'darwin' || platform === 'win32') {
    return pattern.toLowerCase() === path.toLowerCase();
  }
  return pattern === path;
}

/**
 * Check if path matches a pattern (basename or full path).
 * Returns true if pattern matches the full path or just the basename.
 */
export function matchesPathPattern(pattern: string, path: string, platform: string = process.platform): boolean {
  const pathBase = basename(path);

  // Case-insensitive on macOS and Windows
  if (platform === 'darwin' || platform === 'win32') {
    const lowerPattern = pattern.toLowerCase();
    const lowerPath = path.toLowerCase();
    const lowerBase = pathBase.toLowerCase();

    // If pattern has no slash, match basename only
    if (!pattern.includes('/') && !pattern.includes('\\')) {
      return lowerPattern === lowerBase;
    }

    // Otherwise match full path
    return lowerPattern === lowerPath;
  }

  // Case-sensitive
  if (!pattern.includes('/') && !pattern.includes('\\')) {
    return pattern === pathBase;
  }

  return pattern === path;
}
