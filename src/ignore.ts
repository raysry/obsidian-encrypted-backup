import { DEFAULT_PLUGIN_ID } from "./types.ts";

const MAX_IGNORE_RULES = 2000;
const MAX_PATTERN_LENGTH = 512;

interface CompiledRule {
  dirOnly: boolean;
  anchored: boolean;
  segments: string[];
}

function normalizePosixRelPath(p: string, isWindows: boolean): string {
  const slashNorm = isWindows ? p.replace(/\\/g, "/") : p;
  return slashNorm
    .normalize("NFC")
    .replace(/\/+/g, "/")
    .replace(/^(?:\.\/)+/, "")
    .replace(/^\/+|\/+$/g, "");
}

/**
 * Deterministic O(N * M) single-segment wildcard matcher (* and ?) with zero regex backtracking.
 */
function matchSegmentWildcard(pattern: string, text: string): boolean {
  let pi = 0;
  let ti = 0;
  let starPi = -1;
  let starTi = -1;

  while (ti < text.length) {
    if (pi < pattern.length && (pattern[pi] === "?" || pattern[pi] === text[ti])) {
      pi++;
      ti++;
    } else if (pi < pattern.length && pattern[pi] === "*") {
      starPi = pi;
      starTi = ti;
      pi++;
    } else if (starPi !== -1) {
      pi = starPi + 1;
      starTi++;
      ti = starTi;
    } else {
      return false;
    }
  }
  while (pi < pattern.length && pattern[pi] === "*") {
    pi++;
  }
  return pi === pattern.length;
}

/**
 * Deterministic O(P * S) path-segment matcher supporting `**` segments and prefix directory matching.
 * Immune to catastrophic regex backtracking (ReDoS) for any user-supplied glob.
 */
function matchSegments(patternSegs: string[], pathSegs: string[], anchored: boolean): boolean {
  const m = patternSegs.length;
  const n = pathSegs.length;
  if (m === 0 || n === 0) return false;

  const matchFrom = (startIdx: number): boolean => {
    // dp[j] = whether patternSegs[0..i-1] can match pathSegs[startIdx..startIdx+j-1]
    const subLen = n - startIdx;
    let prev = new Uint8Array(subLen + 1);
    prev[0] = 1;

    for (let i = 0; i < m; i++) {
      const pSeg = patternSegs[i];
      const next = new Uint8Array(subLen + 1);
      if (pSeg === "**") {
        let seen = 0;
        for (let j = 0; j <= subLen; j++) {
          if (prev[j]) seen = 1;
          next[j] = seen;
        }
      } else {
        for (let j = 0; j < subLen; j++) {
          if (prev[j] && matchSegmentWildcard(pSeg, pathSegs[startIdx + j])) {
            next[j + 1] = 1;
          }
        }
      }
      prev = next;
    }

    // Match either the entire path OR any ancestor prefix (matching a dir excludes its contents).
    for (let j = 1; j <= subLen; j++) {
      if (prev[j]) return true;
    }
    return false;
  };

  if (anchored) {
    return matchFrom(0);
  }
  for (let start = 0; start < n; start++) {
    if (matchFrom(start)) return true;
  }
  return false;
}

// Matches data.json, resume.json, and sync-conflict / temp copies (e.g. "data (Conflicted Copy).json", "data.json.bak").
const SENSITIVE_PLUGIN_FILE_RE = /^(?:data|resume)(?:$|[.\s_-])/i;

export interface IgnoreOptions {
  configDir: string;
  includeConfigDir: boolean;
  patternsText: string;
  pluginId?: string;
  pluginDir?: string;
  caseInsensitiveFs?: boolean;
  isWindows?: boolean;
}

export class IgnoreMatcher {
  private readonly protectedPluginDirsLower: Set<string>;
  private readonly configDir: string;
  private readonly configDirLower: string;
  private readonly includeConfigDir: boolean;
  private readonly caseInsensitive: boolean;
  private readonly isWindows: boolean;
  private readonly rules: CompiledRule[];

  constructor(options: IgnoreOptions) {
    this.isWindows = options.isWindows ?? process.platform === "win32";
    this.caseInsensitive =
      options.caseInsensitiveFs ?? (process.platform === "win32" || process.platform === "darwin");

    const normalizedConfig = normalizePosixRelPath(options.configDir, this.isWindows);
    const pluginId = (options.pluginId || DEFAULT_PLUGIN_ID).normalize("NFC");

    this.configDir = normalizedConfig;
    this.configDirLower = normalizedConfig.toLowerCase();
    this.includeConfigDir = options.includeConfigDir;

    // Protect BOTH standard <configDir>/plugins/<pluginId> and custom manifest.dir
    // against leaking data.json, resume.json, or any sync-conflict/backup copy of them.
    this.protectedPluginDirsLower = new Set<string>();
    if (normalizedConfig) {
      this.protectedPluginDirsLower.add(`${normalizedConfig}/plugins/${pluginId}`.toLowerCase());
    }
    if (options.pluginDir) {
      const normPluginDir = normalizePosixRelPath(options.pluginDir, this.isWindows);
      if (normPluginDir) {
        this.protectedPluginDirsLower.add(normPluginDir.toLowerCase());
      }
    }

    this.rules = [];
    const lines = options.patternsText.split(/\r?\n/);
    for (const rawLine of lines) {
      if (this.rules.length >= MAX_IGNORE_RULES) break;
      const trimmed = rawLine.trim();
      if (!trimmed || trimmed.startsWith("#") || trimmed.length > MAX_PATTERN_LENGTH) {
        continue;
      }

      // Normalize pattern separators consistently
      let pattern = trimmed.replace(/\\/g, "/").normalize("NFC").replace(/\/+/g, "/");
      const dirOnly = pattern.endsWith("/");
      pattern = pattern.replace(/\/+$/, "");

      let anchoredByPrefix = false;
      if (pattern.startsWith("./")) {
        anchoredByPrefix = true;
        pattern = pattern.replace(/^(?:\.\/)+/, "");
      }
      if (pattern.startsWith("/")) {
        anchoredByPrefix = true;
        pattern = pattern.replace(/^\/+/, "");
      }
      if (!pattern) {
        continue;
      }

      const anchored = anchoredByPrefix || pattern.includes("/");
      const normalizedPattern = this.caseInsensitive ? pattern.toLowerCase() : pattern;
      const rawSegs = normalizedPattern.split("/").filter((s) => s.length > 0 && s !== ".");
      // Collapse adjacent "**" segments and collapse "***" within non-"**" segments.
      const segments: string[] = [];
      for (const seg of rawSegs) {
        if (seg === "**") {
          if (segments[segments.length - 1] !== "**") {
            segments.push("**");
          }
        } else {
          // Inside a single segment, "**" behaves like "*" (cannot cross "/").
          segments.push(seg.replace(/\*{2,}/g, "*"));
        }
      }
      if (segments.length > 0) {
        this.rules.push({ dirOnly, anchored, segments });
      }
    }
  }

  private isProtectedSecretFile(cleanNfcPath: string): boolean {
    const lower = cleanNfcPath.toLowerCase();
    for (const dir of this.protectedPluginDirsLower) {
      const prefix = `${dir}/`;
      if (lower.startsWith(prefix)) {
        const rest = lower.slice(prefix.length);
        const base = rest.includes("/") ? rest.slice(rest.lastIndexOf("/") + 1) : rest;
        if (SENSITIVE_PLUGIN_FILE_RE.test(base)) {
          return true;
        }
      }
    }
    return false;
  }

  /**
   * Returns true if the relative POSIX path (e.g. "notes/a.md") should be ignored.
   */
  isIgnored(relPosixPath: string, isDir: boolean): boolean {
    const clean = normalizePosixRelPath(relPosixPath, this.isWindows);
    if (!clean) {
      return false;
    }

    if (!isDir && this.isProtectedSecretFile(clean)) {
      return true;
    }

    if (!this.includeConfigDir && this.configDir) {
      if (this.caseInsensitive) {
        const lower = clean.toLowerCase();
        if (lower === this.configDirLower || lower.startsWith(`${this.configDirLower}/`)) {
          return true;
        }
      } else if (clean === this.configDir || clean.startsWith(`${this.configDir}/`)) {
        return true;
      }
    }

    const matchTarget = this.caseInsensitive ? clean.toLowerCase() : clean;
    const allSegs = matchTarget.split("/");
    const parentSegs = allSegs.length > 1 ? allSegs.slice(0, -1) : [];

    for (const rule of this.rules) {
      if (rule.dirOnly) {
        if (isDir) {
          if (matchSegments(rule.segments, allSegs, rule.anchored)) return true;
        } else if (parentSegs.length > 0) {
          if (matchSegments(rule.segments, parentSegs, rule.anchored)) return true;
        }
      } else if (matchSegments(rule.segments, allSegs, rule.anchored)) {
        return true;
      }
    }

    return false;
  }
}
