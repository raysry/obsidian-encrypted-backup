import { DEFAULT_PLUGIN_ID } from "./types.ts";

interface CompiledRule {
  dirOnly: boolean;
  regex: RegExp;
}

function escapeRegexChar(ch: string): string {
  return ch.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function normalizePosixRelPath(p: string): string {
  return p
    .replace(/\\/g, "/")
    .replace(/\/+/g, "/")
    .replace(/^(?:\.\/)+/, "")
    .replace(/^\/+|\/+$/g, "");
}

function globToRegexSource(rawGlob: string): string {
  // Collapse redundant wildcards to avoid catastrophic regex backtracking (ReDoS).
  const glob = rawGlob
    .replace(/\*{3,}/g, "**")
    .replace(/(?:\*\*\/){2,}/g, "**/");

  let out = "";
  let i = 0;
  while (i < glob.length) {
    const ch = glob[i];
    if (ch === "*") {
      if (glob[i + 1] === "*") {
        const atSegStart = i === 0 || glob[i - 1] === "/";
        if (atSegStart && glob[i + 2] === "/") {
          out += "(?:.*/)?";
          i += 3;
        } else {
          out += ".*";
          i += 2;
        }
      } else {
        out += "[^/]*";
        i += 1;
      }
    } else if (ch === "?") {
      out += "[^/]";
      i += 1;
    } else {
      out += escapeRegexChar(ch);
      i += 1;
    }
  }
  return out;
}

export interface IgnoreOptions {
  configDir: string;
  includeConfigDir: boolean;
  patternsText: string;
  pluginId?: string;
  pluginDir?: string;
  caseInsensitiveFs?: boolean;
}

export class IgnoreMatcher {
  private readonly mandatoryExactPathsLower: Set<string>;
  private readonly configDir: string;
  private readonly configDirLower: string;
  private readonly includeConfigDir: boolean;
  private readonly caseInsensitiveConfig: boolean;
  private readonly rules: CompiledRule[];

  constructor(options: IgnoreOptions) {
    const normalizedConfig = normalizePosixRelPath(options.configDir);
    const pluginId = options.pluginId || DEFAULT_PLUGIN_ID;

    this.configDir = normalizedConfig;
    this.configDirLower = normalizedConfig.toLowerCase();
    this.includeConfigDir = options.includeConfigDir;
    this.caseInsensitiveConfig =
      options.caseInsensitiveFs ?? (process.platform === "win32" || process.platform === "darwin");

    // Always exclude this plugin's own configuration/state files (contains plaintext password),
    // matched case-insensitively and covering both standard pluginId path and custom manifest.dir.
    const mandatory = new Set<string>();
    if (normalizedConfig) {
      mandatory.add(`${normalizedConfig}/plugins/${pluginId}/data.json`.toLowerCase());
      mandatory.add(`${normalizedConfig}/plugins/${pluginId}/resume.json`.toLowerCase());
    }
    if (options.pluginDir) {
      const normPluginDir = normalizePosixRelPath(options.pluginDir);
      if (normPluginDir) {
        mandatory.add(`${normPluginDir}/data.json`.toLowerCase());
        mandatory.add(`${normPluginDir}/resume.json`.toLowerCase());
      }
    }
    this.mandatoryExactPathsLower = mandatory;

    this.rules = [];
    const lines = options.patternsText.split(/\r?\n/);
    for (const rawLine of lines) {
      const trimmed = rawLine.trim();
      if (!trimmed || trimmed.startsWith("#")) {
        continue;
      }

      let pattern = trimmed.replace(/\\/g, "/").replace(/\/+/g, "/");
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
      const body = globToRegexSource(pattern);
      const regex = anchored
        ? new RegExp(`^${body}(?:/.*)?$`)
        : new RegExp(`(?:^|/)${body}(?:/.*)?$`);
      this.rules.push({ dirOnly, regex });
    }
  }

  /**
   * Returns true if the relative POSIX path (e.g. "notes/a.md") should be ignored.
   */
  isIgnored(relPosixPath: string, isDir: boolean): boolean {
    const clean = normalizePosixRelPath(relPosixPath);
    if (!clean) {
      return false;
    }

    if (this.mandatoryExactPathsLower.has(clean.toLowerCase())) {
      return true;
    }

    if (!this.includeConfigDir && this.configDir) {
      if (this.caseInsensitiveConfig) {
        const lower = clean.toLowerCase();
        if (lower === this.configDirLower || lower.startsWith(`${this.configDirLower}/`)) {
          return true;
        }
      } else if (clean === this.configDir || clean.startsWith(`${this.configDir}/`)) {
        return true;
      }
    }

    for (const rule of this.rules) {
      if (rule.dirOnly) {
        if (isDir) {
          if (rule.regex.test(clean)) return true;
        } else {
          const lastSlash = clean.lastIndexOf("/");
          if (lastSlash > 0 && rule.regex.test(clean.slice(0, lastSlash))) {
            return true;
          }
        }
      } else if (rule.regex.test(clean)) {
        return true;
      }
    }

    return false;
  }
}
