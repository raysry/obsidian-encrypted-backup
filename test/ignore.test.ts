import assert from "node:assert/strict";
import test from "node:test";
import { IgnoreMatcher } from "../src/ignore.ts";
import { DEFAULT_PLUGIN_ID, getDefaultIgnorePatterns } from "../src/types.ts";

test("IgnoreMatcher unconditionally excludes own data.json (case-insensitive, NFD/NFC, sync conflicts, custom pluginDir)", () => {
  const matcher = new IgnoreMatcher({
    configDir: ".obsidian",
    includeConfigDir: true,
    patternsText: "",
    pluginId: DEFAULT_PLUGIN_ID,
    pluginDir: ".obsidian/plugins/caf\u00e9-backup", // NFC é
  });

  assert.equal(matcher.isIgnored(`.obsidian/plugins/${DEFAULT_PLUGIN_ID}/data.json`, false), true);
  assert.equal(matcher.isIgnored(`.Obsidian/Plugins/${DEFAULT_PLUGIN_ID}/Data.JSON`, false), true);
  assert.equal(matcher.isIgnored(`./.obsidian/plugins/${DEFAULT_PLUGIN_ID}/data.json`, false), true);
  assert.equal(matcher.isIgnored(`.obsidian/plugins/${DEFAULT_PLUGIN_ID}/resume.json`, false), true);

  // Security regression (H-5): sync-conflict & temp copies of data.json excluded
  assert.equal(
    matcher.isIgnored(`.obsidian/plugins/${DEFAULT_PLUGIN_ID}/data (Conflicted Copy).json`, false),
    true
  );
  assert.equal(
    matcher.isIgnored(`.obsidian/plugins/${DEFAULT_PLUGIN_ID}/data.sync-conflict-2026.json`, false),
    true
  );
  assert.equal(
    matcher.isIgnored(`.obsidian/plugins/${DEFAULT_PLUGIN_ID}/data.json.bak`, false),
    true
  );

  // Security regression (H-5): macOS NFD filename matches NFC configured pluginDir
  assert.equal(
    matcher.isIgnored(".obsidian/plugins/cafe\u0301-backup/data.json", false),
    true
  );

  // Other plugins and own manifest remain included
  assert.equal(matcher.isIgnored(`.obsidian/plugins/${DEFAULT_PLUGIN_ID}/manifest.json`, false), false);
  assert.equal(matcher.isIgnored(".obsidian/plugins/other-plugin/data.json", false), false);
  assert.equal(matcher.isIgnored("notes/daily.md", false), false);
});

test("IgnoreMatcher is immune to catastrophic ReDoS and handles case-insensitive rules", () => {
  const matcher = new IgnoreMatcher({
    configDir: ".my-cfg",
    includeConfigDir: true,
    caseInsensitiveFs: true,
    patternsText: [
      getDefaultIgnorePatterns(".my-cfg"),
      "./drafts/",
      "foo//bar//",
      "secrets/",
      "build**/out",
      "*a*a*a*a*a*a*a*a*a*a*b",
      "**/*/**/*/**/*/**/*/**/*x",
    ].join("\n"),
  });

  assert.equal(matcher.isIgnored(".my-cfg/workspace.json", false), true);
  assert.equal(matcher.isIgnored(".my-cfg/app.json", false), false);
  assert.equal(matcher.isIgnored("drafts/wip.md", false), true);
  assert.equal(matcher.isIgnored("sub/drafts/wip.md", false), false);
  assert.equal(matcher.isIgnored("foo/bar/a.md", false), true);

  // Case-insensitive user rule on macOS/Windows
  assert.equal(matcher.isIgnored("Secrets/keys.txt", false), true);

  // Mid-segment ** does not cross slash
  assert.equal(matcher.isIgnored("buildout", false), false);
  assert.equal(matcher.isIgnored("build-v2/out", false), true);

  // Security regression (M-3): extreme adversarial ReDoS inputs complete in < 20ms
  const t0 = performance.now();
  assert.equal(matcher.isIgnored("a".repeat(60) + "c", false), false);
  assert.equal(matcher.isIgnored("a/".repeat(40) + "not-y", false), false);
  const elapsed = performance.now() - t0;
  assert.ok(elapsed < 20, `IgnoreMatcher took ${elapsed.toFixed(1)}ms (possible ReDoS)`);
});

test("IgnoreMatcher excludes entire configDir when includeConfigDir is false", () => {
  const matcher = new IgnoreMatcher({
    configDir: ".obsidian",
    includeConfigDir: false,
    patternsText: "*.tmp\nsecret/**\n",
    caseInsensitiveFs: true,
  });

  assert.equal(matcher.isIgnored(".obsidian", true), true);
  assert.equal(matcher.isIgnored(".Obsidian/app.json", false), true);
  assert.equal(matcher.isIgnored("draft.tmp", false), true);
  assert.equal(matcher.isIgnored("secret/a/b.md", false), true);
  assert.equal(matcher.isIgnored("public/readme.md", false), false);
});
