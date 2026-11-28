import assert from "node:assert/strict";
import test from "node:test";
import { IgnoreMatcher } from "../src/ignore.ts";
import { DEFAULT_PLUGIN_ID, getDefaultIgnorePatterns } from "../src/types.ts";

test("IgnoreMatcher unconditionally excludes own data.json (case-insensitive, custom pluginDir, ./ prefix)", () => {
  const matcher = new IgnoreMatcher({
    configDir: ".obsidian",
    includeConfigDir: true,
    patternsText: "",
    pluginId: DEFAULT_PLUGIN_ID,
    pluginDir: ".obsidian/plugins/encrypted-backup-custom-install",
  });

  // Standard path, mixed casing, and ./ prefix
  assert.equal(matcher.isIgnored(`.obsidian/plugins/${DEFAULT_PLUGIN_ID}/data.json`, false), true);
  assert.equal(matcher.isIgnored(`.Obsidian/Plugins/${DEFAULT_PLUGIN_ID}/Data.JSON`, false), true);
  assert.equal(matcher.isIgnored(`./.obsidian/plugins/${DEFAULT_PLUGIN_ID}/data.json`, false), true);
  assert.equal(matcher.isIgnored(`.obsidian/plugins/${DEFAULT_PLUGIN_ID}/resume.json`, false), true);
  // Custom manifest.dir installation folder
  assert.equal(
    matcher.isIgnored(".obsidian/plugins/encrypted-backup-custom-install/data.json", false),
    true
  );

  // Other plugins and manifest/main.js remain included
  assert.equal(matcher.isIgnored(`.obsidian/plugins/${DEFAULT_PLUGIN_ID}/manifest.json`, false), false);
  assert.equal(matcher.isIgnored(".obsidian/plugins/other-plugin/data.json", false), false);
  assert.equal(matcher.isIgnored("notes/daily.md", false), false);
});

test("IgnoreMatcher handles custom configDir, ./ prefixes, repeated slashes, mid-segment **, and ReDoS", () => {
  const matcher = new IgnoreMatcher({
    configDir: ".my-cfg",
    includeConfigDir: true,
    patternsText: [
      getDefaultIgnorePatterns(".my-cfg"),
      "./drafts/",
      "foo//bar//",
      "build**/out",
      "**/**/**/**/**/deep-match.tmp",
    ].join("\n"),
  });

  assert.equal(matcher.isIgnored(".my-cfg/workspace.json", false), true);
  assert.equal(matcher.isIgnored(".my-cfg/app.json", false), false);
  assert.equal(matcher.isIgnored("drafts/wip.md", false), true);
  assert.equal(matcher.isIgnored("sub/drafts/wip.md", false), false); // ./ anchored to root
  assert.equal(matcher.isIgnored("foo/bar/a.md", false), true);

  // Mid-segment **/ must NOT match missing slash ("buildout")
  assert.equal(matcher.isIgnored("buildout", false), false);
  assert.equal(matcher.isIgnored("build-v2/out", false), true);

  // ReDoS guard: long non-matching path must return instantaneously
  const start = performance.now();
  assert.equal(matcher.isIgnored(`${"a/".repeat(40)}not-matching.md`, false), false);
  assert.ok(performance.now() - start < 50, "IgnoreMatcher took too long (possible ReDoS)");
});

test("IgnoreMatcher excludes entire configDir when includeConfigDir is false (case-insensitive on macOS/Win)", () => {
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
