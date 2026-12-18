import { describe, expect, it } from "vitest";
import { emptyRules, globRegex, importProfiles, mapToRight, validateRules } from "./profiles";
import type { ProfileRules } from "./types";

const rules = (r: Partial<ProfileRules>): ProfileRules => ({ ...emptyRules(), ...r });
const file = (text: string) => new File([text], "profiles.json", { type: "application/json" });

describe("validateRules", () => {
  it("accepts an empty profile", () => {
    expect(validateRules(emptyRules())).toBeNull();
  });

  it("needs the same wildcards, in the same order, on both sides of a mapping", () => {
    expect(validateRules(rules({ mappings: [{ left: "apps/*/db", right: "svc/*/database" }] }))).toBeNull();
    expect(validateRules(rules({ mappings: [{ left: "apps/**", right: "svc/*" }] })))
      .toMatch(/same wildcards in the same order/);
    expect(validateRules(rules({ mappings: [{ left: "apps", right: " " }] }))).toMatch(/needs a left and a right/);
  });

  it("refuses a rewrite to itself, mismatched placeholders, and a word on one side twice", () => {
    expect(validateRules(rules({ rewrites: [{ left: "prod", right: "prod" }] }))).toMatch(/the same/);
    expect(validateRules(rules({ rewrites: [{ left: "{env}-db", right: "db" }] }))).toMatch(/same placeholders/);
    expect(validateRules(rules({ rewrites: [{ left: "prod", right: "dev" }, { left: "prod", right: "test" }] })))
      .toBe(`"prod" is on the left of more than one rewrite.`);
  });

  it("refuses a volatile pattern that isn't a regex", () => {
    expect(validateRules(rules({ volatile: [{ key: "token", path: "**", pattern: "(" }] }))).toMatch(/isn't a valid regex/);
  });
});

describe("globRegex", () => {
  it("matches * within one segment and ** at any depth", () => {
    expect(globRegex("apps/*").test("apps/web")).toBe(true);
    expect(globRegex("apps/*").test("apps/web/db")).toBe(false);
    expect(globRegex("apps/**").test("apps/web/db")).toBe(true);
    expect(globRegex("apps/**").test("apps")).toBe(true);
  });

  it("treats regex characters in a path as text", () => {
    expect(globRegex("a.b").test("axb")).toBe(false);
    expect(globRegex("a.b").test("a.b")).toBe(true);
  });
});

describe("mapToRight", () => {
  it("carries what the wildcards matched across, first mapping wins", () => {
    const r = rules({ mappings: [{ left: "apps/*/db", right: "svc/*/database" }, { left: "apps/**", right: "other/**" }] });
    expect(mapToRight(r, "apps/web/db")).toBe("svc/web/database");
    expect(mapToRight(r, "apps/web/cache")).toBe("other/web/cache");
    expect(mapToRight(r, "unmapped")).toBe("unmapped");
  });
});

describe("importProfiles", () => {
  const good = { name: "p", rules: emptyRules() };

  it("reads a list, or an object with a profiles list", async () => {
    await expect(importProfiles(file(JSON.stringify([good])))).resolves.toEqual([good]);
    await expect(importProfiles(file(JSON.stringify({ profiles: [good] })))).resolves.toEqual([good]);
  });

  it("says what's wrong with a file it can't use", async () => {
    await expect(importProfiles(file("{"))).rejects.toThrow("That file isn't JSON.");
    await expect(importProfiles(file("[]"))).rejects.toThrow("No profiles found in that file.");
    await expect(importProfiles(file(JSON.stringify([{ name: "x" }])))).rejects.toThrow("isn't a Lockstep profile");
    const bad = { name: "p", rules: rules({ mappings: [{ left: "a/*", right: "b" }] }) };
    await expect(importProfiles(file(JSON.stringify([bad])))).rejects.toThrow(/^Profile "p": Mapping/);
  });
});
