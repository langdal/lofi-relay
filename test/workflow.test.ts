import { describe, expect, it } from "vitest";

describe("the update workflow", () => {
  it("pins actions/checkout to a commit and shows what an update changes before committing", async () => {
    const yml = (await import("../.github/workflows/update.yml?raw")).default as string;
    const uses = [...yml.matchAll(/uses:\s*(\S+)(.*)$/gm)].map((m) => [m[1], m[2]!.trim()]);
    expect(uses).toEqual([["actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "# v4"]]);
    const diff = yml.indexOf("git diff --stat HEAD FETCH_HEAD");
    expect(diff).toBeGreaterThan(yml.indexOf("git fetch"));
    expect(diff).toBeLessThan(yml.indexOf("git commit"));
  });
});
