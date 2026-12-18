import { describe, expect, it } from "vitest";
import { connName, withNamespace } from "./namespace";

describe("connName", () => {
  it("is the Vault's name in the root namespace", () => {
    expect(connName({ name: "Vault B", namespace: null })).toBe("Vault B");
  });
  it("names the namespace, so two namespaces of one Vault can be told apart", () => {
    const a = connName({ name: "Vault B", namespace: "exampleproduct" });
    const b = connName({ name: "Vault B", namespace: "exampleorg/examplegroup/exampleproduct" });
    expect(a).toBe("Vault B · namespace exampleproduct");
    expect(b).toBe("Vault B · namespace exampleorg/examplegroup/exampleproduct");
    expect(a).not.toBe(b);
  });
  it("ignores the slashes a namespace may be written with", () => {
    expect(connName({ name: "Bao", namespace: "/team-a/" })).toBe("Bao · namespace team-a");
  });
});

describe("withNamespace", () => {
  it("puts the namespace in front of a mount path", () => {
    expect(withNamespace("team-a/apps", "secret-engine/")).toBe("team-a/apps/secret-engine/");
    expect(withNamespace(null, "secret-engine/")).toBe("secret-engine/");
  });
});
