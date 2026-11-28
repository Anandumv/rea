import { mkdir, readFile, symlink, writeFile } from "node:fs/promises";
import { dirname, join, parse, win32 } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";

import { readEffectiveClientRegistrationConfiguration } from "./ClientConfigurationFiles.js";
import { currentClientRegistrationCommand } from "./ClientRegistrationIdentity.js";
import { configureClientConfiguration } from "./SetupClientConfiguration.js";
import { supportedClients } from "./SupportedClients.js";
import { createTestTempDirectory } from "../../tests/fixtures/temporaryDirectory.js";
import { clearClientLocationEnvironment } from "../../tests/fixtures/clientEnvironment.js";

const kiro = (
  home: string,
  platform: NodeJS.Platform,
  env: NodeJS.ProcessEnv = {},
) => supportedClients(home, platform, env).find(({ name }) => name === "kiro");

const linuxKiro = (env: NodeJS.ProcessEnv = {}) =>
  kiro("/home/alice", "linux", env);

afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("Kiro KIRO_HOME", () => {
  it("uses an absolute KIRO_HOME that Kiro accepts as the global root", () => {
    vi.spyOn(process, "cwd").mockReturnValue("/rea-kiro-cwd-missing");
    expect(linuxKiro({ KIRO_HOME: "/work/kiro-profile" })).toMatchObject({
      configPath: "/work/kiro-profile/settings/mcp.json",
      markerPath: "/work/kiro-profile",
    });
    expect(
      linuxKiro({ KIRO_HOME: "  /work/kiro-profile/  " })?.configPath,
    ).toBe("/work/kiro-profile/settings/mcp.json");
    expect(linuxKiro({ KIRO_HOME: "/home/alice/profiles/kiro" })).toMatchObject(
      {
        configPath: "/home/alice/profiles/kiro/settings/mcp.json",
        markerPath: "/home/alice/profiles/kiro",
      },
    );
  });

  it.each([
    ["relative", "profiles/kiro"],
    ["filesystem root", "/"],
    ["cleaned root", "///"],
    ["home", "/home/alice"],
    ["home with a trailing slash", "/home/alice/"],
    ["ancestor of home", "/home"],
    ["cleaned ancestor of home", "/home/alice/.."],
  ])("ignores a KIRO_HOME that is a %s and keeps ~/.kiro", (_label, value) => {
    vi.spyOn(process, "cwd").mockReturnValue("/rea-kiro-cwd-missing");
    expect(linuxKiro({ KIRO_HOME: value })).toMatchObject({
      configPath: "/home/alice/.kiro/settings/mcp.json",
      markerPath: "/home/alice/.kiro",
    });
  });
});

describe("Kiro agent mcpServers.rea", () => {
  const layout = async () => {
    clearClientLocationEnvironment();
    const home = await createTestTempDirectory("rea-kiro-home-");
    const profile = await createTestTempDirectory("rea-kiro-profile-");
    const project = await createTestTempDirectory("rea-kiro-project-");
    vi.spyOn(process, "cwd").mockReturnValue(project);
    const user = join(profile, "settings", "mcp.json");
    const globalAgent = join(profile, "agents", "dev.json");
    const projectAgent = join(project, ".kiro", "agents", "review.md");
    await mkdir(dirname(user), { recursive: true });
    await mkdir(dirname(globalAgent), { recursive: true });
    await mkdir(dirname(projectAgent), { recursive: true });
    await writeFile(
      user,
      `${JSON.stringify(
        {
          mcpServers: {
            rea: {
              command: "/user/rea",
              args: ["mcp"],
              env: { FROM_USER: "1" },
            },
            other: { command: "other" },
          },
        },
        null,
        2,
      )}\n`,
    );
    await writeFile(
      globalAgent,
      `${JSON.stringify(
        {
          name: "dev",
          mcpServers: { rea: { command: "/global/rea", args: ["global"] } },
        },
        null,
        2,
      )}\n`,
    );
    await writeFile(
      projectAgent,
      [
        "---",
        "name: review",
        "mcpServers:",
        "  rea:",
        "    command: /project/rea",
        "    disabled: true",
        "---",
        "Keep this body.",
        "",
      ].join("\n"),
    );
    const client = kiro(home, process.platform, { KIRO_HOME: profile });
    if (client === undefined) throw new Error("missing Kiro client");
    return { home, profile, user, globalAgent, projectAgent, client };
  };

  it("replaces the user server with the agent entry, including disabled: true", async () => {
    const { user, globalAgent, projectAgent, client } = await layout();
    expect(client).toMatchObject({
      configPath: projectAgent,
      markerPath: dirname(dirname(user)),
      configPaths: [user, globalAgent, projectAgent],
    });
    const effective = await readEffectiveClientRegistrationConfiguration(
      client,
      undefined,
      process.platform,
    );
    expect(effective).toMatchObject({
      ok: true,
      value: {
        configPath: projectAgent,
        document: {
          servers: {
            rea: { command: "/project/rea", disabled: true },
            other: { command: "other" },
          },
        },
      },
    });
  });

  it("updates the winning agent file and does not rewrite the user file", async () => {
    const { home, profile, user, projectAgent } = await layout();
    const command = currentClientRegistrationCommand();
    if (command.length === 0) throw new Error("missing registration command");
    const [executable = "rea", ...args] = command;
    await writeFile(
      projectAgent,
      [
        "---",
        "name: review",
        "mcpServers:",
        "  rea:",
        `    command: ${JSON.stringify(executable)}`,
        "    args:",
        ...args.map((arg) => `      - ${JSON.stringify(arg)}`),
        "---",
        "Keep this body.",
        "",
      ].join("\n"),
    );
    const client = kiro(home, process.platform, { KIRO_HOME: profile });
    if (client === undefined) throw new Error("missing Kiro client");
    expect(client.configPath).toBe(projectAgent);
    const originalUser = await readFile(user, "utf8");
    const configured = await configureClientConfiguration(
      client,
      { GHIDRA_INSTALL_DIR: "/opt/ghidra" },
      command,
    );
    expect(configured.status).not.toBe("invalid");
    expect(await readFile(user, "utf8")).toBe(originalUser);
    const agent = await readFile(projectAgent, "utf8");
    expect(agent).toContain("name: review");
    expect(agent).toContain("Keep this body.");
    expect(agent).toContain("GHIDRA_INSTALL_DIR");
    expect(agent).not.toContain("FROM_USER");
  });
});

describe("Kiro KIRO_HOME on this host", () => {
  it("ignores a symlink to home and opens a symlink to another directory", async () => {
    clearClientLocationEnvironment();
    const root = await createTestTempDirectory("rea-kiro-link-");
    const home = join(root, "home");
    const elsewhere = join(root, "elsewhere");
    const toHome = join(root, "to-home");
    const toElsewhere = join(root, "to-elsewhere");
    await mkdir(home);
    await mkdir(elsewhere);
    await symlink(home, toHome);
    await symlink(elsewhere, toElsewhere);
    vi.spyOn(process, "cwd").mockReturnValue(join(root, "missing-cwd"));
    const platform = process.platform;
    expect(kiro(home, platform, { KIRO_HOME: toHome })).toMatchObject({
      configPath: join(home, ".kiro", "settings", "mcp.json"),
      markerPath: join(home, ".kiro"),
    });
    expect(kiro(home, platform, { KIRO_HOME: toElsewhere })).toMatchObject({
      configPath: join(toElsewhere, "settings", "mcp.json"),
      markerPath: toElsewhere,
    });
  });

  it("ignores this host's filesystem root and home", () => {
    vi.spyOn(process, "cwd").mockReturnValue("/rea-kiro-cwd-missing");
    const home =
      process.platform === "win32" ? "C:\\Users\\alice" : "/home/alice";
    const platform = process.platform;
    const root = platform === "win32" ? parse(home).root : "/";
    expect(kiro(home, platform, { KIRO_HOME: root })?.configPath).toBe(
      join(home, ".kiro", "settings", "mcp.json"),
    );
    expect(kiro(home, platform, { KIRO_HOME: home })?.configPath).toBe(
      join(home, ".kiro", "settings", "mcp.json"),
    );
    if (platform === "win32")
      expect(kiro(home, platform, { KIRO_HOME: "D:\\kiro" })?.configPath).toBe(
        win32.join("D:\\kiro", "settings", "mcp.json"),
      );
  });
});
