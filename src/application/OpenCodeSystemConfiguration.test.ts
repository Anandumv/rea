import { userInfo } from "node:os";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, it, vi } from "vitest";

import { effectiveClientServer } from "./ClientConfigurationDocument.js";
import type { ClientConfigurationDocument } from "./ClientConfigurationDocument.js";
import {
  inlineRegistrationOverride,
  readClientConfigurationFiles,
  readEffectiveClientRegistrationConfiguration,
} from "./ClientConfigurationFiles.js";
import { readClientRegistrationStatuses } from "./ClientRegistrationStatus.js";
import { supportedClients } from "./SupportedClients.js";
import {
  openCodeManagedPreferenceCandidates,
  openCodeManagedPreferencePath,
  openCodeSystemConfigurationPaths,
  openCodeSystemDirectory,
} from "./SupportedClientLocations.js";
import { createTestTempDirectory } from "../../tests/fixtures/temporaryDirectory.js";

const localServer = (command: string) => ({
  type: "local",
  command: [command, "mcp"],
});

const writeConfiguration = async (path: string, configuration: unknown) => {
  await mkdir(join(path, ".."), { recursive: true });
  await writeFile(path, JSON.stringify(configuration));
};

const plist = (body: string) =>
  `<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict>${body}</dict></plist>\n`;

const serverPlist = (name: string, command: string) =>
  plist(
    `<key>mcp</key><dict><key>${name}</key><dict><key>type</key><string>local</string><key>command</key><array><string>${command}</string><string>mcp</string></array></dict></dict><key>PayloadUUID</key><string>profile</string>`,
  );

const writePlist = async (path: string, body: string) => {
  await mkdir(join(path, ".."), { recursive: true });
  await writeFile(path, body);
};

const readReaServer = (document: ClientConfigurationDocument | undefined) =>
  document === undefined ? undefined : effectiveClientServer(document, "rea");

const openCodeClient = (
  home: string,
  platform: NodeJS.Platform,
  systemPaths: {
    readonly openCodeSystemDirectory?: string;
    readonly openCodeManagedPreferencesDirectory?: string;
  },
) => {
  const client = supportedClients(home, platform, {}, systemPaths).find(
    ({ name }) => name === "opencode",
  );
  if (client === undefined) throw new Error("OpenCode is missing");
  return client;
};

it("reports the OpenCode system file when it sets rea over the user and project rows", async () => {
  const root = await createTestTempDirectory("rea-opencode-system-");
  const home = join(root, "home");
  const system = join(root, "system");
  const project = join(root, "project");
  const user = join(home, ".config", "opencode", "opencode.json");
  const projectFile = join(project, "opencode.json");
  const systemFile = join(system, "opencode.json");
  await writeConfiguration(user, { mcp: { rea: localServer("/user") } });
  await writeConfiguration(projectFile, {
    mcp: { servers: { rea: localServer("/project") } },
  });
  await writeConfiguration(systemFile, {
    mcp: { servers: { rea: localServer("/system") } },
  });
  const client = openCodeClient(home, "linux", {
    openCodeSystemDirectory: system,
  });
  expect(client.configPaths).not.toContain(systemFile);
  expect(client.openCodeHigherPaths).toEqual([
    join(system, "opencode.jsonc"),
    systemFile,
  ]);
  const result = await readEffectiveClientRegistrationConfiguration(
    client,
    undefined,
    "linux",
    { projectDirectory: project },
  );
  if (!result.ok) throw new Error(result.error.detail);
  expect(readReaServer(result.value.document)).toEqual(localServer("/system"));
  expect(result.value.configPath).toBe(systemFile);
  expect(result.value.scope).toBeUndefined();

  const sources = await readClientConfigurationFiles(
    client,
    undefined,
    "linux",
  );
  if (!sources.ok) throw new Error(sources.error.detail);
  expect(
    inlineRegistrationOverride(
      client,
      sources.value,
      localServer("/other"),
      "linux",
    ),
  ).toBe(systemFile);
  expect(
    inlineRegistrationOverride(
      client,
      sources.value,
      localServer("/system"),
      "linux",
    ),
  ).toBeUndefined();

  const cwd = vi.spyOn(process, "cwd").mockReturnValue(project);
  try {
    const statuses = await readClientRegistrationStatuses(home, undefined, {
      platform: "linux",
      environment: {},
      systemPaths: { openCodeSystemDirectory: system },
    });
    const status = statuses.find(({ client: name }) => name === "opencode");
    expect(status).toMatchObject({
      config_path: systemFile,
      command: ["/system", "mcp"],
    });
    expect(status?.scope).toBeUndefined();
  } finally {
    cwd.mockRestore();
  }
});

it("lets the system JSON file override the system JSONC file", async () => {
  const root = await createTestTempDirectory("rea-opencode-system-order-");
  const home = join(root, "home");
  const system = join(root, "system");
  const user = join(home, ".config", "opencode", "opencode.json");
  await writeConfiguration(user, { mcp: { rea: localServer("/user") } });
  await writeConfiguration(join(system, "opencode.jsonc"), {
    mcp: { servers: { rea: localServer("/jsonc") } },
  });
  await writeConfiguration(join(system, "opencode.json"), {
    mcp: { servers: { rea: localServer("/json") } },
  });
  const client = openCodeClient(home, "linux", {
    openCodeSystemDirectory: system,
  });
  const result = await readEffectiveClientRegistrationConfiguration(
    client,
    undefined,
    "linux",
  );
  if (!result.ok) throw new Error(result.error.detail);
  expect(readReaServer(result.value.document)).toEqual(localServer("/json"));
  expect(result.value.configPath).toBe(join(system, "opencode.json"));
});

it("keeps the project row when the system file does not set rea", async () => {
  const root = await createTestTempDirectory("rea-opencode-system-absent-");
  const home = join(root, "home");
  const system = join(root, "system");
  const project = join(root, "project");
  await writeConfiguration(join(home, ".config", "opencode", "opencode.json"), {
    mcp: { rea: localServer("/user") },
  });
  await writeConfiguration(join(project, "opencode.json"), {
    mcp: { servers: { rea: localServer("/project") } },
  });
  await writeConfiguration(join(system, "opencode.json"), {
    mcp: { servers: { other: localServer("/system") } },
  });
  const client = openCodeClient(home, "linux", {
    openCodeSystemDirectory: system,
  });
  const result = await readEffectiveClientRegistrationConfiguration(
    client,
    undefined,
    "linux",
    { projectDirectory: project },
  );
  if (!result.ok) throw new Error(result.error.detail);
  expect(readReaServer(result.value.document)).toEqual(localServer("/project"));
  expect(result.value.configPath).toBe(join(project, "opencode.json"));
  expect(result.value.scope).toBe("project");
});

it("lets a macOS managed plist replace the system file and the machine profile", async () => {
  const root = await createTestTempDirectory("rea-opencode-managed-");
  const home = join(root, "home");
  const system = join(root, "system");
  const preferences = join(root, "preferences");
  const username = userInfo().username;
  const userPlist = join(preferences, username, "ai.opencode.managed.plist");
  const machinePlist = join(preferences, "ai.opencode.managed.plist");
  await writeConfiguration(join(home, ".config", "opencode", "opencode.json"), {
    mcp: { rea: localServer("/user") },
  });
  await writeConfiguration(join(system, "opencode.json"), {
    mcp: { servers: { rea: localServer("/system") } },
  });
  await writePlist(machinePlist, serverPlist("rea", "/machine"));
  await writePlist(userPlist, serverPlist("other", "/user-managed"));
  const replaced = openCodeClient(home, "darwin", {
    openCodeSystemDirectory: system,
    openCodeManagedPreferencesDirectory: preferences,
  });
  const hidden = await readEffectiveClientRegistrationConfiguration(
    replaced,
    undefined,
    "darwin",
  );
  if (!hidden.ok) throw new Error(hidden.error.detail);
  expect(readReaServer(hidden.value.document)).toEqual(localServer("/system"));
  expect(hidden.value.configPath).toBe(join(system, "opencode.json"));

  await writePlist(userPlist, serverPlist("rea", "/user-managed"));
  const selected = openCodeClient(home, "darwin", {
    openCodeSystemDirectory: system,
    openCodeManagedPreferencesDirectory: preferences,
  });
  expect(selected.openCodeHigherPaths).toContain(userPlist);
  expect(selected.openCodeHigherPaths).not.toContain(machinePlist);
  const managed = await readEffectiveClientRegistrationConfiguration(
    selected,
    undefined,
    "darwin",
  );
  if (!managed.ok) throw new Error(managed.error.detail);
  expect(readReaServer(managed.value.document)).toEqual(
    localServer("/user-managed"),
  );
  expect(managed.value.configPath).toBe(userPlist);
  expect(managed.value.scope).toBeUndefined();
});

it("selects the OpenCode system directory and managed plist for each platform", async () => {
  expect(openCodeSystemDirectory("linux", {})).toBe("/etc/opencode");
  expect(openCodeSystemDirectory("darwin", {})).toBe(
    "/Library/Application Support/opencode",
  );
  expect(
    openCodeSystemDirectory("win32", { ProgramData: "D:\\ProgramData" }),
  ).toBe("D:\\ProgramData\\opencode");
  expect(openCodeSystemDirectory("win32", { PROGRAMDATA: "E:\\Data" })).toBe(
    "E:\\Data\\opencode",
  );
  expect(openCodeSystemDirectory("win32", {})).toBe(
    "C:\\ProgramData\\opencode",
  );
  expect(openCodeSystemDirectory("linux", {}, "/tmp/opencode")).toBe(
    "/tmp/opencode",
  );
  expect(openCodeSystemConfigurationPaths("/etc/opencode", "linux")).toEqual([
    "/etc/opencode/opencode.jsonc",
    "/etc/opencode/opencode.json",
  ]);
  expect(
    openCodeSystemConfigurationPaths("C:\\ProgramData\\opencode", "win32"),
  ).toEqual([
    "C:\\ProgramData\\opencode\\opencode.jsonc",
    "C:\\ProgramData\\opencode\\opencode.json",
  ]);
  expect(openCodeManagedPreferenceCandidates("linux", "ada")).toEqual([]);
  expect(openCodeManagedPreferenceCandidates("win32", "ada")).toEqual([]);
  expect(openCodeManagedPreferenceCandidates("darwin", "ada")).toEqual([
    "/Library/Managed Preferences/ada/ai.opencode.managed.plist",
    "/Library/Managed Preferences/ai.opencode.managed.plist",
  ]);

  const root = await createTestTempDirectory("rea-opencode-plist-paths-");
  const user = join(root, "ada", "ai.opencode.managed.plist");
  const machine = join(root, "ai.opencode.managed.plist");
  await writePlist(machine, serverPlist("rea", "/machine"));
  const context = {
    home: "/home/ada",
    platform: "darwin" as const,
    env: {},
    systemPaths: { openCodeManagedPreferencesDirectory: root },
  };
  expect(openCodeManagedPreferencePath(context, "ada")).toBe(machine);
  await writePlist(user, serverPlist("other", "/user-managed"));
  expect(openCodeManagedPreferencePath(context, "ada")).toBe(user);
  expect(
    openCodeManagedPreferencePath({ ...context, platform: "linux" }, "ada"),
  ).toBeUndefined();
});
