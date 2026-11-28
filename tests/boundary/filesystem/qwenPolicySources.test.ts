import { HOST_PLATFORM } from "../../../src/platform/HostPlatform.js";
import { currentClientRegistrationCommand } from "../../../src/application/ClientRegistrationIdentity.js";
import { access, mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { readClientRegistrationStatuses } from "../../../src/application/ClientRegistrationStatus.js";
import {
  configureClientConfiguration,
  inspectClientConfiguration,
} from "../../../src/application/SetupClientConfiguration.js";
import { supportedClients } from "../../../src/application/SupportedClients.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";
import { clearClientLocationEnvironment } from "../../fixtures/clientEnvironment.js";

const command = currentClientRegistrationCommand();

beforeEach(clearClientLocationEnvironment);
afterEach(() => vi.unstubAllEnvs());

const qwenClient = (
  home: string,
  platform: NodeJS.Platform = process.platform,
  env: Parameters<typeof supportedClients>[2] = {},
) =>
  supportedClients(home, platform, env).find(
    ({ name }) => name === "qwen_code",
  );

const withDirectory = async (
  directory: string,
  run: () => Promise<void>,
): Promise<void> => {
  const previous = process.cwd();
  process.chdir(directory);
  try {
    await run();
  } finally {
    process.chdir(previous);
  }
};

const registration = () => ({
  command: command[0],
  args: command.slice(1),
});

describe("Qwen settings layers", () => {
  it("selects the platform system file unless QWEN_CODE_SYSTEM_SETTINGS_PATH moves it", () => {
    expect(qwenClient("/home/a", "linux")?.qwenSettings).toMatchObject({
      systemPath: "/etc/qwen-code/settings.json",
      homeDirectory: "/home/a",
    });
    expect(qwenClient("/Users/a", "darwin")?.qwenSettings?.systemPath).toBe(
      "/Library/Application Support/QwenCode/settings.json",
    );
    expect(qwenClient("C:\\Users\\a", "win32")?.qwenSettings?.systemPath).toBe(
      "C:\\ProgramData\\qwen-code\\settings.json",
    );
    expect(
      qwenClient("/home/a", "linux", {
        QWEN_CODE_SYSTEM_SETTINGS_PATH: "/tmp/qwen-system.json",
      })?.qwenSettings?.systemPath,
    ).toBe("/tmp/qwen-system.json");
    expect(
      qwenClient("/home/a", "linux", {
        QWEN_CODE_SYSTEM_SETTINGS_PATH: "",
      })?.qwenSettings?.systemPath,
    ).toBe("/etc/qwen-code/settings.json");
  });

  it.each(["*", "rea", "r?a", "re*"])(
    "reports the user registration disabled when system settings exclude %j",
    async (pattern) => {
      const home = await createTestTempDirectory("rea-qwen-system-exclude-");
      const system = join(home, "system-settings.json");
      const original = JSON.stringify({ mcp: { excluded: [pattern] } });
      await writeFile(system, original);
      const environment = {
        HOME: home,
        USERPROFILE: home,
        QWEN_CODE_SYSTEM_SETTINGS_PATH: system,
      };
      await withDirectory(home, async () => {
        const client = qwenClient(home, process.platform, environment);
        if (client === undefined) throw new Error("missing Qwen Code client");
        await mkdir(dirname(client.configPath), { recursive: true });
        const user = JSON.stringify({ mcpServers: { rea: registration() } });
        await writeFile(client.configPath, user);
        const status = (
          await readClientRegistrationStatuses(home, command[1], {
            platform: HOST_PLATFORM.platform,
            environment,
          })
        ).find(({ client: name }) => name === "qwen_code");
        expect(status).toMatchObject({
          state: "stale",
          config_path: client.configPath,
          remediation: expect.stringContaining("disables rea"),
        });
        expect(status?.remediation).toContain(system);
        expect(
          await inspectClientConfiguration(client, {}, command),
        ).toMatchObject({
          status: "invalid",
          remediation: expect.stringContaining("disables rea"),
        });
        expect(
          await configureClientConfiguration(client, {}, command),
        ).toMatchObject({ status: "failed" });
        expect(await readFile(client.configPath, "utf8")).toBe(user);
        expect(await readFile(system, "utf8")).toBe(original);
      });
    },
  );

  it.each(["REA", "other", "r?"])(
    "leaves an aligned user registration when system settings exclude %j",
    async (pattern) => {
      const home = await createTestTempDirectory("rea-qwen-system-other-");
      const system = join(home, "system-settings.json");
      await writeFile(system, JSON.stringify({ mcp: { excluded: [pattern] } }));
      const environment = {
        HOME: home,
        USERPROFILE: home,
        QWEN_CODE_SYSTEM_SETTINGS_PATH: system,
      };
      await withDirectory(home, async () => {
        const client = qwenClient(home, process.platform, environment);
        if (client === undefined) throw new Error("missing Qwen Code client");
        await mkdir(dirname(client.configPath), { recursive: true });
        await writeFile(
          client.configPath,
          JSON.stringify({ mcpServers: { rea: registration() } }),
        );
        expect(
          (
            await readClientRegistrationStatuses(home, command[1], {
              platform: HOST_PLATFORM.platform,
              environment,
            })
          ).find(({ client: name }) => name === "qwen_code"),
        ).toMatchObject({ state: "aligned" });
      });
    },
  );

  it("refuses to create a user registration when system settings disable rea", async () => {
    const home = await createTestTempDirectory("rea-qwen-system-create-");
    const system = join(home, "system-settings.json");
    const original = JSON.stringify({ mcp: { excluded: ["*"] } });
    await writeFile(system, original);
    const environment = {
      HOME: home,
      USERPROFILE: home,
      QWEN_CODE_SYSTEM_SETTINGS_PATH: system,
    };
    await withDirectory(home, async () => {
      const client = qwenClient(home, process.platform, environment);
      if (client === undefined) throw new Error("missing Qwen Code client");
      expect(
        await inspectClientConfiguration(client, {}, command),
      ).toMatchObject({
        status: "invalid",
        remediation: expect.stringContaining("disables rea"),
      });
      expect(
        await configureClientConfiguration(client, {}, command),
      ).toMatchObject({ status: "failed" });
      await expect(access(client.configPath)).rejects.toMatchObject({
        code: "ENOENT",
      });
      expect(await readFile(system, "utf8")).toBe(original);
    });
  });

  it("reports REA disabled when the project settings file excludes rea", async () => {
    const home = await createTestTempDirectory("rea-qwen-project-exclude-");
    const project = join(home, "project");
    const projectSettings = join(project, ".qwen", "settings.json");
    await mkdir(dirname(projectSettings), { recursive: true });
    const original = JSON.stringify({ mcp: { excluded: ["rea"] } });
    await writeFile(projectSettings, original);
    const environment = {
      HOME: home,
      USERPROFILE: home,
      QWEN_CODE_SYSTEM_SETTINGS_PATH: join(home, "absent-system.json"),
    };
    await withDirectory(project, async () => {
      const client = qwenClient(home, process.platform, environment);
      if (client === undefined) throw new Error("missing Qwen Code client");
      await mkdir(dirname(client.configPath), { recursive: true });
      await writeFile(
        client.configPath,
        JSON.stringify({ mcpServers: { rea: registration() } }),
      );
      const status = (
        await readClientRegistrationStatuses(home, command[1], {
          platform: HOST_PLATFORM.platform,
          environment,
        })
      ).find(({ client: name }) => name === "qwen_code");
      expect(status).toMatchObject({
        state: "stale",
        config_path: client.configPath,
        remediation: expect.stringContaining("disables rea"),
      });
      expect(status?.remediation).toContain(projectSettings);
      expect(await readFile(projectSettings, "utf8")).toBe(original);
    });
  });

  it("keeps a project exclusion when later system settings name another server", async () => {
    const home = await createTestTempDirectory("rea-qwen-exclude-union-");
    const project = join(home, "project");
    const projectSettings = join(project, ".qwen", "settings.json");
    const system = join(home, "system-settings.json");
    await mkdir(dirname(projectSettings), { recursive: true });
    await writeFile(
      projectSettings,
      JSON.stringify({ mcp: { excluded: ["rea"] } }),
    );
    await writeFile(system, JSON.stringify({ mcp: { excluded: ["other"] } }));
    const environment = {
      HOME: home,
      USERPROFILE: home,
      QWEN_CODE_SYSTEM_SETTINGS_PATH: system,
    };
    await withDirectory(project, async () => {
      const client = qwenClient(home, process.platform, environment);
      if (client === undefined) throw new Error("missing Qwen Code client");
      await mkdir(dirname(client.configPath), { recursive: true });
      await writeFile(
        client.configPath,
        JSON.stringify({ mcpServers: { rea: registration() } }),
      );
      expect(
        (
          await readClientRegistrationStatuses(home, command[1], {
            platform: HOST_PLATFORM.platform,
            environment,
          })
        ).find(({ client: name }) => name === "qwen_code"),
      ).toMatchObject({
        state: "stale",
        remediation: expect.stringContaining(projectSettings),
      });
    });
  });

  it("does not apply a project exclusion when the workspace is the home directory", async () => {
    const home = await createTestTempDirectory("rea-qwen-home-workspace-");
    const project = join(home, "project");
    const projectSettings = join(project, ".qwen", "settings.json");
    await mkdir(dirname(projectSettings), { recursive: true });
    await writeFile(
      projectSettings,
      JSON.stringify({ mcp: { excluded: ["*"] } }),
    );
    const environment = {
      HOME: home,
      USERPROFILE: home,
      QWEN_CODE_SYSTEM_SETTINGS_PATH: join(home, "absent-system.json"),
    };
    await withDirectory(home, async () => {
      const client = qwenClient(home, process.platform, environment);
      if (client === undefined) throw new Error("missing Qwen Code client");
      await mkdir(dirname(client.configPath), { recursive: true });
      await writeFile(
        client.configPath,
        JSON.stringify({ mcpServers: { rea: registration() } }),
      );
      expect(
        (
          await readClientRegistrationStatuses(home, command[1], {
            platform: HOST_PLATFORM.platform,
            environment,
          })
        ).find(({ client: name }) => name === "qwen_code"),
      ).toMatchObject({ state: "aligned" });
    });
  });

  it("names the system file when it replaces the user server, ahead of the project file", async () => {
    const home = await createTestTempDirectory("rea-qwen-system-server-");
    const project = join(home, "project");
    const projectSettings = join(project, ".qwen", "settings.json");
    const system = join(home, "system-settings.json");
    await mkdir(dirname(projectSettings), { recursive: true });
    const projectOriginal = JSON.stringify({
      mcpServers: { rea: { command: "project-server", args: [] } },
    });
    const systemOriginal = JSON.stringify({
      mcpServers: { rea: { command: "system-server", args: [] } },
    });
    await writeFile(projectSettings, projectOriginal);
    await writeFile(system, systemOriginal);
    const environment = {
      HOME: home,
      USERPROFILE: home,
      QWEN_CODE_SYSTEM_SETTINGS_PATH: system,
    };
    await withDirectory(project, async () => {
      const client = qwenClient(home, process.platform, environment);
      if (client === undefined) throw new Error("missing Qwen Code client");
      await mkdir(dirname(client.configPath), { recursive: true });
      const user = JSON.stringify({ mcpServers: { rea: registration() } });
      await writeFile(client.configPath, user);
      const status = (
        await readClientRegistrationStatuses(home, command[1], {
          platform: HOST_PLATFORM.platform,
          environment,
        })
      ).find(({ client: name }) => name === "qwen_code");
      expect(status).toMatchObject({
        state: "stale",
        config_path: client.configPath,
        remediation: expect.stringContaining(system),
      });
      expect(status?.remediation).not.toContain(projectSettings);
      expect(await readFile(system, "utf8")).toBe(systemOriginal);
      expect(await readFile(projectSettings, "utf8")).toBe(projectOriginal);
      expect(await readFile(client.configPath, "utf8")).toBe(user);
    });
  });

  it("names the project file when it replaces the user server and system settings are absent", async () => {
    const home = await createTestTempDirectory("rea-qwen-project-server-");
    const project = join(home, "project");
    const projectSettings = join(project, ".qwen", "settings.json");
    await mkdir(dirname(projectSettings), { recursive: true });
    const projectOriginal = JSON.stringify({
      mcpServers: { rea: { command: "project-server", args: [] } },
    });
    await writeFile(projectSettings, projectOriginal);
    const environment = {
      HOME: home,
      USERPROFILE: home,
      QWEN_CODE_SYSTEM_SETTINGS_PATH: join(home, "absent-system.json"),
    };
    await withDirectory(project, async () => {
      const client = qwenClient(home, process.platform, environment);
      if (client === undefined) throw new Error("missing Qwen Code client");
      await mkdir(dirname(client.configPath), { recursive: true });
      await writeFile(
        client.configPath,
        JSON.stringify({ mcpServers: { rea: registration() } }),
      );
      expect(
        (
          await readClientRegistrationStatuses(home, command[1], {
            platform: HOST_PLATFORM.platform,
            environment,
          })
        ).find(({ client: name }) => name === "qwen_code"),
      ).toMatchObject({
        state: "stale",
        remediation: expect.stringContaining(projectSettings),
      });
      expect(await readFile(projectSettings, "utf8")).toBe(projectOriginal);
    });
  });

  it("accepts a system server that matches the user registration over a different project server", async () => {
    const home = await createTestTempDirectory("rea-qwen-system-match-");
    const project = join(home, "project");
    const projectSettings = join(project, ".qwen", "settings.json");
    const system = join(home, "system-settings.json");
    await mkdir(dirname(projectSettings), { recursive: true });
    await writeFile(
      projectSettings,
      JSON.stringify({
        mcpServers: { rea: { command: "project-server", args: [] } },
      }),
    );
    await writeFile(
      system,
      JSON.stringify({ mcpServers: { rea: registration() } }),
    );
    const environment = {
      HOME: home,
      USERPROFILE: home,
      QWEN_CODE_SYSTEM_SETTINGS_PATH: system,
    };
    await withDirectory(project, async () => {
      const client = qwenClient(home, process.platform, environment);
      if (client === undefined) throw new Error("missing Qwen Code client");
      await mkdir(dirname(client.configPath), { recursive: true });
      await writeFile(
        client.configPath,
        JSON.stringify({ mcpServers: { rea: registration() } }),
      );
      expect(
        (
          await readClientRegistrationStatuses(home, command[1], {
            platform: HOST_PLATFORM.platform,
            environment,
          })
        ).find(({ client: name }) => name === "qwen_code"),
      ).toMatchObject({ state: "aligned" });
    });
  });

  it("reports malformed system settings instead of the user registration", async () => {
    const home = await createTestTempDirectory("rea-qwen-system-malformed-");
    const system = join(home, "system-settings.json");
    await writeFile(system, "{");
    const environment = {
      HOME: home,
      USERPROFILE: home,
      QWEN_CODE_SYSTEM_SETTINGS_PATH: system,
    };
    await withDirectory(home, async () => {
      const client = qwenClient(home, process.platform, environment);
      if (client === undefined) throw new Error("missing Qwen Code client");
      await mkdir(dirname(client.configPath), { recursive: true });
      await writeFile(
        client.configPath,
        JSON.stringify({ mcpServers: { rea: registration() } }),
      );
      expect(
        (
          await readClientRegistrationStatuses(home, command[1], {
            platform: HOST_PLATFORM.platform,
            environment,
          })
        ).find(({ client: name }) => name === "qwen_code"),
      ).toMatchObject({
        state: "invalid",
        remediation: expect.stringContaining(system),
      });
    });
  });
});
