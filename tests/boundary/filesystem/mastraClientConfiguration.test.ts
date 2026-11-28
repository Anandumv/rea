import { mkdir, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { expect, it } from "vitest";

import {
  effectiveClientServer,
  type ClientConfigurationDocument,
} from "../../../src/application/ClientConfigurationDocument.js";
import { readEffectiveClientRegistrationConfiguration } from "../../../src/application/ClientConfigurationFiles.js";
import { currentClientRegistrationCommand } from "../../../src/application/ClientRegistrationIdentity.js";
import { readClientRegistrationStatuses } from "../../../src/application/ClientRegistrationStatus.js";
import { supportedClients } from "../../../src/application/SupportedClients.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";

const platform = process.platform;

const mastraClient = (home: string, env: NodeJS.ProcessEnv = {}) => {
  const client = supportedClients(home, platform, env).find(
    ({ name }) => name === "mastracode",
  );
  if (client === undefined)
    throw new Error("mastracode is missing from the client table");
  return client;
};

const writeConfiguration = async (path: string, configuration: unknown) => {
  await mkdir(dirname(path), { recursive: true });
  await writeFile(path, `${JSON.stringify(configuration)}\n`);
};

const server = (
  document: ClientConfigurationDocument | undefined,
  name: string,
) =>
  document === undefined ? undefined : effectiveClientServer(document, name);

it("reports Mastra Code MCP as disabled when MASTRACODE_DISABLE_MCP is set", async () => {
  const home = "/home/alice";
  const disabled = mastraClient(home, { MASTRACODE_DISABLE_MCP: "1" });
  expect(disabled.configPath).toBe(join(home, ".mastracode", "mcp.json"));
  expect(disabled.mastraSettings).toEqual({ mcpDisabled: true });

  for (const value of ["true", "yes", "on", " TRUE "])
    expect(
      mastraClient(home, { MASTRACODE_DISABLE_MCP: value }).mastraSettings,
    ).toEqual({ mcpDisabled: true });
  for (const value of [undefined, "", "0", "false", "no", "off"]) {
    const env = value === undefined ? {} : { MASTRACODE_DISABLE_MCP: value };
    expect(mastraClient(home, env).mastraSettings).toBeUndefined();
  }

  const root = await createTestTempDirectory("rea-mastra-disable-");
  const client = mastraClient(root, { MASTRACODE_DISABLE_MCP: "1" });
  const command = currentClientRegistrationCommand({ platform });
  await writeConfiguration(client.configPath, {
    mcpServers: { rea: { command: command[0], args: command.slice(1) } },
  });
  const status = (
    await readClientRegistrationStatuses(root, command[1], {
      platform,
      environment: { MASTRACODE_DISABLE_MCP: "1" },
    })
  ).find(({ client: name }) => name === "mastracode");
  expect(status).toMatchObject({
    state: "stale",
    config_path: client.configPath,
    remediation: expect.stringContaining("MASTRACODE_DISABLE_MCP"),
  });
});

it("reads project .mcp.json above the global file and below .mastracode/mcp.json", async () => {
  const root = await createTestTempDirectory("rea-mastra-mcp-");
  const home = join(root, "home");
  const project = join(root, "project");
  const client = mastraClient(home);
  const globalPath = client.configPath;
  const rootMcp = join(project, ".mcp.json");
  const projectMcp = join(project, ".mastracode", "mcp.json");
  await writeConfiguration(globalPath, {
    mcpServers: {
      rea: { command: "/user/node", args: ["user"] },
      other: { command: "/user/other" },
    },
  });
  await writeConfiguration(rootMcp, {
    mcpServers: { rea: { command: "/root/node" } },
  });
  const read = () =>
    readEffectiveClientRegistrationConfiguration(client, undefined, platform, {
      projectDirectory: project,
    });
  const layered = await read();
  if (!layered.ok) throw new Error(layered.error.detail);
  expect(layered.value).toMatchObject({
    configPath: rootMcp,
    scope: "project",
  });
  expect(server(layered.value.document, "rea")).toEqual({
    command: "/root/node",
  });
  expect(server(layered.value.document, "other")).toEqual({
    command: "/user/other",
  });

  await writeConfiguration(projectMcp, {
    mcpServers: { rea: { command: "/project/node", args: ["project"] } },
  });
  const highest = await read();
  if (!highest.ok) throw new Error(highest.error.detail);
  expect(highest.value.configPath).toBe(projectMcp);
  expect(server(highest.value.document, "rea")).toEqual({
    command: "/project/node",
    args: ["project"],
  });
  expect(server(highest.value.document, "other")).toEqual({
    command: "/user/other",
  });
});
