import { mkdir, unlink, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { expect, it } from "vitest";

import {
  effectiveClientServer,
  type ClientConfigurationDocument,
} from "../../../src/application/ClientConfigurationDocument.js";
import { readEffectiveClientRegistrationConfiguration } from "../../../src/application/ClientConfigurationFiles.js";
import { supportedClients } from "../../../src/application/SupportedClients.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";

const writeConfiguration = async (path: string, configuration: unknown) => {
  await mkdir(dirname(path), { recursive: true });
  await writeFile(path, JSON.stringify(configuration));
};

const rea = (
  command: string,
  extra?: Record<string, unknown>,
): Record<string, unknown> => ({
  command,
  args: ["mcp"],
  ...extra,
});

const readReaServer = (document: ClientConfigurationDocument | undefined) =>
  document === undefined ? undefined : effectiveClientServer(document, "rea");

it("uses the highest Devin rea entry: local over project over the user file", async () => {
  const root = await createTestTempDirectory("rea-devin-project-config-");
  const home = join(root, "home");
  const projectDirectory = join(root, "project");
  const platform = process.platform;
  const env =
    platform === "win32"
      ? { APPDATA: join(home, "AppData", "Roaming") }
      : { XDG_CONFIG_HOME: join(home, ".config") };
  const client = supportedClients(home, platform, env).find(
    ({ name }) => name === "devin",
  );
  if (client === undefined)
    throw new Error("Devin is missing from the client table");
  const project = join(projectDirectory, ".devin", "mcp_config.json");
  const local = join(projectDirectory, ".devin", "mcp_config.local.json");
  const userEntry = rea("user", { env: { TOKEN: "user" } });
  const projectEntry = rea("project", { disabled: true });
  const localEntry = rea("local");
  await writeConfiguration(client.configPath, {
    mcpServers: { rea: userEntry },
  });
  await writeConfiguration(project, { mcpServers: { rea: projectEntry } });
  await writeConfiguration(local, { mcpServers: { rea: localEntry } });

  const read = () =>
    readEffectiveClientRegistrationConfiguration(client, undefined, platform, {
      projectDirectory,
    });

  const highest = await read();
  if (!highest.ok) throw new Error(highest.error.detail);
  expect(readReaServer(highest.value.document)).toEqual(localEntry);
  expect(highest.value).toMatchObject({
    scope: "project",
    configPath: local,
    launcherConfigPath: local,
    activationConfigPath: local,
  });

  await writeConfiguration(local, {
    mcpServers: { other: { command: "other", args: [] } },
  });
  const projectWins = await read();
  if (!projectWins.ok) throw new Error(projectWins.error.detail);
  expect(readReaServer(projectWins.value.document)).toEqual(projectEntry);
  expect(projectWins.value).toMatchObject({
    scope: "project",
    configPath: project,
    launcherConfigPath: project,
    activationConfigPath: project,
  });

  await unlink(local);
  const projectFileOnly = await read();
  if (!projectFileOnly.ok) throw new Error(projectFileOnly.error.detail);
  expect(readReaServer(projectFileOnly.value.document)).toEqual(projectEntry);
  expect(projectFileOnly.value.configPath).toBe(project);

  await unlink(project);
  const userOnly = await read();
  if (!userOnly.ok) throw new Error(userOnly.error.detail);
  expect(readReaServer(userOnly.value.document)).toEqual(userEntry);
  expect(userOnly.value.configPath).toBe(client.configPath);
  expect(userOnly.value.scope).toBeUndefined();
});
