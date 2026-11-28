import { realpath } from "node:fs/promises";
import { join, resolve } from "node:path";
import { z } from "zod";
import { err, ok, type Result } from "../domain/result.js";
import { PRODUCT_IDENTITY } from "../identity.js";
import type { ArtifactResourceScope } from "../resources/index.js";
import { errorMessage } from "../kernel/errorMessage.js";
import { currentClientRegistrationCommand } from "./ClientRegistrationIdentity.js";
import {
  clientRegistrationEntry,
  type ClientConfigurationDocument,
} from "./ClientConfigurationDocument.js";
import { clientConfigurationValuesEqual } from "./ClientConfigurationValues.js";
import {
  launchedRegistrationEntry,
  readConfigurationFile,
  type ClientConfigurationFileError,
} from "./ClientConfigurationFiles.js";

/**
 * Qwen scopes that can replace or disable the user registration. Setup writes
 * only the user file; these paths stay read-only.
 */
export interface QwenPolicySettings {
  /** System settings file. A set `QWEN_CODE_SYSTEM_SETTINGS_PATH` replaces the platform default. */
  readonly systemPath: string;
  /** Workspace Qwen loads, normally the process working directory. */
  readonly workspaceDirectory: string;
  /** Home directory Qwen compares with the workspace before loading project settings. */
  readonly homeDirectory: string;
  readonly platform: NodeJS.Platform;
}

const mcpPolicySchema = z
  .object({
    excluded: z.array(z.string()).optional(),
  })
  .passthrough();

const sourceFailure = (
  path: string,
  cause: unknown,
): ClientConfigurationFileError => ({
  kind: "malformed",
  path,
  detail: `Qwen settings in ${path} are malformed: ${errorMessage(cause)}`,
});

/**
 * Qwen's server-name match: `*` is any sequence, `?` is one character, and a
 * pattern with neither is exact. The same rules decide `mcp.excluded`.
 */
const matchesServerPattern = (name: string, pattern: string): boolean => {
  if (!pattern.includes("*") && !pattern.includes("?")) return name === pattern;
  let nameIndex = 0;
  let patternIndex = 0;
  let starName = -1;
  let starPattern = -1;
  while (nameIndex < name.length) {
    const patternCharacter = pattern[patternIndex];
    if (
      patternIndex < pattern.length &&
      (patternCharacter === "?" || patternCharacter === name[nameIndex])
    ) {
      nameIndex += 1;
      patternIndex += 1;
    } else if (patternIndex < pattern.length && patternCharacter === "*") {
      starPattern = patternIndex;
      patternIndex += 1;
      starName = nameIndex;
    } else if (starPattern !== -1) {
      patternIndex = starPattern + 1;
      starName += 1;
      nameIndex = starName;
    } else return false;
  }
  while (patternIndex < pattern.length && pattern[patternIndex] === "*")
    patternIndex += 1;
  return patternIndex === pattern.length;
};

/** Real path when the file or directory exists; otherwise the absolute spelling. */
const physicalPath = async (path: string): Promise<string> => {
  const absolute = resolve(path);
  try {
    return await realpath(absolute);
  } catch {
    return absolute;
  }
};

interface SettingsLayer {
  readonly path: string;
  readonly role: "user" | "project" | "system";
  readonly document: ClientConfigurationDocument | undefined;
}

/**
 * Read Qwen's project and system settings after the caller's user observation.
 * Later layers replace `mcpServers.rea`. `mcp.excluded` is combined, and a
 * match disables REA. An undefined user document means the caller observed absence.
 */
export const readQwenPolicyBlock = async (
  configPath: string,
  settings: QwenPolicySettings,
  userDocument: ClientConfigurationDocument | undefined,
  desiredRegistration?: unknown,
  resources?: ArtifactResourceScope,
): Promise<Result<string | undefined, ClientConfigurationFileError>> => {
  const layers: SettingsLayer[] = [
    { path: configPath, role: "user", document: userDocument },
  ];
  const seen = new Set<string>([await physicalPath(configPath)]);
  const workspace = await physicalPath(settings.workspaceDirectory);
  const home = await physicalPath(settings.homeDirectory);
  if (workspace !== home) {
    const projectPath = join(
      settings.workspaceDirectory,
      ".qwen",
      "settings.json",
    );
    const identity = await physicalPath(projectPath);
    if (!seen.has(identity)) {
      seen.add(identity);
      const project = await readConfigurationFile(
        projectPath,
        "json",
        resources,
      );
      if (!project.ok) return project;
      layers.push({
        path: projectPath,
        role: "project",
        document: project.value,
      });
    }
  }
  const systemIdentity = await physicalPath(settings.systemPath);
  if (!seen.has(systemIdentity)) {
    const system = await readConfigurationFile(
      settings.systemPath,
      "json",
      resources,
    );
    if (!system.ok) return system;
    layers.push({
      path: settings.systemPath,
      role: "system",
      document: system.value,
    });
  }

  const serverKey = PRODUCT_IDENTITY.mcpServerKey;
  const matching: string[] = [];
  for (const layer of layers) {
    if (layer.document === undefined) continue;
    const parsed = mcpPolicySchema.safeParse(layer.document.document.mcp ?? {});
    if (!parsed.success) return err(sourceFailure(layer.path, parsed.error));
    if (
      parsed.data.excluded?.some((pattern) =>
        matchesServerPattern(serverKey, pattern),
      ) === true
    )
      matching.push(layer.path);
  }
  if (matching.length > 0)
    return ok(
      `Qwen mcp.excluded disables ${serverKey}. Matching settings: ${matching.join(", ")}.`,
    );

  // mcpServers is a shallow merge: the later same-name entry replaces the earlier one.
  const override = layers.findLast(
    (layer) =>
      layer.role !== "user" &&
      layer.document !== undefined &&
      Object.hasOwn(layer.document.servers, serverKey),
  );
  const desired =
    desiredRegistration ??
    userDocument?.servers[serverKey] ??
    clientRegistrationEntry("json", currentClientRegistrationCommand(), {});
  if (
    override?.document !== undefined &&
    !clientConfigurationValuesEqual(
      launchedRegistrationEntry(
        override.document.servers[serverKey],
        override.document.environmentKey,
        settings.platform,
      ),
      launchedRegistrationEntry(
        desired,
        override.document.environmentKey,
        settings.platform,
      ),
    )
  )
    return ok(
      `Qwen mcpServers.${serverKey} in ${override.path} overrides the user registration. Review that settings file before rerunning setup; REA does not modify project or system settings.`,
    );
  return ok(undefined);
};
