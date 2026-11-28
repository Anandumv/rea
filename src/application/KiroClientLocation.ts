import {
  readdirSync,
  readFileSync,
  realpathSync,
  statSync,
  type Dirent,
} from "node:fs";
import { posix, win32 } from "node:path";
import { isMap, parseDocument } from "yaml";

import {
  lexicalKiroGlobalRoot,
  type ClientRootContext,
  type ClientRootFailure,
} from "./ClientConfigRoots.js";
import { compareUnicodeCodePoints } from "../domain/unicodeCodePointOrder.js";
import { HOST_PLATFORM } from "../platform/HostPlatform.js";
import { err, ok, type Result } from "../domain/result.js";
import { PRODUCT_IDENTITY } from "../identity.js";
import { isRecord } from "../kernel/isRecord.js";
import { errorMessage } from "../kernel/errorMessage.js";

const SERVER = PRODUCT_IDENTITY.mcpServerKey;

const pathApiFor = (platform: NodeJS.Platform) =>
  platform === "win32" ? win32 : posix;

/**
 * Kiro resolves symlinks in the longest existing prefix before it decides
 * that `KIRO_HOME` is the root or contains home. The directory it opens is
 * still the cleaned path, not the symlink target.
 */
const realpathPrefix = (
  path: string,
  pathApi: typeof posix | typeof win32,
): string => {
  const tail: string[] = [];
  let current = path;
  for (;;) {
    try {
      return pathApi.join(realpathSync(current), ...tail);
    } catch {
      const parent = pathApi.dirname(current);
      if (parent === current) return path;
      tail.unshift(pathApi.basename(current));
      current = parent;
    }
  }
};

/** The global root Kiro opens, including its symlink rejection of `KIRO_HOME`. */
const kiroGlobalDirectory = (context: ClientRootContext): string => {
  const pathApi = pathApiFor(context.platform);
  const fallback = pathApi.join(pathApi.normalize(context.home), ".kiro");
  const selected = lexicalKiroGlobalRoot(
    context.home,
    context.env.KIRO_HOME,
    context.platform,
  );
  if (selected === fallback || context.platform !== HOST_PLATFORM.platform)
    return selected;
  const resolved = realpathPrefix(selected, pathApi);
  const resolvedHome = realpathPrefix(pathApi.normalize(context.home), pathApi);
  if (pathApi.dirname(resolved) === resolved) return fallback;
  const relative = pathApi.relative(resolved, resolvedHome);
  if (
    !pathApi.isAbsolute(relative) &&
    (relative === "" || !relative.startsWith(".."))
  )
    return fallback;
  return selected;
};

/** An agent file whose `mcpServers` row can replace the user registration. */
export const isKiroAgentRegistrationPath = (filePath: string): boolean => {
  const extension = win32.extname(filePath).toLowerCase();
  return (
    (extension === ".json" || extension === ".md") &&
    win32.basename(win32.dirname(filePath)).toLowerCase() === "agents"
  );
};

export const isKiroAgentMarkdownPath = (filePath: string): boolean =>
  isKiroAgentRegistrationPath(filePath) &&
  win32.extname(filePath).toLowerCase() === ".md";

const accessFailure = (
  path: string,
  cause: unknown,
): Result<never, ClientRootFailure> =>
  err({
    path,
    message: `Cannot read Kiro agent configuration ${path}: ${errorMessage(cause)}. Repair access before configuring Kiro.`,
  });

const malformedAgent = (
  path: string,
  detail: string,
): Result<never, ClientRootFailure> =>
  err({
    path,
    message: `Kiro agent configuration ${path} is malformed: ${detail}. Repair it before configuring Kiro.`,
  });

const enoent = (cause: unknown): boolean =>
  cause instanceof Error && "code" in cause && cause.code === "ENOENT";

/**
 * `mcpServers` from a Markdown agent, or `undefined` when the file does not
 * define that field. A missing frontmatter block is an agent with no MCP
 * servers. Invalid YAML stays unresolved.
 */
export const readKiroAgentMarkdownServers = (
  text: string,
): Result<Record<string, unknown> | undefined, string> => {
  const opening = /^---\r?\n/u.exec(text);
  if (opening === null) return ok(undefined);
  const rest = text.slice(opening[0].length);
  const closing = /\r?\n---(?:\r?\n|$)/u.exec(rest);
  if (closing === null)
    return err("Markdown agent frontmatter is unterminated.");
  const document = parseDocument(rest.slice(0, closing.index));
  if (document.errors.length > 0)
    return err(document.errors.map((error) => error.message).join("; "));
  if (!isMap(document.contents))
    return err("Markdown agent frontmatter must be a mapping.");
  const value = document.toJS();
  if (!isRecord(value) || !Object.hasOwn(value, "mcpServers"))
    return ok(undefined);
  if (!isRecord(value.mcpServers))
    return err("Markdown agent mcpServers must be an object.");
  return ok(value.mcpServers);
};

/**
 * Write `mcpServers` back into the frontmatter and leave the agent prompt
 * body untouched. JSON serialization would replace the Markdown file.
 */
export const editKiroAgentFrontmatter = (
  original: string,
  mcpServers: unknown,
): string => {
  const opening = /^---\r?\n/u.exec(original);
  const rest = opening === null ? "" : original.slice(opening[0].length);
  const closing =
    opening === null ? null : /\r?\n---(\r?\n|$)([\s\S]*)$/u.exec(rest);
  if (opening === null || closing === null)
    throw new TypeError("Kiro agent markdown has no frontmatter.");
  const document = parseDocument(rest.slice(0, closing.index));
  if (document.errors.length > 0)
    throw new TypeError(
      document.errors.map((error) => error.message).join("; "),
    );
  if (mcpServers === undefined) document.delete("mcpServers");
  else document.set("mcpServers", mcpServers);
  const newline = original.includes("\r\n") ? "\r\n" : "\n";
  const yaml = document.toString({ lineWidth: 0 });
  const body = closing[2] ?? "";
  return `---${newline}${yaml.endsWith("\n") || yaml.endsWith("\r\n") ? yaml : `${yaml}${newline}`}---${closing[1] ?? newline}${body}`;
};

const definesRea = (servers: Record<string, unknown> | undefined): boolean =>
  servers !== undefined &&
  Object.hasOwn(servers, SERVER) &&
  isRecord(servers[SERVER]);

const agentDefinesRea = (
  filePath: string,
  text: string,
): Result<boolean, ClientRootFailure> => {
  if (isKiroAgentMarkdownPath(filePath)) {
    const servers = readKiroAgentMarkdownServers(text);
    if (!servers.ok) return malformedAgent(filePath, servers.error);
    if (servers.value === undefined) return ok(false);
    if (!definesRea(servers.value)) return ok(false);
    return ok(true);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text) as unknown;
  } catch (cause: unknown) {
    return malformedAgent(filePath, errorMessage(cause));
  }
  if (!isRecord(parsed))
    return malformedAgent(filePath, "agent JSON must be an object.");
  const servers = parsed.mcpServers;
  if (servers === undefined) return ok(false);
  if (!isRecord(servers))
    return malformedAgent(filePath, "mcpServers must be an object.");
  return ok(definesRea(servers));
};

const agentFiles = (
  directory: string,
  platform: NodeJS.Platform,
): Result<readonly string[], ClientRootFailure> => {
  const pathApi = pathApiFor(platform);
  let entries: readonly Dirent[];
  try {
    entries = readdirSync(directory, { withFileTypes: true });
  } catch (cause: unknown) {
    if (enoent(cause)) return ok([]);
    return accessFailure(directory, cause);
  }
  const selected: string[] = [];
  for (const entry of [...entries].sort((left, right) =>
    compareUnicodeCodePoints(left.name, right.name),
  )) {
    const extension =
      platform === "win32" ? entry.name.toLowerCase() : entry.name;
    if (!extension.endsWith(".json") && !extension.endsWith(".md")) continue;
    const filePath = pathApi.join(directory, entry.name);
    if (entry.isDirectory()) continue;
    if (entry.isSymbolicLink()) {
      try {
        if (statSync(filePath).isDirectory()) continue;
      } catch (cause: unknown) {
        return accessFailure(filePath, cause);
      }
    } else if (!entry.isFile()) continue;
    let text: string;
    try {
      text = readFileSync(filePath, "utf8");
    } catch (cause: unknown) {
      return accessFailure(filePath, cause);
    }
    const defined = agentDefinesRea(filePath, text);
    if (!defined.ok) return defined;
    if (defined.value) selected.push(filePath);
  }
  return ok(selected);
};

const sameDirectory = (
  left: string,
  right: string,
  platform: NodeJS.Platform,
): boolean => {
  const pathApi = pathApiFor(platform);
  const normalize = (path: string) =>
    platform === "win32"
      ? pathApi.normalize(path).toLowerCase()
      : pathApi.normalize(path);
  if (normalize(left) === normalize(right)) return true;
  try {
    return realpathSync(left) === realpathSync(right);
  } catch {
    return false;
  }
};

interface KiroLayers {
  readonly root: string;
  readonly userConfig: string;
  readonly agents: readonly string[];
}

const layersCache = new WeakMap<
  object,
  Result<KiroLayers, ClientRootFailure>
>();

/**
 * User `settings/mcp.json`, then global agent files, then agent files in the
 * working directory's `.kiro/agents`. A higher file that defines
 * `mcpServers.rea` replaces that server. Workspace `mcp.json` is not a layer
 * here.
 */
const kiroLayers = (
  context: ClientRootContext,
): Result<KiroLayers, ClientRootFailure> => {
  const cached = layersCache.get(context);
  if (cached !== undefined) return cached;
  const pathApi = pathApiFor(context.platform);
  const root = kiroGlobalDirectory(context);
  const userConfig = pathApi.join(root, "settings", "mcp.json");
  const resolved = ((): Result<KiroLayers, ClientRootFailure> => {
    if (context.platform !== HOST_PLATFORM.platform)
      return ok({ root, userConfig, agents: [] });
    const globalAgents = pathApi.join(root, "agents");
    const global = agentFiles(globalAgents, context.platform);
    if (!global.ok) return global;
    const projectAgents = pathApi.join(process.cwd(), ".kiro", "agents");
    if (sameDirectory(globalAgents, projectAgents, context.platform))
      return ok({ root, userConfig, agents: global.value });
    const project = agentFiles(projectAgents, context.platform);
    if (!project.ok) return project;
    return ok({
      root,
      userConfig,
      agents: [...global.value, ...project.value],
    });
  })();
  layersCache.set(context, resolved);
  return resolved;
};

export const kiroLocation = (
  context: ClientRootContext,
): Result<
  { readonly configPath: string; readonly markerPath: string },
  ClientRootFailure
> => {
  const layers = kiroLayers(context);
  if (!layers.ok) return layers;
  return ok({
    configPath: layers.value.agents.at(-1) ?? layers.value.userConfig,
    markerPath: layers.value.root,
  });
};

export const kiroConfigPaths = (
  context: ClientRootContext,
): readonly string[] => {
  const layers = kiroLayers(context);
  const pathApi = pathApiFor(context.platform);
  if (!layers.ok)
    return [pathApi.join(kiroGlobalDirectory(context), "settings", "mcp.json")];
  return [layers.value.userConfig, ...layers.value.agents];
};
