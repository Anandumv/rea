import {
  AnalysisCapabilityUnavailableError,
  AnalysisInputError,
} from "./analysisErrorCore.js";

/** Identity shared by a retained session this server holds or discovers. */
interface RetainedSessionIdentity {
  readonly providerId: string;
  readonly name: string;
  /**
   * Noun phrase in refusal text. Defaults to `${name} debug session`, which
   * keeps the GDB and Rizin wording.
   */
  readonly resource?: string;
  /** Selector argument. Defaults to `session_id`. */
  readonly idField?: "session_id" | "computer_id";
}

/**
 * A session this server creates and releases. `status`, when set, is how a
 * stopped session's final messages are read before close.
 */
export interface OwnedRetainedSessionTools extends RetainedSessionIdentity {
  readonly start: string;
  readonly close: string;
  readonly status?: string;
  readonly discovered?: false;
}

/** A session the server discovers and does not mint or release. */
export interface DiscoveredRetainedSessionTools extends RetainedSessionIdentity {
  readonly start: string;
  readonly resource: string;
  readonly discovered: true;
}

/**
 * Tool names for one retained session's unknown and stopped refusals.
 * GDB, Rizin, Frida, Cutter, and build computers share this owner.
 */
export type DebuggerSessionTools =
  | OwnedRetainedSessionTools
  | DiscoveredRetainedSessionTools;

/** Input refusal that conforms to the schema and names its own remediation. */
type ContractConformingInputError = AnalysisInputError & {
  readonly conformsToInputContract: true;
  readonly remediationAction: string;
};

type ContractConformingInput = {
  readonly conformsToInputContract: true;
  readonly remediationAction: string;
  readonly userMessage: string;
};

const resourceOf = (tools: DebuggerSessionTools): string =>
  tools.resource ?? `${tools.name} debug session`;

const idFieldOf = (tools: DebuggerSessionTools): string =>
  tools.idField ?? "session_id";

const unknownMessage = (tools: DebuggerSessionTools): string =>
  `No ${resourceOf(tools)} has this ${idFieldOf(tools)} in this REA server.`;

const unknownRemediation = (tools: DebuggerSessionTools): string => {
  if (tools.discovered === true)
    return `Call ${tools.start} and select an available ${resourceOf(tools)}.`;
  const idField = idFieldOf(tools);
  return idField === "session_id"
    ? `Use a session_id that ${tools.start} returned in this server process; ${tools.close} releases a session's ID. Call ${tools.start} to begin a new session.`
    : `Use a ${idField} that ${tools.start} returned in this server process; ${tools.close} releases it. Call ${tools.start} to begin a new one.`;
};

/**
 * Build the unknown-id refusal. `conformsToInputContract: true` requires a
 * remediation here, so a later copy cannot fall through to schema recovery.
 */
const retainedSessionInputError = (
  operation: string,
  guidance: ContractConformingInput,
  idField: string,
): ContractConformingInputError => {
  const error = new AnalysisInputError(operation, guidance, [
    {
      path: [idField],
      reason: "invalid_value",
      message: guidance.userMessage,
    },
  ]);
  if (
    error.remediationAction === undefined ||
    error.conformsToInputContract !== true
  )
    throw new Error(
      `Retained-session input error for ${operation} omitted contract remediation.`,
    );
  return error as ContractConformingInputError;
};

/** An id this server does not hold, unlike a retained stopped session. */
export const unknownDebuggerSessionError = (
  tools: DebuggerSessionTools,
  operation: string,
): ContractConformingInputError =>
  retainedSessionInputError(
    operation,
    {
      conformsToInputContract: true,
      userMessage: unknownMessage(tools),
      remediationAction: unknownRemediation(tools),
    },
    idFieldOf(tools),
  );

/**
 * Why a retained debugger session accepts no more commands:
 * - `input-stream-failure`: the debugger's stdin closed, errored or refused a write.
 * - `output-correlation-failure`: debugger output could no longer be attributed
 *   to one command, such as an oversized or invalid record or a missing marker.
 * - `command-deadline` / `command-cancelled`: a command's deadline or caller
 *   cancellation stopped the session, because late output could not be correlated.
 * - `server-shutdown`: REA is closing every session.
 * - `close-requested`: the close tool started releasing this session.
 * - `process-exited`: the debugger process exited.
 * - `stopped`: REA stopped the session for another reason.
 *
 * These are the codes a GDB or Rizin status reports. A retained session can
 * also stop because its target detached; that code is
 * {@link TARGET_DETACHED_STOP_CODE} and is not a debugger `closed_reason_code`.
 */
export const DEBUGGER_SESSION_STOP_CODES = [
  "input-stream-failure",
  "output-correlation-failure",
  "command-deadline",
  "command-cancelled",
  "server-shutdown",
  "close-requested",
  "process-exited",
  "stopped",
] as const;
export type DebuggerSessionStopCode =
  (typeof DEBUGGER_SESSION_STOP_CODES)[number];

/**
 * The target connection ended while REA still holds the session. Frida uses
 * this when a detached session still has scripts, a remote reference, or a
 * paused spawn.
 */
export const TARGET_DETACHED_STOP_CODE = "target-detached" as const;

/** Debugger stop codes plus a detached target. */
export const RETAINED_SESSION_STOP_CODES = [
  ...DEBUGGER_SESSION_STOP_CODES,
  TARGET_DETACHED_STOP_CODE,
] as const;
export type RetainedSessionStopCode =
  (typeof RETAINED_SESSION_STOP_CODES)[number];

/** A stopped session's reason code and its explanation. */
export interface DebuggerSessionStop {
  readonly code: DebuggerSessionStopCode;
  readonly reason: string;
}

/** A retained session that stopped because it ended or its target detached. */
export interface RetainedSessionStop {
  readonly code: RetainedSessionStopCode;
  readonly reason: string;
}

const stoppedRemediation = (tools: OwnedRetainedSessionTools): string => {
  const release =
    tools.status === undefined
      ? `Call ${tools.close} with this session_id to release the stopped session, then call ${tools.start} to begin a new one.`
      : `Call ${tools.status} with this session_id to read its final messages, then call ${tools.close} to release the stopped session. Call ${tools.start} to begin a new one.`;
  return `${release} Earlier commands may have changed the target, so confirm their effects before repeating them.`;
};

/** Stopped-session refusal whose remediation is part of the value. */
export type StoppedRetainedSessionError = AnalysisCapabilityUnavailableError & {
  readonly remediationAction: string;
};

/**
 * Refuse a command on a retained session that stopped (the debugger ended, or
 * the target detached), naming why it stopped. The code projects as
 * `details.diagnostics.session_stop`.
 */
export const stoppedDebuggerSessionError = (
  tools: OwnedRetainedSessionTools & { readonly idField?: "session_id" },
  operation: string,
  stop: RetainedSessionStop,
): StoppedRetainedSessionError => {
  const error = new AnalysisCapabilityUnavailableError(
    tools.providerId,
    operation,
    stop.reason,
    {
      diagnostics: { session_stop: stop.code },
      userMessage: `The ${resourceOf(tools)} stopped and accepts no more commands. ${stop.reason}`,
      remediationAction: stoppedRemediation(tools),
    },
  );
  if (error.remediationAction === undefined)
    throw new Error(
      `Retained-session stop error for ${operation} omitted its remediation.`,
    );
  return error as StoppedRetainedSessionError;
};

/** Frida detach: the session is retained, so it is stopped rather than unknown. */
export const FRIDA_TARGET_DETACHED = {
  code: TARGET_DETACHED_STOP_CODE,
  reason: "The session detached from its target and is retained until close.",
} as const satisfies RetainedSessionStop;

/**
 * Why REA could not confirm an owned debugger process stopped, so it retains
 * the session for cleanup retry:
 * - `output-unsettled`: the process leader exited, but inherited output
 *   streams (or the Windows Job Object) did not settle or could not be checked.
 * - `detach-pending`: an inferior detach was still running when the debugger exited.
 * - `inferior-disposition-unverified`: the debugger exited before the inferior
 *   was detached or confirmed absent, and no owner proof shows it ended.
 * - `inferior-identity-unverified`: the inferior's process identity could not
 *   be read after the debugger exited.
 * - `windows-stop-unsafe`: stopping the debugger on Windows could also end its inferior.
 * - `detach-unsupported`: the provider has no detach capability.
 * - `detach-timeout`: detach did not complete within its fixed allowance.
 * - `detach-unconfirmed`: the provider confirmed neither no inferior nor a
 *   detach with a durable output sink.
 * - `inferior-state-unknown`: the debugger could not report a complete,
 *   synchronized inferior list.
 * - `multiple-inferiors`: automatic detach supports only one inferior.
 * - `no-durable-output-sink`: no durable inferior output sink was verified, so
 *   detaching the live inferior is refused.
 * - `inferior-tty-changed`: the debugger no longer reports the caller-selected inferior TTY.
 * - `detach-failed`: the detach request failed or was not confirmed.
 * - `process-did-not-exit`: the debugger did not exit after direct termination.
 * - `stop-failed`: the stop attempt itself failed.
 */
export const DEBUGGER_CLEANUP_INCOMPLETE_CODES = [
  "output-unsettled",
  "detach-pending",
  "inferior-disposition-unverified",
  "inferior-identity-unverified",
  "windows-stop-unsafe",
  "detach-unsupported",
  "detach-timeout",
  "detach-unconfirmed",
  "inferior-state-unknown",
  "multiple-inferiors",
  "no-durable-output-sink",
  "inferior-tty-changed",
  "detach-failed",
  "process-did-not-exit",
  "stop-failed",
] as const;
export type DebuggerCleanupIncompleteCode =
  (typeof DEBUGGER_CLEANUP_INCOMPLETE_CODES)[number];

/** A debugger stop REA could not confirm: its code and explanation. */
export interface DebuggerCleanupIncomplete {
  readonly code: DebuggerCleanupIncompleteCode;
  readonly reason: string;
}

export const RIZIN_DEBUG_SESSION_TOOLS = {
  providerId: "rizin",
  name: "Rizin",
  start: "start_rizin_debug_session",
  close: "close_rizin_debug_session",
} as const satisfies DebuggerSessionTools;

export const GDB_SESSION_TOOLS = {
  providerId: "gdb",
  name: "GDB",
  start: "start_gdb_session",
  close: "close_gdb_session",
} as const satisfies DebuggerSessionTools;

export const FRIDA_SESSION_TOOLS = {
  providerId: "frida",
  name: "Frida",
  start: "start_frida_session",
  close: "close_frida_session",
  status: "frida_session_status",
} as const satisfies OwnedRetainedSessionTools;

export const CUTTER_SESSION_TOOLS = {
  providerId: "cutter",
  name: "Cutter",
  resource: "Cutter bridge session",
  start: "list_cutter_sessions",
  discovered: true,
} as const satisfies DiscoveredRetainedSessionTools;

export const BUILD_COMPUTER_TOOLS = {
  providerId: "agentenv",
  name: "build computer",
  resource: "build computer",
  idField: "computer_id",
  start: "start_build_computer",
  close: "close_build_computer",
} as const satisfies OwnedRetainedSessionTools;
