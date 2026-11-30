import { expect, it } from "vitest";

import { projectAnalysisError } from "./analysisErrorProjection.js";
import {
  BUILD_COMPUTER_TOOLS,
  CUTTER_SESSION_TOOLS,
  DEBUGGER_SESSION_STOP_CODES,
  FRIDA_SESSION_TOOLS,
  FRIDA_TARGET_DETACHED,
  GDB_SESSION_TOOLS,
  RETAINED_SESSION_STOP_CODES,
  RIZIN_DEBUG_SESSION_TOOLS,
  stoppedDebuggerSessionError,
  TARGET_DETACHED_STOP_CODE,
  unknownDebuggerSessionError,
  type DebuggerSessionStopCode,
} from "./debuggerSessionErrors.js";

const gdbUnknownMessage =
  "No GDB debug session has this session_id in this REA server.";
const gdbUnknownRemediation =
  "Use a session_id that start_gdb_session returned in this server process; close_gdb_session releases a session's ID. Call start_gdb_session to begin a new session.";
const gdbStoppedRemediation =
  "Call close_gdb_session with this session_id to release the stopped session, then call start_gdb_session to begin a new one. Earlier commands may have changed the target, so confirm their effects before repeating them.";

it("keeps an unknown debugger session on the input contract with lifecycle remediation", () => {
  const error = unknownDebuggerSessionError(GDB_SESSION_TOOLS, "gdb_console");
  const remediation: string = error.remediationAction;
  const conforms: true = error.conformsToInputContract;

  expect(conforms).toBe(true);
  expect(error.userMessage).toBe(gdbUnknownMessage);
  expect(remediation).toBe(gdbUnknownRemediation);
  expect(error.issues).toEqual([
    {
      path: ["session_id"],
      reason: "invalid_value",
      message: gdbUnknownMessage,
    },
  ]);
  const projected = projectAnalysisError(error);
  expect(projected.code).toBe("invalid_request");
  expect(projected.recovery).toBeUndefined();
  expect(projected.remediation.action).toBe(gdbUnknownRemediation);
  expect(projected.remediation.action).not.toContain("input schema");
});

it("reports a stopped debugger session with its stop code and close remediation", () => {
  const error = stoppedDebuggerSessionError(
    RIZIN_DEBUG_SESSION_TOOLS,
    "rizin_debug_command",
    {
      code: "process-exited",
      reason: "The Rizin process exited.",
    },
  );
  const remediation: string = error.remediationAction;

  expect(error.userMessage).toBe(
    "The Rizin debug session stopped and accepts no more commands. The Rizin process exited.",
  );
  expect(remediation).toBe(
    "Call close_rizin_debug_session with this session_id to release the stopped session, then call start_rizin_debug_session to begin a new one. Earlier commands may have changed the target, so confirm their effects before repeating them.",
  );
  const projected = projectAnalysisError(error);
  expect(projected.code).toBe("capability_unavailable");
  expect(projected.recovery).toBeUndefined();
  expect(projected.remediation.action).toBe(remediation);
  expect(projected.details).toMatchObject({
    diagnostics: { session_stop: "process-exited" },
  });
});

it("uses one owner for unknown Frida, Cutter, and build-computer ids", () => {
  const frida = unknownDebuggerSessionError(
    FRIDA_SESSION_TOOLS,
    "load_frida_script",
  );
  const cutter = unknownDebuggerSessionError(
    CUTTER_SESSION_TOOLS,
    "cutter_command",
  );
  const computer = unknownDebuggerSessionError(
    BUILD_COMPUTER_TOOLS,
    "close_build_computer",
  );

  for (const error of [frida, cutter, computer]) {
    const remediation: string = error.remediationAction;
    expect(error.conformsToInputContract).toBe(true);
    expect(remediation.length).toBeGreaterThan(0);
    expect(projectAnalysisError(error).recovery).toBeUndefined();
    expect(projectAnalysisError(error).remediation.action).toBe(remediation);
  }

  expect(frida.userMessage).toBe(
    "No Frida debug session has this session_id in this REA server.",
  );
  expect(frida.remediationAction).toContain("start_frida_session");
  expect(frida.remediationAction).toContain("close_frida_session");
  expect(cutter.userMessage).toBe(
    "No Cutter bridge session has this session_id in this REA server.",
  );
  expect(cutter.remediationAction).toBe(
    "Call list_cutter_sessions and select an available Cutter bridge session.",
  );
  expect(cutter.issues[0]?.path).toEqual(["session_id"]);
  expect(computer.userMessage).toBe(
    "No build computer has this computer_id in this REA server.",
  );
  expect(computer.remediationAction).toBe(
    "Use a computer_id that start_build_computer returned in this server process; close_build_computer releases it. Call start_build_computer to begin a new one.",
  );
  expect(computer.issues[0]?.path).toEqual(["computer_id"]);
});

it("names frida_session_status before close for a detached retained session", () => {
  expect(RETAINED_SESSION_STOP_CODES).toEqual([
    ...DEBUGGER_SESSION_STOP_CODES,
    TARGET_DETACHED_STOP_CODE,
  ]);
  expect(DEBUGGER_SESSION_STOP_CODES).not.toContain(TARGET_DETACHED_STOP_CODE);

  const error = stoppedDebuggerSessionError(
    FRIDA_SESSION_TOOLS,
    "resume_frida_session",
    FRIDA_TARGET_DETACHED,
  );
  const action = error.remediationAction;
  expect(error.diagnostics).toEqual({ session_stop: "target-detached" });
  expect(action.indexOf("frida_session_status")).toBeGreaterThanOrEqual(0);
  expect(action.indexOf("close_frida_session")).toBeGreaterThan(
    action.indexOf("frida_session_status"),
  );
  expect(action.indexOf("start_frida_session")).toBeGreaterThan(
    action.indexOf("close_frida_session"),
  );
  const projected = projectAnalysisError(error);
  expect(projected.code).toBe("capability_unavailable");
  expect(projected.recovery).toBeUndefined();
  expect(projected.details).toMatchObject({
    diagnostics: { session_stop: "target-detached" },
  });

  const ended: DebuggerSessionStopCode = "process-exited";
  expect(
    stoppedDebuggerSessionError(GDB_SESSION_TOOLS, "gdb_console", {
      code: ended,
      reason: "The GDB process exited.",
    }).remediationAction,
  ).toBe(gdbStoppedRemediation);
});
