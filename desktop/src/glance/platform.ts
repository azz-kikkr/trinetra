// Platform window commands used by the Glance pages (implemented by the Platform workstream in
// desktop/src-tauri/src/glance.rs). They may not exist in every build: every call is caught and
// reports whether it worked.
import { invoke } from "@tauri-apps/api/core";

async function call(cmd: string, args?: Record<string, unknown>): Promise<boolean> {
  try {
    await invoke(cmd, args);
    return true;
  } catch {
    return false;
  }
}

/** Shows the main window on a section ("metro", "river", …). */
export const openMain = (section: string) => call("glance_open_main", { section });
export const setWidget = (pinned: boolean) => call("glance_set_widget", { pinned });
export const setHud = (visible: boolean) => call("glance_set_hud", { visible });
export const quitApp = () => call("glance_quit");
