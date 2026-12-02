// Test launcher for branded Chromium browsers (Google Chrome, Microsoft Edge, Brave), which
// ignore --load-extension. Starts the browser with a temporary profile, loads the unpacked
// companion through the DevTools protocol (Extensions.loadUnpacked, the method Puppeteer uses),
// then opens a page. Used only by the end-to-end test; no dependencies.
//
//   node cdp-launch.mjs <browser executable> <unpacked extension folder> <url> [profile folder]
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const [exe, extension, url, given] = process.argv.slice(2);
const profile = given || mkdtempSync(join(tmpdir(), "trinetra-cdp-"));
const browser = spawn(
  exe,
  [
    `--user-data-dir=${profile}`,
    "--no-first-run",
    "--no-default-browser-check",
    "--remote-debugging-pipe",
    "--enable-unsafe-extension-debugging",
    "about:blank",
  ],
  { stdio: ["ignore", "ignore", "inherit", "pipe", "pipe"] },
);
const [, , , toBrowser, fromBrowser] = browser.stdio;
let next = 1;
const waiting = new Map();
const send = (method, params = {}) =>
  new Promise((resolve, reject) => {
    const id = next++;
    waiting.set(id, { resolve, reject });
    toBrowser.write(JSON.stringify({ id, method, params }) + "\0");
  });
let buffer = "";
fromBrowser.on("data", (chunk) => {
  buffer += chunk.toString("utf8");
  let end;
  while ((end = buffer.indexOf("\0")) >= 0) {
    const message = JSON.parse(buffer.slice(0, end));
    buffer = buffer.slice(end + 1);
    const pending = waiting.get(message.id);
    if (pending) {
      waiting.delete(message.id);
      message.error ? pending.reject(new Error(message.error.message)) : pending.resolve(message.result);
    }
  }
});
const cleanup = () => {
  browser.kill();
  if (!given) setTimeout(() => rmSync(profile, { recursive: true, force: true }), 1000);
};
process.on("SIGTERM", cleanup);
process.on("SIGINT", cleanup);
browser.on("exit", (code) => {
  console.error(`browser exited (${code})`);
  process.exit(code ?? 0);
});

const { id } = await send("Extensions.loadUnpacked", { path: extension });
console.error(`extension loaded: ${id}`);
// let the Manifest V3 service worker start before the page's requests
await new Promise((r) => setTimeout(r, 3000));
await send("Target.createTarget", { url });
console.error(`opened ${url}`);
