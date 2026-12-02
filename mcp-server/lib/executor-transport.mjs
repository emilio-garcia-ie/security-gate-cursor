import { ReadBuffer, serializeMessage } from "@modelcontextprotocol/sdk/shared/stdio.js";
import { runCommand } from "../../packages/core/src/execution.mjs";

/** SDK transport backed by the common process boundary, not a second spawning implementation. */
export class ExecutorTransport {
  /** @param {any} options */
  constructor(options) {
    this.options = options;
    this.controller = new AbortController();
    this.buffer = new ReadBuffer();
    /** @type {((message: any) => void) | undefined} */ this.onmessage = undefined;
    /** @type {((error: Error) => void) | undefined} */ this.onerror = undefined;
    /** @type {(() => void) | undefined} */ this.onclose = undefined;
  }
  async start() {
    if (this.execution) throw new Error("Transport already started.");
    await new Promise((/** @type {(value?: any) => void} */ resolve, /** @type {(reason?: any) => void} */ reject) => {
      this.execution = runCommand({ ...this.options, stdinData: "", keepStdinOpen: true, signal: this.controller.signal,
        onInputReady: (write) => { this.write = write; resolve(); },
        onStdout: (chunk) => {
          try {
            this.buffer.append(chunk);
            let message;
            while ((message = this.buffer.readMessage()) !== null) this.onmessage?.(message);
          } catch {
            this.protocolFailed = true;
            this.controller.abort();
            this.onerror?.(new Error("Invalid MCP protocol output."));
          }
        }
      }).then((result) => { this.result = result; }, () => { this.spawnFailed = true; }).finally(() => {
        this.closed = true;
        this.buffer.clear();
        reject(new Error("MCP process exited before initialization."));
        this.onclose?.();
      });
    });
  }
  async send(message) {
    if (this.closed || !this.write) throw new Error("MCP process is not available.");
    this.write(serializeMessage(message));
  }
  async close() { this.controller.abort(); await this.execution; }
}
