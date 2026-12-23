import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createInterface } from 'node:readline';
import { setTimeout as delay } from 'node:timers/promises';
import { readReceipt, unknown } from './receipt.mjs';

const handshake = { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'certal-consumer-example', version: '1.0.0' } };

/** `exchange` sends one message and gives the matching answer, or fails when no answer came. */
async function open(exchange, close, extra = {}) {
  let lastId = 0;
  const request = (method, params) => {
    lastId += 1;
    return exchange({ jsonrpc: '2.0', id: lastId, method, params });
  };
  try {
    const hello = await request('initialize', handshake);
    if (!hello.result) throw new Error('the server refused the handshake');
    await exchange({ jsonrpc: '2.0', method: 'notifications/initialized' });
  } catch (error) {
    await close();
    throw error;
  }
  return { call: (name, args) => request('tools/call', { name, arguments: args }), close, ...extra };
}

/** MCP over a pair of streams, one JSON message per line. */
export function connectStreams(input, output, { timeoutMs = 30_000, close = async () => { output.end(); }, ...extra } = {}) {
  const waiting = new Map();
  let ended = null;
  const lines = createInterface({ input });
  const fail = (error) => {
    ended ??= error;
    for (const { reject } of waiting.values()) reject(ended);
    waiting.clear();
  };
  lines.on('line', (line) => {
    let message;
    try { message = JSON.parse(line); } catch { return; }
    const { resolve } = waiting.get(message?.id) ?? {};
    waiting.delete(message?.id);
    resolve?.(message);
  });
  lines.on('close', () => fail(new Error('the server closed the connection')));
  // readline repeats an input error on its own interface, where an unhandled one would end this process.
  lines.on('error', fail);
  input.on('error', fail);
  output.on('error', fail);
  const exchange = (message) => {
    if (ended) return Promise.reject(ended);
    const line = `${JSON.stringify(message)}\n`;
    if (message.id === undefined) {
      output.write(line);
      return Promise.resolve(null);
    }
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => { waiting.delete(message.id); reject(new Error('the server did not answer in time')); }, timeoutMs);
      const settle = (done) => (value) => { clearTimeout(timer); done(value); };
      waiting.set(message.id, { resolve: settle(resolve), reject: settle(reject) });
      output.write(line);
    });
  };
  return open(exchange, close, extra);
}

/** Starts a server of its own. Name the program itself, because a shell would stay between this client and the server. */
export function connectStdio(command, args, { timeoutMs, closeMs = 5000, ...options } = {}) {
  const child = spawn(command, args, { windowsHide: true, ...options, stdio: ['pipe', 'pipe', 'inherit'] });
  const exit = once(child, 'close').catch(() => {});
  // One host owns the state directory, so the next connection waits for this process. A server that is
  // still delivering is never killed. It ends by itself after the delivery, and until then a new one refuses to start.
  const close = async () => {
    child.stdin.end();
    await Promise.race([exit, delay(closeMs, undefined, { ref: false })]);
    child.stdout.unref();
    child.unref();
  };
  return connectStreams(child.stdout, child.stdin, { timeoutMs, close, child });
}

/** MCP over HTTP. The bearer token decides which agent asks, so it is never sent to another address. */
export function connectHttp(url, token, { timeoutMs = 30_000 } = {}) {
  // The error text of fetch would repeat a header that it cannot send.
  if (!/^[\x21-\x7e]+$/.test(token)) return Promise.reject(new Error('the token holds characters that a header cannot carry'));
  const exchange = async (message) => {
    const response = await fetch(url, {
      method: 'POST', redirect: 'error', signal: AbortSignal.timeout(timeoutMs),
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
      body: JSON.stringify(message),
    });
    const body = await response.text();
    if (!response.ok) throw new Error(`the server answered HTTP ${response.status}`);
    if (message.id === undefined) return null;
    const answer = JSON.parse(body);
    if (answer?.id !== message.id) throw new Error('the answer belongs to another request');
    return answer;
  };
  return open(exchange, async () => {});
}

/** Keeps one connection and opens another one after a failure. A failure leaves the outcome unknown. */
function session(connect) {
  let client = null;
  const close = async () => {
    const old = client;
    client = null;
    await old?.close();
  };
  const ask = async (tool, batch) => {
    const { attemptId, inputHash } = batch;
    try {
      client ??= await connect();
      return readReceipt(await client.call(tool, { attemptId, inputHash }), batch);
    } catch (error) {
      await close();
      return { ...unknown('NO_REPLY', 'check_status'), detail: String(error?.message ?? error) };
    }
  };
  return { ask, close };
}

async function poll(ask, batch, { checks = 10, intervalMs = 500 } = {}) {
  let known = batch;
  let answer = unknown('NO_REPLY', 'check_status');
  for (let count = 0; count < checks; count += 1) {
    if (count > 0) await delay(intervalMs);
    answer = await ask('certal_status', known);
    if (answer.next !== 'check_status') break;
    if (answer.batchId) known = { ...known, batchId: answer.batchId };
  }
  return answer;
}

/** Reads the outcome until it is settled or the checks run out. It never finalizes. */
export async function checkStatus(connect, batch, limits) {
  const { ask, close } = session(connect);
  try {
    return await poll(ask, batch, limits);
  } finally {
    await close();
  }
}

/** Sends one finalize. Without a settled answer it goes on with reads and never sends a second one. */
export async function finalizeOnce(connect, batch, limits) {
  const { ask, close } = session(connect);
  try {
    const answer = await ask('certal_finalize_batch', batch);
    if (answer.next !== 'check_status') return answer;
    return await poll(ask, answer.batchId ? { ...batch, batchId: answer.batchId } : batch, limits);
  } finally {
    await close();
  }
}
