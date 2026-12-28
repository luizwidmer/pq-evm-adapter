import { fork, spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

export function anvilBin() {
  if (process.env.ANVIL_BIN) return process.env.ANVIL_BIN;
  const packageSuffix = {
    'darwin-arm64': 'darwin-arm64',
    'linux-x64': 'linux-amd64',
    'win32-x64': 'win32-amd64',
  }[process.platform + '-' + process.arch];
  if (packageSuffix) {
    const exe = process.platform === 'win32' ? 'anvil.exe' : 'anvil';
    const bundled = fileURLToPath(new URL(
      '../node_modules/@foundry-rs/anvil-' + packageSuffix + '/bin/' + exe,
      import.meta.url));
    if (existsSync(bundled)) return bundled;
  }
  return 'anvil'; // For other hosts or installs using --omit=optional.
}

// Anvil binds the port itself. The supervisor forwards just the bound port,
// never the startup banner (which includes disposable account keys).
export async function startAnvil({
  chainId = 31337, accounts, gasLimit, enforceTransactionCap = false,
  timestamp, stepsTracing = false, timeoutMs = 10_000,
} = {}) {
  const deadline = AbortSignal.timeout(timeoutMs);
  const args = [
    '--host', '127.0.0.1', '--port', '0', '--hardfork', 'osaka', '--chain-id', String(chainId),
    '--prune-history', '64', '--color', 'never',
  ];
  if (accounts !== undefined) args.push('--accounts', String(accounts));
  if (gasLimit !== undefined) args.push('--gas-limit', String(gasLimit));
  if (timestamp !== undefined) args.push('--timestamp', String(timestamp));
  if (enforceTransactionCap) args.push('--enable-tx-gas-limit');
  if (stepsTracing) args.push('--steps-tracing');

  const child = fork(fileURLToPath(import.meta.url), args, {
    execArgv: [], windowsHide: true, stdio: ['ignore', 'ignore', 'ignore', 'ipc'],
  });
  const ready = Promise.withResolvers();
  // Wait for exit because closing our IPC endpoint can suppress 'close' on Windows.
  const stopped = new Promise(resolve => {
    child.once('exit', code => {
      ready.reject(Error('Anvil exited before startup (code ' + code + ')'));
      resolve();
    });
    child.on('error', error => {
      ready.reject(error);
      if (!child.pid) resolve();
    });
  });
  function stop() {
    if (child.connected) child.disconnect();
    return stopped;
  }
  child.once('message', ({ port, error }) => {
    if (Number.isInteger(port) && port > 0 && port <= 65535) ready.resolve(port);
    else ready.reject(Error('Could not start Anvil (' + (error ?? 'invalid port') + ')'));
  });
  const timeout = () => ready.reject(Error('Anvil startup timed out'));
  deadline.addEventListener('abort', timeout, { once: true });
  try {
    const port = await ready.promise;
    const url = 'http://127.0.0.1:' + port;
    // The ready banner requires logging during startup. Disable it before
    // giving the caller an RPC URL, and confirm both the chain and fork.
    const response = await fetch(url, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify([
        { jsonrpc: '2.0', method: 'anvil_setLoggingEnabled', params: [false], id: 1 },
        { jsonrpc: '2.0', method: 'eth_chainId', params: [], id: 2 },
        { jsonrpc: '2.0', method: 'anvil_nodeInfo', params: [], id: 3 },
      ]),
      signal: deadline, redirect: 'error',
    });
    const replies = await response.json();
    const result = id => Array.isArray(replies) ? replies.find(r => r.id === id)?.result : undefined;
    if (!response.ok || !child.connected || result(1) !== null ||
        result(2) !== '0x' + BigInt(chainId).toString(16) || result(3)?.hardFork !== 'Osaka') {
      throw Error('Anvil did not start the expected Osaka chain');
    }
    return { url, stop, [Symbol.asyncDispose]: stop };
  } catch (error) {
    await stop();
    throw error;
  } finally {
    deadline.removeEventListener('abort', timeout);
  }
}

if (import.meta.main && process.connected) {
  const node = spawn(anvilBin(), process.argv.slice(2), {
    windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'],
  });
  let timer;
  function stop() {
    if (timer || node.exitCode !== null || node.signalCode !== null) return;
    node.kill();
    timer = setTimeout(() => node.kill('SIGKILL'), 3000);
    timer.unref();
  }
  function notify(message) {
    if (!process.connected) return stop();
    process.send(message, error => { if (error) stop(); });
  }
  // Process the banner only until we see the listener. Drain subsequent
  // output without buffering RPC logs or forwarding them to the owner.
  const lines = createInterface({ input: node.stdout, crlfDelay: Infinity });
  lines.on('line', line => {
    const match = /^Listening on 127\.0\.0\.1:(\d{1,5})$/.exec(line);
    if (!match) return;
    lines.close();
    node.stdout.resume();
    notify({ port: Number(match[1]) });
  });
  process.once('disconnect', stop);
  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);
  node.once('error', error => {
    process.exitCode = 1;
    notify({ error: error.code });
  });
  node.once('close', code => {
    clearTimeout(timer);
    if (!timer && code !== 0) process.exitCode = 1;
    if (process.connected) process.disconnect();
  });
}
