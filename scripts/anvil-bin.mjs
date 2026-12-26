import { fork, spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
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

// The supervisor owns only the child it spawned. Closing the IPC pipe also
// works when the test runner is abruptly terminated without running finally.
export function startAnvil(args, { stderr = 'inherit' } = {}) {
  const child = fork(fileURLToPath(import.meta.url), args, {
    execArgv: [], windowsHide: true, stdio: ['ignore', 'ignore', stderr, 'ipc'],
  });
  // On Windows disconnecting our end of the pipe can suppress 'close'.
  // The supervisor exits only after the Anvil process has closed.
  const stopped = new Promise(resolve => {
    child.once('exit', resolve);
    child.once('error', () => { if (!child.pid) resolve(); });
  });
  return {
    child,
    stop() {
      if (child.connected) child.disconnect();
      return stopped;
    },
  };
}

if (import.meta.main && process.connected) {
  // Bound historical state in memory and disable Anvil's on-disk snapshots.
  const node = spawn(anvilBin(), ['--prune-history', '64', ...process.argv.slice(2)], {
    windowsHide: true, stdio: ['ignore', 'ignore', 'inherit'],
  });
  let timer;
  function stop() {
    if (timer || node.exitCode !== null || node.signalCode !== null) return;
    node.kill();
    timer = setTimeout(() => node.kill('SIGKILL'), 3000);
    timer.unref();
  }
  process.once('disconnect', stop);
  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);
  node.once('error', error => {
    console.error(error.message);
    process.exitCode = 1;
  });
  node.once('close', code => {
    clearTimeout(timer);
    if (!timer && code !== 0) process.exitCode = 1;
    if (process.connected) process.disconnect();
  });
}
