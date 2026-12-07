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
