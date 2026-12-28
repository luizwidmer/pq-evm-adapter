import assert from 'node:assert/strict';
import { once } from 'node:events';
import { connect } from 'node:net';
import { test } from 'node:test';
import { startAnvil } from '../scripts/anvil-bin.mjs';

test('disposable Osaka node preserves replay settings and closes on scope exit', async () => {
  const timestamp = 1_800_000_000;
  let url;
  {
    await using chain = await startAnvil({ timestamp, stepsTracing: true, accounts: 0 });
    url = chain.url;
    assert.match(url, /^http:\/\/127\.0\.0\.1:[1-9]\d*$/);
    const rpc = async (method, params = []) => {
      const response = await fetch(url, {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', method, params, id: 1 }),
        signal: AbortSignal.timeout(3000), redirect: 'error',
      });
      assert.ok(response.ok);
      return (await response.json()).result;
    };
    assert.equal(Number((await rpc('eth_getBlockByNumber', ['0x0', false])).timestamp), timestamp);
    assert.equal((await rpc('anvil_nodeInfo')).hardFork, 'Osaka');
    assert.equal((await rpc('eth_accounts')).length, 0);
  }
  const socket = connect({
    host: '127.0.0.1', port: Number(new URL(url).port), signal: AbortSignal.timeout(3000),
  });
  try {
    await assert.rejects(once(socket, 'connect'), { code: 'ECONNREFUSED' });
  } finally {
    socket.destroy();
  }
});
