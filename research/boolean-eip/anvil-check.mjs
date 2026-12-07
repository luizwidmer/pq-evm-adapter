import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

const cases = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const exe = process.env.ANVIL_BIN ?? fileURLToPath(new URL(
  '../../node_modules/@foundry-rs/anvil-win32-amd64/bin/anvil.exe', import.meta.url));
const sock = createServer();
await new Promise((resolve,reject) => sock.once('error',reject).listen(0,'127.0.0.1',resolve));
const port = sock.address().port;
await new Promise((resolve,reject) => sock.close(err => err ? reject(err) : resolve()));
const child = spawn(exe, ['--host','127.0.0.1','--port',String(port),'--hardfork','osaka',
  '--chain-id','31337','--silent'], {windowsHide:true, stdio:['ignore','ignore','pipe']});
let failed;
let stderr = '';
child.on('error', error => { failed = error; });
child.stderr.on('data', data => { stderr += data; });
let id=0;
const rpc = async (method,params=[]) => {
  const response = await fetch('http://127.0.0.1:' + port, {
    method:'POST',headers:{'content-type':'application/json'},
    body:JSON.stringify({jsonrpc:'2.0',id:++id,method,params}),
    signal:AbortSignal.timeout(3000)
  });
  assert(response.ok);
  const value=await response.json();
  if(value.error) throw Error(JSON.stringify(value.error));
  return value.result;
};
try {
  let version;
  for(let i=0;i<60;i++) {
    if(failed) throw failed;
    if(child.exitCode!==null) throw Error(stderr);
    try { version=await rpc('web3_clientVersion'); break; } catch { await sleep(50); }
  }
  assert(version);
  assert.equal(await rpc('eth_chainId'),'0x7a69');
  const target='0x00000000000000000000000000000000000000f1';
  const args = c => [{to:target,gas:'0x1e8480'},'latest',{[target]:{code:c.code}}];
  for(const c of cases) assert.equal(await rpc('eth_call',args(c)),c.expected,c.name);
  console.log(JSON.stringify({engine:version, fork:'Osaka', checked:cases.length}));
  if(process.env.PQ_RPC_TIMINGS==='1') {
    const times=new Map(cases.map(c=>[c.name,[]]));
    for(let round=0;round<17;round++) {
      const offset = round % cases.length;
      const order = cases.slice(offset).concat(cases.slice(0,offset));
      for(const c of order) {
        const before=performance.now();
        const value=await rpc('eth_call',args(c));
        const elapsed=performance.now()-before;
        assert.equal(value,c.expected);
        if(round>=2) times.get(c.name).push(elapsed);
      }
    }
    for(const c of cases) {
      const xs=times.get(c.name).sort((a,b)=>a-b);
      console.log(JSON.stringify({name:c.name,medianRpcMs:xs[7],p90RpcMs:xs[13],trials:xs.length}));
    }
  }
} finally {
  if(child.exitCode===null) child.kill();
}
