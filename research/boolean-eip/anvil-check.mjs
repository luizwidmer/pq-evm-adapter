import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { startAnvil } from '../../scripts/anvil-bin.mjs';

const cases = JSON.parse(readFileSync(process.argv[2], 'utf8'));
await using chain = await startAnvil();
let id=0;
const rpc = async (method,params=[]) => {
  const response = await fetch(chain.url, {
    method:'POST',headers:{'content-type':'application/json'},
    body:JSON.stringify({jsonrpc:'2.0',id:++id,method,params}),
    signal:AbortSignal.timeout(3000)
  });
  assert(response.ok);
  const value=await response.json();
  if(value.error) throw Error(JSON.stringify(value.error));
  return value.result;
};
const version = await rpc('web3_clientVersion');
assert(version);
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
