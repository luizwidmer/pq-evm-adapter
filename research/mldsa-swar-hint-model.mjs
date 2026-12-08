import assert from 'node:assert/strict';
const [R,H,G,D,T,P,O,K,F]=[0x7ffff000000000007ffff000000000007ffff000000000007ffffn,0xf000000000000000f000000000000000f000000000000000fn,0x200000000000000020000000000000002000000000000000200000n,0x180200000000000018020000000000001802000000000000180200n,0x1c00ff00000000001c00ff00000000001c00ff00000000001c00ffn,0x1fffff00000000001fffff00000000001fffff00000000001fffffn,0x1000000000000000100000000000000010000000000000001n,0x200000000000000040000000000000008000000000000001n,0x100000000000000100000000000000000010000000000000010n];
const mod=523776n;
function four(a,h){
 let r=a.reduce((s,x,j)=>s|(BigInt(x)<<BigInt(64*j)),0n);
 let hi=(r>>19n)&H, u=(r&R)+(hi<<9n), corr=((u+D)&G)>>21n;
 let lo=u-corr*mod, round=((lo+T)&G)>>21n, positive=(((lo+P)&G)>>21n)-round;
 let hints=(BigInt(h)*K)&O, n=(hi+corr+round+(15n*hints)+((hints&positive)<<1n))&H;
 return Number(((n*F)>>192n)&65535n);
}
const nib=(r,h)=>{const l=r%523776; return (Math.floor(r/523776)+Number(l>261888)+(h?(l>0&&l<=261888?1:-1):0))&15;};
function check(a,h){const n=a.map((r,j)=>nib(r,(h>>j)&1));assert.equal(four(a,h),(n[0]<<8)|(n[1]<<12)|n[2]|(n[3]<<4));}
for(let i=0;i<8380417;i+=4) {const a=Array.from({length:4},(_,j)=>Math.min(i+j,8380416));const h=(i>>>2)&15;check(a,h);check(a,h^15);}
const edges=[0,1,261888,261889,523775,523776,524287,524288,8380415,8380416];
for(const a of edges) for(const b of edges) for(const c of edges) for(const d of edges) for(let h=0;h<16;h++) check([a,b,c,d],h);
console.log('All canonical residues under both hint states plus 160,000 mixed boundary words passed.');
