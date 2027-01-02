/* EVTX parser test — self-contained, CI-safe. Usage: node tests/evtx_parser.js [index.html]
 * Builds a valid Windows .evtx file byte-by-byte (file header, chunk, one record with an inline BinXML
 * template + substitution array), parses it, and checks the fields come out right. Also runs the result
 * through the full CloudLog pipeline. If real samples exist in tests/fixtures/*.evtx they are checked too. */
const fs=require('fs'), path=require('path');
function mkEl(){return {setAttribute(){},getAttribute(){return null;},style:{},classList:{add(){},remove(){},contains:()=>false},innerHTML:"",textContent:"",value:"",querySelectorAll:()=>({forEach(){}}),addEventListener(){},getContext(){return{};},closest:()=>null};}
global.document={getElementById:mkEl,querySelector:mkEl,querySelectorAll:()=>({forEach(){}}),createElement:mkEl,createElementNS:mkEl,addEventListener(){},body:{appendChild(){}},readyState:"complete"};
global.window={addEventListener(){}};global.matchMedia=()=>({matches:false,addEventListener(){}});global.requestAnimationFrame=()=>0;global.localStorage={getItem:()=>null,setItem(){}};global.fetch=()=>Promise.reject();global.AbortController=function(){this.abort=()=>{};this.signal={};};global.btoa=s=>Buffer.from(s).toString("base64");global.atob=b=>Buffer.from(b,"base64").toString("binary");
const src=fs.readFileSync(process.argv[2]||'index.html','utf8').match(/<script id="cloudlog-main">([\s\S]*)<\/script>/)[1];
new Function(src+";globalThis.__={parseEvtx,parseAnyLog,severityOf,runDetections};")(); const T=globalThis.__;
let pass=0,fail=0; const ck=(n,c,x)=>{if(c)pass++;else{fail++;console.log("  FAIL",n,x||"");}};

// ---------- byte builder ----------
class W { constructor(){ this.b=[]; } u8(v){ this.b.push(v&255); return this; } u16(v){ return this.u8(v).u8(v>>8); } u32(v){ return this.u16(v&0xffff).u16((v>>>16)&0xffff); }
  u64(lo,hi){ return this.u32(lo>>>0).u32(hi>>>0); } bytes(a){ for(const x of a) this.b.push(x); return this; } utf16(s){ for(const c of s){ this.u16(c.charCodeAt(0)); } return this; }
  get pos(){ return this.b.length; } }
function nameStr(w, s){ w.u32(0).u16(0).u16(s.length).utf16(s).u16(0); }                 // next, hash, len, chars, null
function openEl(w, chunkRel, name, hasAttrs){ w.u8(hasAttrs?0x41:0x01).u16(0xffff).u32(0); const nameOff=chunkRel+w.pos+4; w.u32(nameOff); nameStr(w,name); if(hasAttrs) w.u32(0); }
function attrStr(w, chunkRel, aname, value){ w.u8(0x06); const off=chunkRel+w.pos+4; w.u32(off); nameStr(w,aname); w.u8(0x05).u8(0x01).u16(value.length).utf16(value); }
function sub(w, idx, type){ w.u8(0x0d).u16(idx).u8(type); }
function buildTemplateFragment(chunkRelStart){ const w=new W(); const rel=()=>chunkRelStart; // chunk-relative base for this fragment
  w.bytes([0x0f,1,1,0]);
  openEl(w,rel(),"Event",false); w.u8(0x02);
    openEl(w,rel(),"System",false); w.u8(0x02);
      openEl(w,rel(),"EventID",false); w.u8(0x02); sub(w,0,0x06); w.u8(0x04);
      openEl(w,rel(),"Computer",false); w.u8(0x02); sub(w,1,0x01); w.u8(0x04);
      openEl(w,rel(),"TimeCreated",true); attrStr(w,rel(),"SystemTime","2026-05-01T10:00:00.000Z"); w.u8(0x03);
    w.u8(0x04);
    openEl(w,rel(),"EventData",false); w.u8(0x02);
      openEl(w,rel(),"Data",true); attrStr(w,rel(),"Name","CommandLine"); w.u8(0x02); sub(w,2,0x01); w.u8(0x04);
      openEl(w,rel(),"Data",true); attrStr(w,rel(),"Name","User"); w.u8(0x02); sub(w,3,0x01); w.u8(0x04);
    w.u8(0x04);
  w.u8(0x04); w.u8(0x00);
  return w.b; }
function buildEvtx(){
  const chunk=new W(); // chunk-relative writer
  chunk.bytes([..."ElfChnk\0"].map(c=>c.charCodeAt(0))); while(chunk.pos<512) chunk.u8(0);
  // record
  const recStart=chunk.pos; const body=new W();
  body.bytes([0x0f,1,1,0]);                                            // fragment header
  body.u8(0x0c).u8(0x01).u32(0x1234);                                  // template instance: token, unknown, template id
  const defOff=recStart+24+body.pos+4;                                 // definition starts right after this u32
  body.u32(defOff);
  const frag=buildTemplateFragment(defOff+24);
  body.u32(0); body.bytes(new Array(16).fill(0xab)); body.u32(frag.length); body.bytes(frag);   // next, guid, len, fragment
  const vals=[ [0x06,(x)=>x.u16(4688)], [0x01,(x)=>x.utf16("WS-01")], [0x01,(x)=>x.utf16("powershell -enc SQBFAFgA")], [0x01,(x)=>x.utf16("jdoe")] ];
  body.u32(vals.length);
  const sizes=[2, "WS-01".length*2, "powershell -enc SQBFAFgA".length*2, "jdoe".length*2];
  vals.forEach((v,i)=>{ body.u16(sizes[i]).u8(v[0]).u8(0); }); vals.forEach(v=>v[1](body));
  const recSize=24+body.pos+4;
  const ft=(Date.parse("2026-05-01T10:00:00Z")+11644473600000)*10000; const lo=ft%4294967296, hi=Math.floor(ft/4294967296);
  chunk.u8(0x2a).u8(0x2a).u8(0).u8(0).u32(recSize).u64(1,0).u64(lo,hi).bytes(body.b).u32(recSize);
  const freeOff=chunk.pos; chunk.b[0x30]=freeOff&255; chunk.b[0x31]=(freeOff>>8)&255; chunk.b[0x32]=(freeOff>>16)&255; chunk.b[0x33]=(freeOff>>24)&255;
  while(chunk.pos<65536) chunk.u8(0);
  const file=new W(); file.bytes([..."ElfFile\0"].map(c=>c.charCodeAt(0))); while(file.pos<4096) file.u8(0); file.bytes(chunk.b);
  return new Uint8Array(file.b).buffer;
}
// ---------- tests ----------
const buf=buildEvtx();
const r=T.parseEvtx(buf);
ck("synthetic-parses", !r.err && r.events.length===1, r.err||("events="+(r.events||[]).length));
const e=r.events[0]||{};
ck("eventid-4688", e.EventID===4688, e.EventID);
ck("computer", e.Computer==="WS-01", e.Computer);
ck("eventdata-named-fields", e.CommandLine==="powershell -enc SQBFAFgA" && e.User==="jdoe", JSON.stringify({CommandLine:e.CommandLine,User:e.User}));
ck("timecreated-attr", e.TimeCreated==="2026-05-01T10:00:00.000Z", e.TimeCreated);
// through the full pipeline: Windows normalizer + verdict
const ev=T.parseAnyLog(JSON.stringify(r.events),"Windows");
ck("pipeline-readable-action", ev.length===1 && /process|powershell|4688/i.test(ev[0].action), ev[0]&&ev[0].action);
ck("pipeline-flags-encoded-powershell", T.severityOf(ev[0])!=="info", T.severityOf(ev[0]));
ck("pipeline-detection-fires", T.runDetections(ev).some(d=>/T1059/.test(d.rule.id)));
// robustness
ck("rejects-non-evtx", !!T.parseEvtx(new Uint8Array(5000).buffer).err);
// optional real samples
const fx=path.join(__dirname,"fixtures"); if(fs.existsSync(fx)){ for(const f of fs.readdirSync(fx).filter(x=>/\.evtx$/i.test(x))){ const b=fs.readFileSync(path.join(fx,f)); const rr=T.parseEvtx(b.buffer.slice(b.byteOffset,b.byteOffset+b.byteLength)); ck("real:"+f, !rr.err && rr.events.length>0 && rr.skipped===0, rr.err||("events="+rr.events.length+" skipped="+rr.skipped)); } }
console.log("EVTX PARSER: PASS "+pass+" / FAIL "+fail); process.exit(fail?1:0);
