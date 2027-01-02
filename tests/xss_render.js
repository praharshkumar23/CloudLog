/* XSS render test — self-contained, CI-safe. Usage: node tests/xss_render.js [index.html]
 * Feeds attacker-controlled values (user, ip, action, host, command line) through EVERY tab render
 * and the incident drawer, then asserts no raw payload reaches any container. Added after a stored
 * XSS was found in the Summary tab's Top Actors/Actions/IPs lists (values rendered without esc()). */
const fs=require('fs');
const _store={}; global.localStorage={getItem:()=>null,setItem(){},removeItem(){}}; global.confirm=()=>true; global.alert=()=>{}; global.navigator={clipboard:{writeText(){}}};
function mkEl(id){var k=[];var el={id,_h:"",_t:"",style:{},dataset:{},setAttribute(){},getAttribute(){return null;},classList:{add(){},remove(){},toggle(){},contains(){return id==="panel-summary";}},value:"",get innerHTML(){return this._h;},set innerHTML(v){this._h=String(v);},get textContent(){return this._t;},set textContent(v){this._t=String(v);},querySelector(){return mkEl("q");},querySelectorAll(){return{forEach(){},length:0};},appendChild(c){k.push(c);return c;},append(){},insertBefore(c){k.push(c);return c;},addEventListener(){},click(){},focus(){},scrollIntoView(){},getContext(){return{clearRect(){},beginPath(){},arc(){},fill(){},stroke(){},moveTo(){},lineTo(){},fillRect(){},fillText(){},measureText(){return{width:10};},save(){},restore(){},translate(){},setLineDash(){},closePath(){},createLinearGradient(){return{addColorStop(){}};}};},closest(){return null;},remove(){},contains:()=>false,getBoundingClientRect(){return{width:800,height:600,top:0,left:0};},children:k,files:[],options:[]};return el;}
var _e={};global.document={getElementById(id){_e[id]=_e[id]||mkEl(id);return _e[id];},querySelector(sel){if(sel===".tab-panel.active")return _e["panel-summary"]||(_e["panel-summary"]=mkEl("panel-summary"));return mkEl("q");},querySelectorAll(){return{forEach(){},length:0};},createElement(){return mkEl("n");},createElementNS(){return mkEl("ns");},addEventListener(){},body:{appendChild(){},style:{}},readyState:"complete",documentElement:{outerHTML:""}};
global.window={addEventListener(){},scrollTo(){}};global.matchMedia=()=>({matches:false,addEventListener(){}});global.requestAnimationFrame=()=>0;global.fetch=()=>Promise.reject();global.AbortController=function(){this.abort=()=>{};this.signal={};};global.btoa=s=>Buffer.from(s,"binary").toString("base64");global.atob=b=>Buffer.from(b,"base64").toString("binary");
const path=process.argv[2]||'index.html';
const src=fs.readFileSync(path,'utf8').match(/<script id="cloudlog-main">([\s\S]*)<\/script>/)[1];
new Function(src+";globalThis.__={parseAnyLog,correlateChains,render,renderTab,renderHunt,openIncidentInspector,openInspector,state};")();
const T=globalThis.__;
const P='"><img src=x onerror=alert(1)>';
const rows=[]; for(let i=0;i<12;i++) rows.push({timestamp:"2026-01-01T00:0"+(i%10)+":00Z",user:P,ip:"'><svg onload=alert(1)>",source_ip:"9.9.9."+i,action:"</script><script>alert(1)</script> step"+i,host:"H`${alert(1)}`",command_line:"mimikatz "+P,domain:"evil"+P+".com",event_type:P});
const ev=T.parseAnyLog(JSON.stringify(rows),"auto"); T.state.logs=ev; T.state.source=P;
let threw=null; try{ T.render(ev); ["detections","chain","summary","map","ai","investigate","timeline"].forEach(tb=>T.renderTab(tb)); T.renderHunt(); T.openInspector(ev[0]); const c=T.correlateChains(ev,24*3600*1000); if(c.length) T.openIncidentInspector(c[0]); }catch(e){threw=e;}
let pass=0,fail=0; const ck=(n,c,x)=>{if(c)pass++;else{fail++;console.log("  FAIL",n,x||"");}};
ck("hostile-render-no-throw", !threw, threw&&threw.message);
const leaks=[]; Object.keys(_e).forEach(id=>{ const h=_e[id]._h||""; if(/<img src=x|<svg onload|<script>alert/.test(h)) leaks.push(id); });
ck("no-raw-payload-in-any-container", leaks.length===0, "leaked in: "+leaks.join(","));
const anyEsc=Object.keys(_e).some(id=>/&lt;img src=x/.test(_e[id]._h||"")); ck("payload-escaped-not-dropped", anyEsc);
console.log("XSS RENDER: PASS "+pass+" / FAIL "+fail+"  ("+Object.keys(_e).length+" containers scanned)");
process.exit(fail?1:0);
