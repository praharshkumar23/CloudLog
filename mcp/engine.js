/* Loads the CloudLog engine from index.html into Node with a minimal DOM stub and exposes the pure
   functions the MCP tools need. The browser bundle is the single source of truth: the server never
   re-implements detection logic, so the CI tests that cover index.html cover these tools too. */
const fs = require("fs"), path = require("path");
function stub(){
  function el(){ return { setAttribute(){}, getAttribute(){ return null; }, style:{}, dataset:{}, classList:{ add(){}, remove(){}, toggle(){}, contains(){ return false; } }, innerHTML:"", textContent:"", value:"", querySelector(){ return el(); }, querySelectorAll(){ return { forEach(){}, length:0 }; }, appendChild(){}, addEventListener(){}, getContext(){ return {}; }, closest(){ return null; }, children:[], files:[], options:[] }; }
  global.document = { getElementById: el, querySelector: el, querySelectorAll(){ return { forEach(){}, length:0 }; }, createElement: el, createElementNS: el, addEventListener(){}, body:{ appendChild(){}, style:{} }, readyState:"complete", documentElement:{ outerHTML:"" } };
  global.window = { addEventListener(){}, scrollTo(){} }; global.matchMedia = () => ({ matches:false, addEventListener(){} }); global.requestAnimationFrame = () => 0;
  global.localStorage = { getItem: () => null, setItem(){}, removeItem(){} }; global.fetch = () => Promise.reject(new Error("offline")); global.AbortController = function(){ this.abort = () => {}; this.signal = {}; };
  global.btoa = s => Buffer.from(s, "binary").toString("base64"); global.atob = b => Buffer.from(b, "base64").toString("binary"); global.confirm = () => true; global.alert = () => {};
}
function load(indexPath){
  stub();
  const html = fs.readFileSync(indexPath || path.join(__dirname, "..", "index.html"), "utf8");
  const src = html.match(/<script id="cloudlog-main">([\s\S]*)<\/script>/)[1];
  const g = {};
  new Function(src + ";this.__={parseAnyLog,severityOf,severityExplain,runDetections,correlateChains,decisionCard,coverageMatrix,buildAttackStory,investigationChecklist,blastRadius,parseSigma,setSigma:function(r){SIGMA_RULES=r;},MITRE_RULES,state,extractIocs,fidelityFor,frameworksFor};").call(g);
  return g.__;
}
module.exports = { load };
