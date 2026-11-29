import { colorIndex, graphQuery, queryBody, parseResponse, boundedText, extractGraph, filterGraph, cellText, csv, typedProperties } from './model.mjs';
import { demoResult, atlasResult } from './demo.mjs';
import { GraphCanvas } from './graph.mjs';
import { RECIPES, temporalQuery, compareResults, compareProperties, differenceBody, inspectDifference, tracePath, analyticsOverlay, analyzeReadBatch, focusComponent, capabilityOrigin } from './experience.mjs';

const $=id=>document.getElementById(id);
const paths={graph:'M5 5l14 7L5 19V5Zm-2 0a2 2 0 1 0 4 0 2 2 0 1 0-4 0m14 7a2 2 0 1 0 4 0 2 2 0 1 0-4 0M3 19a2 2 0 1 0 4 0 2 2 0 1 0-4 0',layers:'m12 3 9 5-9 5-9-5 9-5Zm-9 9 9 5 9-5M3 16l9 5 9-5',clock:'M3 12a9 9 0 1 0 18 0 9 9 0 1 0-18 0m9-5v5l3 2',code:'m8 6-6 6 6 6m8-12 6 6-6 6m-3-14-2 16',spark:'m12 3 2.5 6.5L21 12l-6.5 2.5L12 21l-2.5-6.5L3 12l6.5-2.5L12 3Z',shield:'m12 3 8 3v6c0 5-8 9-8 9s-8-4-8-9V6l8-3Zm-4 9 3 3 5-6',sun:'M8 12a4 4 0 1 0 8 0 4 4 0 1 0-8 0M12 1v2m0 18v2M1 12h2m18 0h2M4 4l2 2m12 12 2 2M4 20l2-2M18 6l2-2',moon:'M20 14A8 8 0 0 1 10 4a8 8 0 1 0 10 10Z',help:'M3 12a9 9 0 1 0 18 0 9 9 0 1 0-18 0m6-3a3 3 0 0 1 6 0c0 2-3 2-3 4m0 3h.01',search:'M3 10a7 7 0 1 0 14 0 7 7 0 1 0-14 0m12 5 6 6',chevron:'m7 10 5 5 5-5',download:'M12 3v12m-5-5 5 5 5-5M4 16v5h16v-5',table:'M3 4h18v16H3V4Zm0 5h18M3 14h18M9 4v16',type:'M4 5h16M12 5v15m-4 0h8M4 5v3m16-3v3',panel:'M3 4h18v16H3V4Zm12 0v16',plus:'M12 5v14M5 12h14',minus:'M5 12h14',fit:'M8 3H3v5m13-5h5v5M3 16v5h5m13-5v5h-5M8 8h8v8H8V8Z',play:'m8 4 12 8-12 8V4Z',close:'m6 6 12 12M6 18 18 6',terminal:'m5 6 6 6-6 6m9 0h5',database:'M3 6c0-4 18-4 18 0s-18 4-18 0Zm0 0v12c0 4 18 4 18 0V6M3 12c0 4 18 4 18 0',pin:'m8 3 8 0-1 6 4 5H5l4-5-1-6Zm4 11v8',menu:'M4 6h16M4 12h16M4 18h16',link:'m9 15 6-6M8 16l-1 1a4 4 0 0 1-6-6l4-4a4 4 0 0 1 6 0m2 10a4 4 0 0 0 6 0l4-4a4 4 0 0 0-6-6l-1 1',sliders:'M5 3v18M12 3v18M19 3v18M2 8h6m1 8h6m1-10h6',arrow:'M4 12h16m-6-6 6 6-6 6',node:'M8 12a4 4 0 1 0 8 0 4 4 0 1 0-8 0M12 2v3m0 14v3M2 12h3m14 0h3'};
function icon(name){const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');for(const[k,v]of Object.entries({viewBox:'0 0 24 24',fill:'none',stroke:'currentColor','stroke-width':'1.5','stroke-linecap':'round','stroke-linejoin':'round','aria-hidden':'true'}))svg.setAttribute(k,v);const p=document.createElementNS(svg.namespaceURI,'path');p.setAttribute('d',paths[name]||paths.node);svg.append(p);return svg;}
function el(tag,text='',className=''){const e=document.createElement(tag);e.textContent=text;e.className=className;return e;}
function button(text,fn,className='secondary',glyph){const b=el('button','',className);b.type='button';if(glyph)b.append(icon(glyph));b.append(el('span',text));b.onclick=fn;return b;}
function swatch(label){return el('span','',`swatch swatch-${colorIndex(label)}`);}
for(const e of document.querySelectorAll('[data-icon]'))e.replaceChildren(icon(e.dataset.icon));
let toastTimer;function toast(text){$('toast').textContent=text;$('toast').hidden=false;clearTimeout(toastTimer);toastTimer=setTimeout(()=>$('toast').hidden=true,5500);}
let session=null,connecting=false,sample=true,sampleKind='atlas',sampleCut=104,current=null,baseline=null,comparison=false,analysis=false;
let graph={nodes:[],edges:[],warnings:[]},shown=graph,selection=null,traceStart=null;
let hiddenLabels=new Set(),schema={labels:[],relations:[],properties:[]},history=[],page='explore',view='graph',tablePage=0,tableSort=null,sortAscending=true;
let difference = null, differencePage = 0, differenceTicket = null;
let comparisonResult=null,analysisResult=null,componentFocus='';
let comparedTrace = null;
function analyticsView() {
  if (analysisResult === null) {
    try { analysisResult = analyticsOverlay(baseline.data, current.data); }
    catch { analysisResult = false; }
  }
  return analysisResult;
}
let requestId=0,controller=null,timeout=null,activeRecipe='edges',physicsState='loading';
const shell=document.querySelector('.workspace');
const renderer=new GraphCanvas($('graph'),$('minimap'),{
  onSelect:value=>{selection=value;renderInspector();renderNodes();},onBusy:busy=>{$('layout-stop').disabled=!busy;},onError:toast,
  onTick:stats=>{if(stats.engine==='unavailable'){physicsState='unavailable';$('physics-status').textContent='Physics unavailable';return;}physicsState='wasm';$('physics-status').textContent=stats.paused?'WASM · paused':stats.done?'WASM · settled':`WASM · ${stats.ticks} steps`;}
});
function theme(value){document.documentElement.dataset.theme=value;$('theme-toggle').replaceChildren(icon(value==='dark'?'sun':'moon'));$('theme-toggle').setAttribute('aria-label',`Switch to ${value==='dark'?'light':'dark'} theme`);try{localStorage.setItem('fgdb-studio-theme',value);}catch{}renderer.drawSoon();}
try{if(localStorage.getItem('fgdb-studio-theme')==='light')theme('light');}catch{}
$('theme-toggle').onclick=()=>theme(document.documentElement.dataset.theme==='dark'?'light':'dark');
function openDialog(id){if(!$(id).open)$(id).showModal();}
for(const b of document.querySelectorAll('[data-close]'))b.onclick=()=>$(b.dataset.close).close();
$('help-button').onclick=()=>openDialog('help-dialog');
$('menu-toggle').onclick=()=>shell.classList.toggle('side-open');$('sidebar-close').onclick=()=>shell.classList.remove('side-open');
$('inspector-close').onclick=()=>shell.classList.remove('inspect-open');
$('inspector-toggle').onclick=()=>{if(innerWidth<=1020)shell.classList.toggle('inspect-open');else shell.classList.toggle('no-inspector');requestAnimationFrame(()=>renderer.resize());};
function showPage(next){page=next;for(const name of ['explore','schema','history']){$(name+'-page').hidden=name!==next;$('nav-'+name).classList.toggle('active',name===next);$('nav-'+name).setAttribute('aria-current',name===next?'page':'false');}if(next==='schema')renderSchema();if(next==='history')renderHistory();if(next==='explore')requestAnimationFrame(()=>renderer.resize());shell.classList.remove('side-open');}
for(const name of ['explore','schema','history'])$('nav-'+name).onclick=()=>showPage(name);
$('history-toggle').onclick=()=>showPage('history');
function showView(next){view=next;for(const name of ['graph','table','json']){$('view-'+name).hidden=name!==next;const b=$('tab-'+name);b.classList.toggle('active',name===next);b.setAttribute('aria-selected',String(name===next));b.tabIndex=name===next?0:-1;}if(next==='graph')requestAnimationFrame(()=>renderer.resize());if(next==='table')renderTable();if(next==='json')renderJSON();}
for(const tab of document.querySelectorAll('[data-view]')){tab.onclick=()=>showView(tab.dataset.view);tab.onkeydown=e=>{const names=['graph','table','json'],i=names.indexOf(tab.dataset.view),next=e.key==='ArrowRight'?(i+1)%3:e.key==='ArrowLeft'?(i+2)%3:e.key==='Home'?0:e.key==='End'?2:-1;if(next>=0){e.preventDefault();showView(names[next]);$('tab-'+names[next]).focus();}};}
function highlight(){const text=$('query-editor').value;const tokens=/(\/\/[^\n]*|\/\*[\s\S]*?\*\/|'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|`(?:``|[^`])*`|\$[A-Za-z_][\w]*|\b(?:MATCH|RETURN|WHERE|WITH|CALL|YIELD|AS|LIMIT|ORDER|BY|DESC|ASC|FOR|SYSTEM_TIME|OF|SEQ|AND|OR|NULL|TRUE|FALSE)\b|\b\d+(?:\.\d+)?\b)/gi;const nodes=[];let at=0;for(const match of text.matchAll(tokens)){nodes.push(document.createTextNode(text.slice(at,match.index)));const t=match[0],kind=t.startsWith('//')||t.startsWith('/*')?'comment':/^['"`]/.test(t)?'string':t.startsWith('$')?'param':/^\d/.test(t)?'number':'keyword';nodes.push(el('span',t,'tok-'+kind));at=match.index+t.length;}nodes.push(document.createTextNode(text.slice(at)+'\n'));$('highlight').replaceChildren(...nodes);$('line-numbers').textContent=Array.from({length:text.split('\n').length},(_,i)=>i+1).join('\n');syncScroll();}
function syncScroll(){$('highlight').scrollTop=$('query-editor').scrollTop;$('highlight').scrollLeft=$('query-editor').scrollLeft;$('line-numbers').scrollTop=$('query-editor').scrollTop;}
$('query-editor').oninput=highlight;$('query-editor').onscroll=syncScroll;
$('parameters-toggle').onclick=()=>{const open=$('parameters-panel').hidden;$('parameters-panel').hidden=!open;$('parameters-toggle').setAttribute('aria-expanded',String(open));if(open)$('query-parameters').focus();};
function loadRecipe(recipe){activeRecipe=recipe.id;$('query-editor').value=recipe.query();$('query-parameters').value=recipe.parameters||'{}';highlight();showPage('explore');renderRecipes();toast(recipe.description);}
function renderRecipes(){$('recipe-list').replaceChildren(...RECIPES.map(recipe=>{const glyph={GQL:'graph',Chronicle:'clock',Prism:'spark',Beacon:'search'}[recipe.family],b=button(recipe.title,()=>loadRecipe(recipe),'recipe'+(activeRecipe===recipe.id?' active':''),glyph);b.title=recipe.description;b.append(el('small',recipe.family,'family'));return b;}));}

function updatePrismActions() {
  const available = session && current && shown.nodes.length && !comparison;
  $('prism-analysis').hidden = !available;
  for (const id of ['prism-rank', 'prism-components']) $(id).disabled = !available || Boolean(controller);
}

async function runPrism(recipeId) {
  const source = analysis ? baseline : current;
  if (!session || !source || controller || comparison) return;
  const recipe = RECIPES.find(item => item.id === recipeId);
  const statement = recipe.query();
  const body = '{"statements":[' + queryBody(source.statement, source.parameters) + ',' + queryBody(statement) + ']}';
  const active = session, { ticket, signal } = begin();
  busy(true);
  status('Reading topology and running Prism on one database generation…');
  const started = performance.now();
  try {
    const { data, raw } = await api(`/v1/databases/${encodeURIComponent(active.name)}/query-batch`, active.token, body, signal);
    if (ticket !== requestId || session !== active) return;
    const { topology, metrics, overlay } = analyzeReadBatch(data);
    const elapsed = performance.now() - started;
    const pin = { statement: source.statement, parameters: source.parameters, data: topology, sample: false };
    publish(metrics, raw, statement, '{}', elapsed, false, { pin, overlay });
    history.unshift({ statement, parameters: '{}', seq: metrics.seq, rows: metrics.rows.length, elapsed });
    history = history.slice(0, 30);
    renderHistory();
    showView('graph');
    status(`${overlay.analytics.matched} vertices mapped · snapshot ${metrics.seq} · ${elapsed.toFixed(1)} ms for both reads`);
  } catch (error) {
    if (ticket !== requestId || session !== active) return;
    if ([401, 403, 404].includes(error.status)) clearSession();
    status(error.message, true);
    toast(error.message);
  } finally {
    finish(ticket);
  }
}
$('prism-rank').onclick = () => runPrism('rank');
$('prism-components').onclick = () => runPrism('components');
function status(message,error=false){$('query-status').textContent=message;$('query-status').className=error?'error':'';}
function busy(value){updatePrismActions();$('difference-open').disabled=value||!session;$('run-query').disabled=value;$('cancel-query').hidden=!value;$('run-label').textContent=value?'Running…':session?'Run query':'Connect to run';}
function cancel(notify=true){if(differenceTicket!==null){differenceTicket=null;$('difference-run').disabled=false;$('difference-status').textContent='Historical comparison interrupted.';}requestId++;controller?.abort();controller=null;clearTimeout(timeout);timeout=null;connecting=false;$('connect-submit').disabled=false;busy(false);if(notify){status('Browser request cancelled. Server-side cancellation is not guaranteed.');toast('Cancelled in this browser.');}}
function finish(ticket){if(ticket!==requestId)return;clearTimeout(timeout);timeout=null;controller=null;busy(false);}
function begin(){cancel(false);const ticket=requestId;controller=new AbortController();const signal=controller.signal;timeout=setTimeout(()=>{if(ticket===requestId){cancel(false);status('Browser request timed out after 30 seconds.',true);if($('difference-dialog').open)$('difference-status').textContent='Comparison timed out after 30 seconds.';if($('connect-dialog').open){$('connection-error').hidden=false;$('connection-error').textContent='Connection timed out.';}}},30000);return{ticket,signal};}
function clearCurrent(keepPositions=false){resetTrace();comparisonResult=null;analysisResult=null;componentFocus='';current=null;graph={nodes:[],edges:[],warnings:[]};selection=null;traceStart=null;hiddenLabels=new Set();tableSort=null;tablePage=0;renderer.pathNodes=null;renderer.pathEdges=null;renderer.focus=false;if(keepPositions){renderer.stop();renderer.setVisible(graph);}else renderer.setData(graph,{preserve:false});renderResult();}
function clearSession(keepDraft=false){cancel(false);clearDifferenceDialog();if($('difference-dialog').open)$('difference-dialog').close();session=null;sample=false;baseline=null;comparison=false;analysis=false;history=[];schema={labels:[],relations:[],properties:[]};$('capability-token').value='';if(!keepDraft)$('query-parameters').value='{}';clearCurrent();renderHistory();renderSchema();updateConnection();}
function updateConnection(){const name=sample?(sampleKind==='atlas'?'Research atlas':'Classic sample'):session?.name||'Local workspace';$('workspace-name').textContent=name;$('collection-name').textContent=name;$('canvas-name').textContent=name;$('source-name').textContent=name.toUpperCase();$('collection-note').textContent=sample?'Illustrative knowledge graph':session?'Capability-scoped connection':'Connect a local database';$('connection-label').textContent=session?.name||'Connect database';$('connection-dot').classList.toggle('live',Boolean(session));$('dataset-badge').textContent=sample?'SAMPLE DATA':session?'QUERY RESULT':'NOT CONNECTED';$('footer-status').textContent=sample?'Sample workspace · not connected':session?'Connected · same-origin API':'Not connected';$('disconnect-button').hidden=!session;busy(false);renderChronicle();}
async function api(path,token,body,signal){const response=await fetch(path,{method:body===undefined?'GET':'POST',headers:{Accept:'application/json',Authorization:`Bearer ${token}`,...(body===undefined?{}:{'Content-Type':'application/json'})},body,signal,credentials: 'omit',redirect: 'error',cache:'no-store',referrerPolicy:'no-referrer'});try{const raw=await boundedText(response);let data;try{data=parseResponse(raw);}catch(error){throw new Error(`Cannot read the server response: ${error.message}`);}if(!response.ok||data?.error)throw new Error(`${data?.error?.code||response.status}: ${data?.error?.message||'Request refused'}`);return{data,raw};}catch(error){error.status=response.status;throw error;}}
function showConnection(){$('connection-origin').textContent=location.origin;$('connection-error').hidden=true;if(session)$('database-name').value=session.name;openDialog('connect-dialog');}
$('connect-button').onclick=showConnection;
function closeConnect(){$('capability-token').value='';if(connecting)cancel(false);}
$('connect-dialog').addEventListener('cancel',closeConnect);$('connect-dialog').addEventListener('close',closeConnect);
$('connect-form').onsubmit=async event=>{event.preventDefault();const name=$('database-name').value.trim(),token=$('capability-token').value.trim();$('connection-error').hidden=true;
  if(!capabilityOrigin(location.origin)){$('connection-error').textContent='Use HTTPS or a loopback address before sending a capability. An SSH tunnel can expose a remote server on localhost.';$('connection-error').hidden=false;return;}
  if(!/^[A-Za-z0-9_.-]{1,128}$/.test(name)||!token||token.length>65536||token.length%2||!/^[0-9a-f]+$/i.test(token)){$('connection-error').textContent='Use a served database name and an even-length hex capability.';$('connection-error').hidden=false;return;}
  try{queryBody($('query-editor').value,$('query-parameters').value);}catch(error){$('connection-error').textContent=error.message;$('connection-error').hidden=false;return;}
  clearSession(true);const{ticket,signal}=begin();connecting=true;$('connect-submit').disabled=true;$('capability-token').value='';
  try{const{data}=await api(`/v1/databases/${encodeURIComponent(name)}/schema`,token,undefined,signal);if(ticket!==requestId)return;
    if(data?.v!==1||!['labels','relations','properties'].every(key=>Array.isArray(data[key])&&data[key].length<=4096&&data[key].every(v=>typeof v==='string'&&v.length<=4096)))throw new Error('Invalid or oversized schema response.');
    schema=data;session={name,token};sample=false;connecting=false;finish(ticket);$('connect-submit').disabled=false;$('connect-dialog').close();updateConnection();renderSchema();await execute();
  }catch(error){if(ticket!==requestId)return;connecting=false;finish(ticket);$('connect-submit').disabled=false;$('connection-error').textContent=error.message;$('connection-error').hidden=false;}
};
async function execute(){if(!session){showConnection();return;}const statement=$('query-editor').value,parameters=$('query-parameters').value;let body;try{body=queryBody(statement,parameters);}catch(error){status(error.message,true);return;}
  const active=session,{ticket,signal}=begin();clearCurrent(true);busy(true);status('Executing an authorized read…');const started=performance.now();
  try{const response=await api(`/v1/databases/${encodeURIComponent(active.name)}/query`,active.token,body,signal);if(ticket!==requestId||session!==active)return;
    publish(response.data,response.raw,statement,parameters,performance.now()-started,false);
    history.unshift({statement,parameters,seq:current.data.seq,rows:current.data.rows.length,elapsed:current.elapsed});history=history.slice(0,30);renderHistory();
    status(`${current.data.rows.length} rows · snapshot ${current.data.seq} · ${current.elapsed.toFixed(1)} ms round trip`);
  }catch(error){if(ticket!==requestId)return;if([401,403,404].includes(error.status))clearSession();else clearCurrent();status(error.message,true);toast(error.message);}finally{finish(ticket);}
}
$('run-query').onclick=execute;$('cancel-query').onclick=()=>cancel();$('disconnect-button').onclick=()=>{clearSession();status('Disconnected. Tab-local results and baseline cleared.');};
function publish(data,raw,statement,parameters,elapsed,isSample,pair=null){const mapped=extractGraph(data);comparisonResult=null;analysisResult=pair?.overlay??null;componentFocus='';current={data,raw,statement,parameters,elapsed,sample:isSample};graph=mapped;sample=isSample;analysis=Boolean(pair);if(pair){baseline=pair.pin;comparison=false;}selection=null;traceStart=null;hiddenLabels=new Set();tablePage=0;tableSort=null;sortAscending=true;$('node-search').value='';$('table-filter').value='';renderer.pathNodes=null;renderer.pathEdges=null;renderer.focus=false;refreshGraph(true);renderResult();}
function loadSample(kind='classic',cut=104,retain=false){if(!retain)clearSession();else cancel(false);sampleKind=kind;sampleCut=cut;sample=true;const data=kind==='atlas'?atlasResult(cut):demoResult();const query=graphQuery();$('query-editor').value=query;$('query-parameters').value='{}';highlight();publish(data,JSON.stringify(data,null,2),query,'{}',null,true);updateConnection();showPage('explore');status('Illustrative sample · connect to execute the editor');}
$('load-sample').onclick=()=>loadSample();$('load-atlas').onclick=()=>loadSample('atlas');
function refreshGraph(restart=false){if(restart)resetTrace();shown=analysis&&baseline&&current?focusComponent(analyticsView(),componentFocus):comparison&&baseline&&current?(comparisonResult??=compareResults(baseline.data,current.data)):graph;updatePrismActions();const filtered=filterGraph(shown,hiddenLabels,$('node-search').value);if(restart)renderer.setData(shown,{preserve:true});renderer.setVisible(filtered);$('metric-nodes').textContent=current?String(filtered.nodes.length):'—';$('metric-edges').textContent=current?String(filtered.edges.length):'—';$('graph-empty').hidden=filtered.nodes.length!==0;renderLabels();renderNodes();renderInspector();renderComparison();const warnings=[...new Set(shown.warnings||[])];$('graph-notice').hidden=!warnings.length;$('graph-notice').textContent=warnings.join(' ');}
function renderResult(){$('export-button').disabled=!current;$('pin-baseline').disabled=!current;$('snapshot-status').textContent=current?`snapshot ${current.data.seq??'not supplied'}`:'No result';$('canvas-sequence').textContent=current?`SEQ ${current.data.seq??'—'}`:'NO RESULT';refreshGraph();renderChronicle();if(view==='table')renderTable();if(view==='json')renderJSON();}
function renderLabels(){const counts=new Map();for(const n of shown.nodes)counts.set(n.group,(counts.get(n.group)||0)+1);$('label-count').textContent=String(counts.size);$('label-filters').replaceChildren(...[...counts].sort((a,b)=>b[1]-a[1]).map(([label,count])=>{const b=button('',()=>{hiddenLabels.has(label)?hiddenLabels.delete(label):hiddenLabels.add(label);resetTrace();refreshGraph();},'label-button'+(hiddenLabels.has(label)?' off':''));b.setAttribute('aria-pressed',String(!hiddenLabels.has(label)));b.replaceChildren();const name=el('span');name.append(swatch(label),document.createTextNode(label));b.append(name,el('code',String(count)));return b;}));}
function renderNodes(){const visible=filterGraph(shown,hiddenLabels,$('node-search').value),nodes=visible.nodes.filter(n=>visible.matches.has(n.id)).sort((a,b)=>b.degree-a.degree||a.title.localeCompare(b.title));$('node-list-count').textContent=String(nodes.length);$('node-list').replaceChildren(...nodes.slice(0,150).map(n=>{const b=button('',()=>renderer.select({kind:'node',id:n.id},true),'node-option'+(selection?.kind==='node'&&selection.id===n.id?' selected':''));b.replaceChildren(swatch(n.group),el('span',n.title),el('small',String(n.degree)));b.title=`${n.title} · ${n.id}`;return b;}));if(nodes.length>150)$('node-list').append(el('p','Showing the first 150 matches. Refine your search.','muted'));}
$('node-search').oninput=()=>refreshGraph();
function renderPropertyComparison(root, kind, id) {
  const changes = compareProperties(baseline.data, current.data, kind, id);
  if (!changes.length) return;
  root.append(el('div', 'CHANGED RETURNED PROPERTIES', 'section-heading'));
  for (const change of changes.slice(0, 60)) {
    const row = el('div', '', 'property');
    row.append(el('strong', change.name));
    for (const [label, evidence] of [['A', change.before], ['B', change.after]]) {
      if (evidence.unprojected) row.append(el('code', label + ' · No map returned'));
      if (evidence.absent) row.append(el('code', label + ' · Key absent'));
      for (const cell of evidence.values.slice(0, 4)) {
        const text = cell.type === 'list' || cell.type === 'map' ? JSON.stringify(cell.value) : cellText(cell);
        row.append(el('code', label + ' · ' + cell.type + ' · ' + (text.length > 1200 ? text.slice(0, 1200) + '…' : text)));
      }
      if (evidence.values.length > 4) row.append(el('small', label + ' · ' + evidence.values.length + ' distinct values'));
    }
    root.append(row);
  }
  if (changes.length > 60) root.append(el('p', 'Showing 60 of ' + changes.length + ' changed properties.', 'muted'));
}
function highlightTrace(path) {
  renderer.pathNodes = path ? new Set(path.nodes) : null;
  renderer.pathEdges = path ? new Set(path.edges) : null;
  renderer.drawSoon();
}

function resetTrace() {
  traceStart = null;
  comparedTrace = null;
  highlightTrace(null);
}

function traceTo(end) {
  if (!traceStart || traceStart === end) {
    resetTrace();
    traceStart = end;
    toast('Select another vertex, then choose Trace here.');
  } else if (comparison) {
    const paths = comparisonResult.trace(traceStart, end, renderer.graph);
    const active = paths.after?.drawable ? 'after' : paths.before?.drawable ? 'before' : null;
    comparedTrace = { end, paths, active };
    renderer.focus = false;
    highlightTrace(paths[active]);
  } else {
    const path = tracePath(renderer.graph, traceStart, end);
    renderer.focus = false;
    highlightTrace(path);
    toast(path ? `${path.edges.length} hops in the visible topology.` : 'No path found in the visible topology.');
  }
  renderInspector();
}

function renderComparedTrace(root) {
  root.append(el('div', `TRACE FROM VERTEX ${traceStart}`, 'section-heading'));
  for (const [key, label, result] of [['before', 'A', baseline], ['after', 'B', current]]) {
    const path = comparedTrace.paths[key];
    const row = el('div', '', 'property');
    row.append(el('strong', `${label} · snapshot ${result.data.seq ?? 'unspecified'}`));
    if (!path) {
      row.append(el('span', 'No path in the returned topology.'));
    } else {
      const details = el('details');
      details.append(el('summary', `${path.edges.length} ${path.edges.length === 1 ? 'hop' : 'hops'} · route`));
      for (let i = 0; i < Math.min(path.edges.length, 30); i++) {
        details.append(el('code', `${path.nodes[i]} → ${path.nodes[i + 1]} · edge ${path.edges[i]}`));
      }
      if (path.edges.length > 30) details.append(el('small', `Showing the first 30 of ${path.edges.length} hops.`));
      row.append(details);
      if (path.drawable) {
        const active = comparedTrace.active === key;
        const action = button(active ? `Showing ${label}` : `Highlight ${label}`, () => {
          comparedTrace.active = key;
          highlightTrace(path);
          renderInspector();
        });
        action.setAttribute('aria-pressed', String(active));
        row.append(action);
      } else {
        row.append(el('small', 'This canvas does not show the complete route with its returned endpoints and directions.'));
      }
    }
    root.append(row);
  }
}

function renderInspector(){const root=$('inspector');root.replaceChildren();const item=selection&&(selection.kind==='node'?shown.nodes:shown.edges).find(v=>v.id===selection.id);
  if(!item){const wrap=el('div','','inspector-placeholder'),orb=el('div','','orb');orb.append(icon('graph'));wrap.append(orb,el('h2','Follow your curiosity.'),el('p','Select a node to inspect its identity, trace connections, and discover the evidence behind it.'));const hint=el('div','','inspector-hint');hint.append(el('strong','A graph, not a screenshot.'),el('p','Drag a node and watch its neighbors respond. Pin a baseline to see how returned snapshots differ.'));wrap.append(hint);root.append(wrap);return;}
  const kind=selection.kind;const kicker=el('div','','element-kicker');kicker.append(swatch(kind==='node'?item.group:item.label),document.createTextNode(kind==='node'?item.group:item.label||'Relationship'));root.append(kicker,el('h2',kind==='node'?item.title:item.label||'Relationship','element-title'));
  const identity=el('div','','identity');identity.append(el('small',kind==='node'?'VERTEX / U128':'RELATIONSHIP / U128'),el('code',item.id));root.append(identity);
  if(item.change)root.append(el('p',{added:'Only in current result',removed:'Only in baseline result',changed:'Returned values changed'}[item.change],'diff-'+item.change));
  if(kind==='node'){const actions=el('div','','inspector-actions');actions.append(button(renderer.pinned.has(item.id)?'Unpin':'Pin node',()=>renderer.togglePin(item.id),'secondary','pin'),button('Spotlight',()=>{renderer.focus=!renderer.focus;renderer.drawSoon();},'secondary','node'));
    actions.append(button('Center hop rings', () => {
      $('layout-mode').value = 'radial';
      renderer.arrange('radial');
    }, 'secondary', 'graph'));
    actions.append(button(traceStart && traceStart !== item.id ? 'Trace here' : 'Start trace', () => traceTo(item.id), 'secondary', 'link'));
    if (traceStart) actions.append(button('Clear trace', () => { resetTrace(); renderInspector(); }));
    root.append(actions);
    if (comparedTrace && comparedTrace.end === item.id) renderComparedTrace(root);
    else if (traceStart) root.append(el('p', `Trace origin · vertex ${traceStart}`, 'trace-note'));
  }
  if (item.component !== undefined) {
    const membership = el('div', '', 'property');
    membership.append(el('span', 'Component representative'), el('code', item.component?.id ?? 'No returned assignment'));
    root.append(membership);
  }
  if(item.analysis){const value=el('div','','property'),heading=el('div');heading.append(el('span',item.analysis.field),el('span','float · native result','badge'));value.append(heading,el('code',item.analysis.text));root.append(value);}
  if (comparison && item.change === 'changed') renderPropertyComparison(root, kind, item.id);
  const data=item.change==='removed'||analysis?baseline?.data:current?.data,properties=typedProperties(data,item.id,kind);root.append(el('div','RETURNED PROPERTIES','section-heading'));
  if(!Object.keys(properties).length)root.append(el('p','No property map was returned. Use an exploration lens to include properties.','muted'));
  for(const[key,value]of Object.entries(properties).slice(0,60)){const row=el('div','','property'),heading=el('div');heading.append(el('span',key),el('span',value.type,'badge'));const text=cellText(value);row.append(heading,el('code',text.length>1200?text.slice(0,1200)+'…':text));root.append(row);}
  if(Object.keys(properties).length>60)root.append(el('p','60 properties shown. The JSON retains the complete result.','muted'));
  if(kind==='node'){const edges=shown.edges.filter(e=>e.source===item.id||e.target===item.id);root.append(el('div',`${edges.length} RETURNED CONNECTIONS`,'section-heading'));for(const edge of edges.slice(0,12)){const other=shown.nodes.find(n=>n.id===(edge.source===item.id?edge.target:edge.source));const b=button(`${edge.label||'Relationship'} · ${other?.title||''}`,()=>renderer.select({kind:'edge',id:edge.id}),'relation-option','arrow');root.append(b);}}else{root.append(el('p',`${item.source} → ${item.target}`,'identity'));}
}

function clearDifferenceOutput() {
  difference = null;
  differencePage = 0;
  $('difference-status').textContent = '';
  $('difference-page').textContent = '';
  $('difference-table').replaceChildren();
  $('difference-navigation').hidden = true;
  $('difference-download').hidden = true;
}

function clearDifferenceDialog() {
  clearDifferenceOutput();
  $('difference-statement').textContent = '';
  $('difference-before').value = '';
  $('difference-after').value = '';
}

function renderDifferencePage() {
  const { columns, changes } = difference.data;
  const size = 25, pages = Math.ceil(changes.length / size);
  const table = $('difference-table');
  table.replaceChildren();
  if (pages === 0) return;
  const header = table.createTHead().insertRow();
  for (const label of ['Net occurrences', ...columns]) {
    const th = el('th', label);
    th.scope = 'col';
    header.append(th);
  }
  const body = table.createTBody();
  for (const { weight, row } of changes.slice(differencePage * size, (differencePage + 1) * size)) {
    const tr = body.insertRow(), removed = weight.startsWith('-');
    const count = tr.insertCell();
    count.className = removed ? 'diff-removed' : 'diff-added';
    count.textContent = removed ? weight : '+' + weight;
    for (const value of row) {
      const td = tr.insertCell();
      td.textContent = cellText(value);
      td.title = value.type + ' · ' + td.textContent;
    }
  }
  $('difference-navigation').hidden = pages < 2;
  $('difference-prev').disabled = differencePage === 0;
  $('difference-next').disabled = differencePage + 1 >= pages;
  $('difference-page').textContent = `Page ${differencePage + 1} of ${pages}`;
}

$('difference-open').onclick = () => {
  if (!session || controller) return;
  clearDifferenceDialog();
  $('difference-before').value = baseline?.data.seq ?? '';
  $('difference-after').value = current?.data.seq ?? '';
  $('difference-statement').textContent = $('query-editor').value;
  openDialog('difference-dialog');
};
$('difference-dialog').addEventListener('close', () => {
  if ($('difference-dialog').open) return;
  if (differenceTicket !== null && differenceTicket === requestId) cancel(false);
  clearDifferenceDialog();
});
$('difference-prev').onclick = () => { differencePage--; renderDifferencePage(); };
$('difference-next').onclick = () => { differencePage++; renderDifferencePage(); };
$('difference-download').onclick = () => {
  if (difference) download(new Blob([difference.raw], { type: 'application/json' }), 'frankengraph-difference.json');
};
$('difference-form').onsubmit = async event => {
  event.preventDefault();
  if (!session || differenceTicket !== null) return;
  const before = $('difference-before').value.trim(), after = $('difference-after').value.trim();
  clearDifferenceOutput();
  let body;
  try { body = differenceBody($('difference-statement').textContent, $('query-parameters').value, before, after); }
  catch (error) { $('difference-status').textContent = error.message; return; }
  const active = session, { ticket, signal } = begin();
  differenceTicket = ticket;
  busy(true);
  $('difference-run').disabled = true;
  $('difference-status').textContent = 'Comparing query rows at both revisions…';
  try {
    const response = await api(`/v1/databases/${encodeURIComponent(active.name)}/query-diff`, active.token, body, signal);
    if (ticket !== requestId || session !== active || !$('difference-dialog').open) return;
    const { added, removed } = inspectDifference(response.data, before, after);
    difference = response;
    renderDifferencePage();
    $('difference-status').textContent = `Seq ${before} → ${after} · ${response.data.changed_rows} changed tuples · ${added} added occurrences · ${removed} removed occurrences`;
    $('difference-download').hidden = false;
  } catch (error) {
    if (ticket !== requestId) return;
    if ([401, 403, 404].includes(error.status)) {
      clearSession();
      status(error.message, true);
    } else {
      clearDifferenceOutput();
      $('difference-status').textContent = error.message;
    }
  } finally {
    if (ticket === requestId) {
      differenceTicket = null;
      $('difference-run').disabled = false;
      finish(ticket);
    }
  }
};

function renderChronicle(){const illustrative=sample&&sampleKind==='atlas';$('sample-timeline').hidden=!sample;$('live-timeline').hidden=sample;$('timeline-note').textContent=sample?'Illustrative sample snapshots':'Native exact-sequence lens';$('sample-timeline').replaceChildren(...(illustrative?[101,102,103,104]:[0]).map(seq=>{const b=button(String(seq),()=>{if(illustrative)loadSample('atlas',seq,true);},seq===(illustrative?sampleCut:0)?'active':'');b.setAttribute('aria-label',`Sample snapshot ${seq}`);b.setAttribute('aria-pressed',String(seq===sampleCut));return b;}));$('compare-toggle').disabled=!baseline||!current;$('compare-toggle').classList.toggle('active',comparison);$('compare-toggle').setAttribute('aria-pressed',String(comparison));$('clear-baseline').hidden=!baseline;$('baseline-status').textContent=baseline?`Baseline A · seq ${baseline.data.seq}`:'No baseline retained';$('pin-baseline').disabled=!current;const eligible=Boolean(baseline&&current&&baseline!==current&&analyticsView());$('analysis-toggle').disabled=!eligible;$('analysis-toggle').classList.toggle('active',analysis);$('analysis-toggle').setAttribute('aria-pressed',String(analysis));}
$('snapshot-load').onclick=()=>{try{$('query-editor').value=temporalQuery($('snapshot-input').value);$('query-parameters').value='{}';highlight();toast('Temporal lens loaded. Run query to execute the native snapshot read.');}catch(error){toast(error.message);}};
$('pin-baseline').onclick=()=>{if(!current)return;baseline=current;comparisonResult=null;analysisResult=null;componentFocus='';comparison=false;analysis=false;renderChronicle();refreshGraph(true);toast(`Baseline pinned at sequence ${current.data.seq}. Only this tab retains it.`);};
$('compare-toggle').onclick=()=>{if(!baseline||!current)return;comparison=!comparison;analysis=false;selection=null;refreshGraph(true);renderChronicle();};
$('clear-baseline').onclick=()=>{baseline=null;comparisonResult=null;analysisResult=null;componentFocus='';comparison=false;analysis=false;refreshGraph(true);renderChronicle();};
$('analysis-toggle').onclick=()=>{if(!baseline||!current)return;try{if(!analyticsView())throw new Error('Pin topology and return scores or component assignments at the same snapshot.');componentFocus='';analysis=!analysis;comparison=false;selection=null;refreshGraph(true);renderChronicle();}catch(error){toast(error.message);}};
function componentChooser(groups) {
  const select = el('select');
  select.id = 'component-focus';
  select.setAttribute('aria-label', 'Focus component');
  select.add(new Option('All pinned vertices', ''));
  for (const group of groups) select.add(new Option(`${group.id} · ${group.count} mapped`, group.id));
  select.value = componentFocus;
  select.onchange = () => {
    componentFocus = select.value;
    selection = null;
    resetTrace();
    renderer.select(null);
    refreshGraph();
    $('component-focus').focus();
  };
  return select;
}
function renderComparison(){const bar=$('comparison-banner');if(analysis&&shown.analytics){bar.hidden=false;bar.replaceChildren(el('strong',`PRISM / ${shown.analytics.field.toUpperCase()}`),el('span',`${shown.analytics.matched} mapped vertices · same snapshot ${current.data.seq}`),...(shown.analytics.groups ? [el('span', `Mapped components: ${shown.analytics.groups.length} · color shows assignment`),componentChooser(shown.analytics.groups)] : [el('span','Size encodes the returned score. Topology comes from the pinned sample.')]));return;}bar.hidden=!comparison||!baseline||!current;if(bar.hidden)return;bar.replaceChildren(el('strong',`A ${baseline.data.seq} → B ${current.data.seq}`));for(const[k,label]of [['added','Only B'],['removed','Only A'],['changed','Changed']])bar.append(el('span',`${label}: ${shown.counts.nodes[k]} nodes / ${shown.counts.edges[k]} edges`,'diff-'+k));bar.append(el('span','Returned samples only; absence ≠ deletion.'));if(baseline.statement!==current.statement||baseline.parameters!==current.parameters)bar.append(el('span','Query inputs differ.'));}
$('physics-toggle').onclick=()=>{const open=$('physics-panel').hidden;$('physics-panel').hidden=!open;$('physics-toggle').setAttribute('aria-expanded',String(open));};
$('layout-mode').onchange=()=>renderer.arrange($('layout-mode').value);
$('layout-stop').onclick=()=>{if(physicsState==='wasm')renderer.pause();};$('layout-reheat').onclick=()=>{if(physicsState==='wasm')renderer.reheat();else renderer.arrange();};$('unpin-all').onclick=()=>renderer.unpin();
for(const[k,name,scale]of [['charge','charge',1],['distance','distance',1],['gravity','gravity',1000]])$('physics-'+k).oninput=()=>{$(k+'-value').textContent=$('physics-'+k).value;if(physicsState==='wasm')renderer.configure({[name]:Number($('physics-'+k).value)/scale});else toast('Wait for the WebAssembly engine before changing forces.');};
$('zoom-in').onclick=()=>renderer.zoom(1.25);$('zoom-out').onclick=()=>renderer.zoom(.8);$('fit-graph').onclick=()=>renderer.fit();$('toggle-labels').onclick=()=>{renderer.labels=!renderer.labels;$('toggle-labels').classList.toggle('active',renderer.labels);$('toggle-labels').setAttribute('aria-pressed',String(renderer.labels));renderer.drawSoon();};
function renderTable(){const table=$('result-table');table.replaceChildren();if(!current){$('table-count').textContent='No result';$('table-page').textContent='';return;}const data=current.data,term=$('table-filter').value.toLowerCase();let rows=data.rows.map((row,i)=>({row,i})).filter(({row})=>!term||row.some(c=>cellText(c).toLowerCase().includes(term)));
  if(tableSort!==null&&tableSort<data.columns.length)rows.sort((a,b)=>{const x=a.row[tableSort],y=b.row[tableSort];let cmp;if(['int','wideint','count'].includes(x.type)&&['int','wideint','count'].includes(y.type)&&/^-?\d+$/.test(x.value)&&/^-?\d+$/.test(y.value)){const l=BigInt(x.value),r=BigInt(y.value);cmp=l<r?-1:l>r?1:0;}else cmp=cellText(x).localeCompare(cellText(y));return cmp*(sortAscending?1:-1)||a.i-b.i;});
  const pages=Math.max(1,Math.ceil(rows.length/50));tablePage=Math.min(tablePage,pages-1);const head=el('thead'),tr=el('tr');data.columns.forEach((name,i)=>{const th=el('th');th.append(button(name+(tableSort===i?(sortAscending?' ↑':' ↓'):''),()=>{if(tableSort===i)sortAscending=!sortAscending;else{tableSort=i;sortAscending=true;}renderTable();},''));tr.append(th);});head.append(tr);const body=el('tbody');for(const{row}of rows.slice(tablePage*50,tablePage*50+50)){const tr=el('tr');for(const value of row){const td=el('td'),text=cellText(value);td.append(el('span',value.type,'cell-type'),document.createTextNode(text.length>500?text.slice(0,500)+'…':text));td.title=text.slice(0,2000);tr.append(td);}body.append(tr);}table.append(head,body);$('table-count').textContent=`${rows.length} rows`;$('table-page').textContent=`Page ${tablePage+1} of ${pages}`;$('table-prev').disabled=tablePage===0;$('table-next').disabled=tablePage===pages-1;}
$('table-filter').oninput=()=>{tablePage=0;renderTable();};$('table-prev').onclick=()=>{tablePage--;renderTable();};$('table-next').onclick=()=>{tablePage++;renderTable();};
function renderJSON(){$('json-result').textContent=current?(current.raw.length>200000?current.raw.slice(0,200000)+'\n… Preview capped; export preserves the full response.':current.raw):'No result.';}
async function copy(text){try{await navigator.clipboard.writeText(text);toast('Copied.');}catch{toast('Clipboard unavailable. Use Export instead.');}}
$('copy-json').onclick=()=>{if(current)copy(current.raw);};
function download(blob,name){if(!blob)return;const url=URL.createObjectURL(blob),a=document.createElement('a');a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),10000);}
$('export-options').replaceChildren(button('Original JSON',()=>{if(current)download(new Blob([current.raw],{type:'application/json'}),'frankengraph-result.json');},'','code'),button('Table as CSV',()=>{if(current)download(new Blob([csv(current.data)],{type:'text/csv'}),'frankengraph-result.csv');},'','table'),button('Canvas as PNG',async()=>download(await renderer.image(),'frankengraph-canvas.png'),'','graph'));
$('export-button').onclick=()=>{if(current)openDialog('export-dialog');};
function renderSchema(){$('schema-note').textContent=sample?'Illustrative sample schema. Connect to inspect capability-visible bindings.':session?'These are capability-visible bindings, not database population counts.':'Connect to inspect your permitted schema.';const root=$('schema-content');root.replaceChildren();for(const[key,title]of [['labels','Labels'],['relations','Relationship types'],['properties','Properties']]){const section=el('section','','schema-group');section.append(el('h3',title));const pills=el('div','','schema-pills');for(const name of schema[key])pills.append(button(name,()=>{if(key==='labels'){$('query-editor').value=graphQuery({label:name});$('query-parameters').value='{}';highlight();showPage('explore');toast('Scoped label lens loaded; run it explicitly.');}else copy(name);},''));section.append(pills);root.append(section);}}
function renderHistory(){$('history-count').textContent=String(history.length);$('history-content').replaceChildren(...history.map(entry=>{const b=button('',()=>{$('query-editor').value=entry.statement;$('query-parameters').value=entry.parameters;highlight();showPage('explore');},'history-entry');b.replaceChildren(el('small',`${entry.rows} rows · snapshot ${entry.seq} · ${entry.elapsed.toFixed(1)} ms round trip`),el('code',entry.statement));return b;}));if(!history.length)$('history-content').append(el('p','Your successful reads will appear here. Nothing is stored on disk.'));}
const commands=[...RECIPES.map(r=>({name:r.title,detail:r.family,run:()=>loadRecipe(r)})),{name:'Fit graph',detail:'F',run:()=>renderer.fit()},{name:'Reheat WebAssembly physics',detail:'Layout',run:()=>$('layout-reheat').click()},{name:'Pin current result as baseline',detail:'Chronicle',run:()=>$('pin-baseline').click()},{name:'Compare to baseline',detail:'Chronicle',run:()=>$('compare-toggle').click()},{name:'Connect database',detail:'Warden',run:showConnection},{name:'Toggle color theme',detail:'Appearance',run:()=>$('theme-toggle').click()}];
function renderCommands(){const term=$('command-search').value.toLowerCase();$('command-list').replaceChildren(...commands.filter(c=>(c.name+' '+c.detail).toLowerCase().includes(term)).map(c=>{const b=button(c.name,()=>{$('command-dialog').close();c.run();},'command-option');b.append(el('small',c.detail));return b;}));}
$('command-list').onkeydown=e=>{const buttons=[...$('command-list').querySelectorAll('button')],at=buttons.indexOf(document.activeElement);const next=e.key==='ArrowDown'?(at+1)%buttons.length:e.key==='ArrowUp'?(at+buttons.length-1)%buttons.length:e.key==='Home'?0:e.key==='End'?buttons.length-1:-1;if(next>=0&&buttons.length){e.preventDefault();buttons[next].focus();}};
function palette(){$('command-search').value='';renderCommands();openDialog('command-dialog');$('command-search').focus();}
$('command-button').onclick=palette;$('command-search').oninput=renderCommands;$('command-search').onkeydown=e=>{if(e.key==='ArrowDown'){e.preventDefault();$('command-list').querySelector('button')?.focus();}if(e.key==='Enter')$('command-list').querySelector('button')?.click();};
document.addEventListener('keydown',e=>{const typing=['INPUT','TEXTAREA','SELECT'].includes(document.activeElement?.tagName);if((e.metaKey||e.ctrlKey)&&e.key==='Enter'&&!document.querySelector('dialog[open]')){e.preventDefault();execute();}if((e.metaKey||e.ctrlKey)&&e.key.toLowerCase()==='k'){e.preventDefault();palette();}if(!typing&&!document.querySelector('dialog[open]')){if(e.key==='/'){e.preventDefault();if(innerWidth<=1020)shell.classList.add('inspect-open');$('node-search').focus();}if(e.key.toLowerCase()==='f')renderer.fit();if(e.key.toLowerCase()==='p'&&e.target!==$('graph')&&selection?.kind==='node')renderer.togglePin(selection.id);if(e.key==='Escape'){renderer.select(null);shell.classList.remove('side-open','inspect-open');$('physics-panel').hidden=true;}}});
window.addEventListener('pagehide',()=>{clearSession();$('query-editor').value='';highlight();renderer.stop();});
renderRecipes();loadSample('atlas');
