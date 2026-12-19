const $ = (id) => typeof document !== "undefined" ? document.getElementById(id) : null;
const state = { data:null, area:null, cities:new Map(), mapped:[], view:"browse", pending:null, savedFilters:null, previousAttribute:"", browseFilters:null, dealFilters:null, limit:60, sources:[], sizes:[], sizeBuckets:[], sizeGroup:null, sessionPassword:null, checking:false, lastCheck:0, refreshEpoch:0 };

async function unpack(bytes) {
  if (!("DecompressionStream" in window)) throw new Error("Unsupported browser");
  const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream("gzip"));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

async function openData(password) {
  const raw = new Uint8Array(await fetch("r.dat", {cache:"no-store"}).then(async r => {
    if (!r.ok) throw new Error("Data unavailable");
    return r.arrayBuffer();
  }));
  if (raw.length < 34 || raw[0] !== 2) throw new Error("Unsupported format");
  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const rounds = view.getUint32(1, false);
  const salt = raw.slice(5, 21);
  const iv = raw.slice(21, 33);
  const sealed = raw.slice(33);
  const base = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveKey"]
  );
  const key = await crypto.subtle.deriveKey(
    {name:"PBKDF2", salt, iterations:rounds, hash:"SHA-256"},
    base, {name:"AES-GCM", length:256}, false, ["decrypt"]
  );
  const packed = await crypto.subtle.decrypt(
    {name:"AES-GCM", iv, additionalData:new TextEncoder().encode("r2")},
    key, sealed
  );
  const plain = await unpack(packed);
  return JSON.parse(new TextDecoder().decode(plain));
}

function money(v){ return v == null ? "" : `$${Number(v).toFixed(2)}`; }
function pct(v){ return v == null ? "" : `${Number(v).toFixed(2).replace(/\.00$/,"").replace(/(\.\d)0$/,"$1")}%`; }
function esc(s=""){ return String(s).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c])); }
function metricNumber(v){ const m=String(v||"").match(/\d+(?:\.\d+)?/); return m ? Number(m[0]) : null; }
function metricValue(v,unit="%"){
  const m=String(v||"").match(/^\s*(\d+(?:\.\d+)?)(?:\s*-\s*(\d+(?:\.\d+)?))?\s*(%|mg)\s*$/i);
  if(!m || m[3].toLowerCase()!==unit || Number(m[2]||m[1])<Number(m[1])) return null;
  if(unit==="%" && Number(m[2]||m[1])>100) return null;
  return Number(m[1]);
}
function safeUrl(value){
  try { const u=new URL(value); return ["https:","http:"].includes(u.protocol) ? u.href : ""; }
  catch { return ""; }
}
function sourceLink(url,label="Open source"){
  const href=safeUrl(url);
  return href ? `<a class="source" href="${esc(href)}" target="_blank" rel="noopener noreferrer">${esc(label)} <span aria-hidden="true">↗</span></a>` : "";
}
function blankFilters(){return {search:"",source:[],group:"",size:[],attribute:"",sort:"name"};}
function entryMemory(key){try{return localStorage.getItem(key);}catch{return null;}}
function sizeLabel(v){ const n=Number(v); return `${n.toFixed(3).replace(/0+$/,"").replace(/\.$/,"")}g`; }

function sizeBucketsFor(items,group){
  const counts=new Map();
  for(const p of items){
    if(group && p.c!==group) continue;
    const weight=Number(p.w);
    if(Number.isFinite(weight) && weight>0) counts.set(weight,(counts.get(weight)||0)+1);
  }
  const ranked=[...counts].sort((a,b)=>b[1]-a[1] || a[0]-b[0]);
  const buckets=ranked.slice(0,10).map(([weight])=>weight);
  // Keep an upper endpoint so uncommon large packages never round down or vanish.
  const largest=ranked.reduce((max,[weight])=>Math.max(max,weight),0);
  if(buckets.length && !buckets.includes(largest)) buckets[buckets.length-1]=largest;
  return buckets.sort((a,b)=>a-b);
}
function sizeBucket(value,buckets){
  const weight=Number(value);
  if(!Number.isFinite(weight) || weight<=0) return null;
  return buckets.find(bound=>weight<=bound+1e-9)??null;
}
function sizeSelection(value,buckets){
  return [...new Set((Array.isArray(value)?value:value?[value]:[]).map(Number))].filter(v=>buckets.includes(v));
}
function setSizes(value){
  state.sizes=sizeSelection(value,state.sizeBuckets);
  $("size-filter").textContent=!state.sizes.length?"Any Size":state.sizes.length===1?`~${sizeLabel(state.sizes[0])}`:`${state.sizes.length} sizes selected`;
  $("size-options").querySelectorAll("input").forEach(input=>{input.checked=input.dataset.size?state.sizes.includes(Number(input.dataset.size)):!state.sizes.length;});
}
function updateSizeOptions(selected=state.sizes){
  state.sizeGroup=$("group-filter").value;
  state.sizeBuckets=sizeBucketsFor(state.data?.p||[],state.sizeGroup);
  $("size-options").innerHTML=`<label><input type="checkbox" id="size-all"> Any Size</label>`+state.sizeBuckets.map((v,i)=>{
    const range=i?`Over ${sizeLabel(state.sizeBuckets[i-1])} through ${sizeLabel(v)}`:`Up to ${sizeLabel(v)}`;
    return `<label title="${range}"><input type="checkbox" data-size="${v}"> ~${sizeLabel(v)}</label>`;
  }).join("");
  setSizes(selected);
  $("size-filter").disabled=!state.sizeBuckets.length;
}

// Use the visible viewport, including mobile browser bars and the on-screen keyboard.
function positionPicker(dialog){
  const viewport=window.visualViewport;
  dialog.style.setProperty("--picker-x",`${(viewport?.offsetLeft||0)+(viewport?.width||innerWidth)/2}px`);
  dialog.style.setProperty("--picker-y",`${(viewport?.offsetTop||0)+(viewport?.height||innerHeight)/2}px`);
  dialog.style.setProperty("--picker-width",`${(viewport?.width||innerWidth)-24}px`);
  dialog.style.setProperty("--picker-height",`${(viewport?.height||innerHeight)-24}px`);
}
function setupPicker(dialogId,triggerId){
  const dialog=$(dialogId), trigger=$(triggerId);
  const reposition=()=>{if(dialog.open) positionPicker(dialog);};
  trigger.addEventListener("click",()=>{
    document.querySelectorAll(".filter-dialog[open]").forEach(el=>el.close());
    positionPicker(dialog);
    dialog.showModal();
    trigger.setAttribute("aria-expanded","true");
    document.body.classList.add("picker-open");
  });
  dialog.querySelector("[data-picker-done]").addEventListener("click",()=>dialog.close());
  dialog.addEventListener("click",e=>{
    const rect=dialog.getBoundingClientRect();
    if(e.target===dialog && (e.clientX<rect.left || e.clientX>rect.right || e.clientY<rect.top || e.clientY>rect.bottom)) dialog.close();
  });
  dialog.addEventListener("close",()=>{
    trigger.setAttribute("aria-expanded","false");
    if(!document.querySelector(".filter-dialog[open]")) document.body.classList.remove("picker-open");
    trigger.focus({preventScroll:true});
  });
  window.addEventListener("resize",reposition);
  window.visualViewport?.addEventListener("resize",reposition);
  window.visualViewport?.addEventListener("scroll",reposition);
}

function nextAttributeSort(previous,current,currentSort){
  return !previous && current ? "metric-r" : currentSort;
}
function compareFilterDefaults(values){
  return {...values,search:"",source:[],group:"",size:[],attribute:""};
}

function sourceSelection(value){return [...new Set((Array.isArray(value)?value:value?[value]:[]).filter(v=>typeof v==="string"&&v))];}
function matchesSource(item,selected){return !selected.length || selected.includes(item.a);}
function setSources(value){
  const available=new Set((state.data?.s||[]).filter(s=>s.s!=="unavailable").map(s=>s.a));
  state.sources=sourceSelection(value).filter(id=>available.has(id));
  const sources=state.data?.s||[];
  $("source-summary").textContent=state.sources.length===0?"All Sources":state.sources.length===1?sources.find(s=>s.a===state.sources[0])?.n||"1 source":`${state.sources.length} sources selected`;
  $("source-options").querySelectorAll("input").forEach(input=>{input.checked=input.dataset.source?state.sources.includes(input.dataset.source):!state.sources.length;});
}

// Origins and store coordinates are loaded only from the unlocked catalog.
// ZIPs are strings so leading zeroes survive input, lookup and refresh.
function placeKey(value){
  return value.toLowerCase().replace(/[.'’]/g,"").replace(/[,\s-]+/g," ").trim()
    .replace(/\bmt\b/g,"mount").replace(/\btwp\b/g,"township")
    .replace(/ new jersey$/," nj").replace(/ pennsylvania$/," pa")
    .replace(/ delaware$/," de").replace(/ maryland$/," md");
}
function cityIndex(places){
  const index=new Map();
  for(const [name,point] of Object.entries(places?.cities||{})){
    const key=placeKey(name);
    const bare=key.replace(/ (nj|pa|de|md)$/,"");
    const city=[name,...point];
    index.set(key,city);
    if(!index.has(bare)||key.endsWith(" nj")) index.set(bare,city);
  }
  return index;
}
function findOrigin(value,places,index){
  const query=value.trim();
  const zip=query.match(/^(\d{5})(?:-\d{4})?$/)?.[1];
  if(!zip) return index.get(placeKey(query));
  const row=places?.zips?.[zip];
  return row && [zip+" · "+row[0],row[1],row[2]];
}
function distanceMiles([,lat,lon],[,destLat,destLon]){
  const rad=Math.PI/180;
  const a=Math.sin((destLat-lat)*rad/2)**2+
    Math.cos(lat*rad)*Math.cos(destLat*rad)*Math.sin((destLon-lon)*rad/2)**2;
  return 3958.7613*2*Math.asin(Math.sqrt(Math.min(1,a)));
}
function nearbyRows(sources,origin,radius){
  const limit=radius==="any"?Infinity:Number(radius);
  return sources.filter(s=>s.geo && s.s!=="unavailable")
    .map(s=>({source:s,miles:distanceMiles(origin,s.geo)}))
    .filter(row=>Number.isFinite(row.miles)&&row.miles<=limit)
    .sort((a,b)=>a.miles-b.miles || a.source.n.localeCompare(b.source.n));
}
function milesLabel(miles){
  return (miles<.05?"&lt;0.1":miles.toFixed(1))+" mi";
}
function cardStore(item){
  const miles=state.area?.distances.get(item.a);
  return esc(item.A||"")+(miles==null?"":` <span class="card-distance">· ${milesLabel(miles)}</span>`);
}
function localName(source){
  // The town has its own line in the distance list.
  for(const suffix of [" "+source.geo[0], " ("+source.geo[0]+")"]){
    if(source.n.endsWith(suffix)) return source.n.slice(0,-suffix.length);
  }
  return source.n;
}
function inArea(item){
  return !state.area || state.area.selected.has(item.a);
}
function included(item){
  return state.area ? inArea(item) : matchesSource(item,state.sources);
}
function areaChanged(){
  const area=state.area;
  const {p=[],o=[],s=[]}=state.data;
  $("browse-count").textContent=(area?p.filter(inArea):p).length.toLocaleString();
  $("offers-count").textContent=(area?o.filter(inArea):o).length.toLocaleString();
  $("sources-count").textContent=area?area.selected.size:s.length;
  $("manual-sources").classList.toggle("hidden",!!area);
  $("filter-panel").classList.toggle("by-place",!!area);
  const nearest=$("sort").querySelector('option[value="nearest"]');
  if(nearest) nearest.hidden=!area;
  if(!area){
    if($("sort").value==="nearest") $("sort").value="name";
    return;
  }
  const total=area.rows.length, count=area.selected.size;
  $("place-summary").textContent=`${count} of ${total} ${total===1?"store":"stores"} selected`;
  $("nearby-all").checked=count===total && total>0;
  $("nearby-all").indeterminate=count>0 && count<total;
}
function updateArea({preserve=false,submitted=false}={}){
  const value=$("place-input").value.trim(), radius=$("radius").value;
  const previous=state.area;
  const origin=findOrigin(value,state.data.places,state.cities);
  const rows=origin?nearbyRows(state.mapped,origin,radius):[];
  // An empty set is intentional. Never interpret no matches or no checks as "all".
  const selected=new Set(rows.map(r=>r.source.a).filter(id=>!preserve || !previous || previous.selected.has(id)));
  const distances=new Map(rows.map(r=>[r.source.a,r.miles]));
  state.area=value?{origin,rows,selected,distances}:null;
  $("place-result").classList.toggle("hidden",!value);
  $("nearby-results").classList.toggle("hidden",!rows.length);
  if(!preserve) $("nearby-results").open=true;
  const error=submitted || /^\d{5}/.test(value);
  $("place-input").setAttribute("aria-invalid",String(!!value&&!origin&&error));
  $("place-message").textContent=!value?"":!origin?
    (error?"Location not found. Try a New Jersey city or regional ZIP code.":"Enter a full city name or five-digit ZIP code."):
    !rows.length?`No stores within ${radius} ${radius==="1"?"mile":"miles"} of ${origin[0]}. Try a wider distance.`:
    `${origin[0]} · Straight-line miles from the ${/^\d/.test(value)?"ZIP area":"city"} center`;
  $("nearby-options").innerHTML=rows.map(({source:s,miles})=>
    `<label><input type="checkbox" data-near="${esc(s.a)}" ${selected.has(s.a)?"checked":""}>
      <span><strong>${esc(localName(s))}</strong><small>${esc(s.geo[0])}${s.offersOnly?" · Deals only":""}</small></span>
      <b>${milesLabel(miles)}</b></label>`
  ).join("");
  areaChanged();
}
function searchPlace(submitted=false){
  const input=$("place-input"), key=placeKey(input.value);
  const hints=key.length>=2&&!/^\d/.test(key)?[...state.cities]
    .filter(([city])=>city.startsWith(key)&&/ (nj|pa|de|md)$/.test(city))
    .slice(0,8).map(([,row])=>`<option value="${esc(row[0])}"></option>`):[];
  $("place-hints").innerHTML=hints.join("");
  updateArea({submitted});
  filterChanged();
}
function clearPlace(){
  $("place-input").value="";
  $("place-hints").innerHTML="";
  $("radius").value="10";
  updateArea();
}
function setupArea(){
  $("place-form").addEventListener("submit",event=>{
    event.preventDefault();
    if(!$("place-input").value.trim()){ $("place-input").focus(); return; }
    searchPlace(true);
    if(state.area.origin) $("place-input").blur();
  });
  $("place-input").addEventListener("input",()=>searchPlace());
  $("radius").addEventListener("change",()=>searchPlace(true));
  $("clear-place").addEventListener("click",()=>{clearPlace();filterChanged();$("place-input").focus();});
  $("nearby-options").addEventListener("change",event=>{
    const input=event.target, id=input.dataset.near;
    if(!id || !state.area) return;
    if(input.checked) state.area.selected.add(id);
    else state.area.selected.delete(id);
    areaChanged();
    filterChanged();
  });
  $("nearby-all").addEventListener("change",event=>{
    const {selected,rows}=state.area;
    selected.clear();
    if(event.target.checked) for(const row of rows) selected.add(row.source.a);
    $("nearby-options").querySelectorAll("input").forEach(box=>{box.checked=event.target.checked;});
    areaChanged();
    filterChanged();
  });
  $("jump-results").addEventListener("click",()=>{
    $("results-heading").focus({preventScroll:true});
    $("results-heading").scrollIntoView({block:"start"});
  });
}

function imageMarkup(item){
  const url=safeUrl(item.j);
  if(!url.startsWith("https://")) return "";
  return `<div class="item-image"><img src="${esc(url)}" alt="${esc(item.n||"Item image")}" width="320" height="200" loading="lazy" decoding="async" referrerpolicy="no-referrer"></div>`;
}

function rememberedAgeMatches(password,remember,storedPassword,storedAge){
  return Boolean(remember && storedAge==="1" && storedPassword===password);
}
function clearEntryMemory(){
  try {localStorage.removeItem("u-k");localStorage.removeItem("u-a");}catch{}
}
function showAgeGate(data,password,remember){
  state.pending={data,password,remember};
  $("unlock-error").textContent="";
  $("lock").classList.add("hidden");
  $("age-gate").classList.remove("hidden");
  $("age-yes").focus();
}
function approveAge(){
  const pending=state.pending;
  if(!pending) return;
  if(pending.remember){
    try {localStorage.setItem("u-k",pending.password);localStorage.setItem("u-a","1");}catch{clearEntryMemory();}
  } else {
    clearEntryMemory();
  }
  $("age-gate").classList.add("hidden");
  state.sessionPassword=pending.password;
  initData(pending.data);
  state.pending=null;
}
function declineAge(){
  clearEntryMemory();
  state.pending=null;
  state.data=null;
  state.sessionPassword=null;
  state.refreshEpoch++;
  state.savedFilters=null;
  state.previousAttribute="";
  $("age-gate").classList.add("hidden");
  $("app").classList.add("hidden");
  document.body.classList.remove("is-open");
  $("lock").classList.remove("hidden");
  $("unlock-error").textContent="";
  $("password").value="";
  $("remember").checked=false;
  $("password").focus();
}

function attributeValue(item, key){
  if(!key || !item || !item.q || !(key in item.q)) return null;
  const value=item.q[key];
  return typeof value==="number" && Number.isFinite(value) && value>=0 && value<=100 ? value : null;
}
function hasAttribute(item, key){
  const value=attributeValue(item,key);
  return value !== null && value > 0;
}
function descNumber(a,b){
  const av=Number.isFinite(a) ? a : -Infinity, bv=Number.isFinite(b) ? b : -Infinity;
  if(av===bv) return 0;
  return bv>av ? 1 : -1;
}
function compareNumber(a,b,descending=false){
  const av=typeof a==="number" && Number.isFinite(a), bv=typeof b==="number" && Number.isFinite(b);
  if(!av || !bv) return av ? -1 : bv ? 1 : 0;
  return descending ? b-a : a-b;
}
function compareItems(a,b,sort,key=""){
  let result=0;
  if(sort==="nearest" && state.area) result=state.area.distances.get(a.a)-state.area.distances.get(b.a);
  else if(sort==="price-asc") result=compareNumber(a.p,b.p);
  else if(sort==="price-desc") result=compareNumber(a.p,b.p,true);
  else if(sort==="discount") result=compareNumber(a.d,b.d,true);
  else if(sort==="metric-h") result=descNumber(metricValue(a.h),metricValue(b.h));
  else if(sort==="metric-h-mg") result=descNumber(metricValue(a.h,"mg"),metricValue(b.h,"mg"));
  else if(sort==="metric-r") {
    result=key
      ? descNumber(attributeValue(a,key),attributeValue(b,key))
      : descNumber(metricValue(a.r),metricValue(b.r));
  }
  else if(sort==="ppg") result=compareNumber(a.g,b.g);
  else result=String(a.n||"").localeCompare(String(b.n||""));

  if(!Number.isFinite(result)) result=0;
  if(result===0 && key){
    result=descNumber(attributeValue(a,key),attributeValue(b,key));
  }
  if(result===0) result=String(a.n||"").localeCompare(String(b.n||""));
  return result;
}

function unitValueMarkup(item, sort){
  if(!item || item.g == null) return "";
  if(sort==="ppg"){
    return `<div class="unit-value unit-value-active"><span>Unit value</span><strong>${money(item.g)}/g</strong></div>`;
  }
  return `<div class="meta unit-value">${money(item.g)}/g</div>`;
}

function sourceState(id){return (state.data.s||[]).find(s=>s.a===id);}
function isStale(source){
  return !source || source.s!=="fresh" || !Number.isFinite(Date.parse(source.l)) || Date.now()-Date.parse(source.l)>24*60*60*1000;
}
function dateLabel(value){const d=new Date(value);return value && !Number.isNaN(d.getTime()) ? d.toLocaleString() : "Not available";}

function itemCard(p){
  const labels=state.data.l||{};
  const selected=$("attribute-filter")?.value||"";
  const selectedValue=attributeValue(p,selected);
  const old = p.P && p.p!=null && p.P > p.p ? `<span class="old">${money(p.P)}</span>` : "";
  const sale = p.d>0 ? `<span class="badge sale">${pct(p.d)} off</span>` : (p.s ? `<span class="badge sale">Source offer</span>` : "");
  const meta = [p.c,p.t,p.z].filter(Boolean);
  const metrics = [p.h?`${labels.h||"M1"} ${p.h}`:null,p.H?`${labels.ha||"M3"} ${p.H}`:null,p.r?`${labels.r||"M2"} ${p.r}`:null].filter(Boolean);
  const focus = selected && selectedValue !== null
    ? `<div class="focus-metric"><span>${esc(selected)}</span><strong>${pct(selectedValue)}</strong></div>` : "";
  return `<article class="card">
    <div class="card-top"><div class="store">${cardStore(p)}</div>${sale}</div>
    ${imageMarkup(p)}
    <div class="brand">${esc(p.b||"Source listing")}</div>
    <h3>${esc(p.n||"")}</h3>
    <div class="meta tags">${meta.map(v=>`<span>${esc(v)}</span>`).join("")}</div>
    ${focus}
    ${metrics.length?`<div class="metrics">${metrics.map(v=>`<span>${esc(v)}</span>`).join("")}</div>`:""}
    <div class="card-bottom"><div class="price">${p.p==null?`<span class="price-unknown">Price unavailable</span>`:money(p.p)}${old}</div>
    ${unitValueMarkup(p,$("sort")?.value||"")}
    ${p.m ? `<div class="promo">${esc(p.m)}</div>` : ""}
    ${p.v ? `<div class="inventory">${esc(p.v)}</div>` : ""}
    ${sourceLink(p.l,"View item")}</div>
  </article>`;
}
function offerCard(p){
  const old=p.s==="stale" || (p.t && Date.now()-Date.parse(p.t)>24*60*60*1000);
  const badge=old?`<span class="badge warning">Earlier promotion · verify dates</span>`:"";
  const details=p.m?`<p class="offer-details">${esc(p.m)}</p>`:"";
  return `<article class="card offer-card"><div class="card-top"><div class="store">${cardStore(p)}</div><span class="badge">${p.k==="notice"?"Schedule & eligibility":p.k==="banner"?"Posted notice":"Store promotion"}</span></div>
    ${badge}${imageMarkup(p)}<h3>${esc(p.n||"")}</h3>
    ${p.k==="notice"?`<details class="offer-terms"><summary>View offers, schedule & conditions</summary>${details}</details>`:details}
    ${p.t?`<div class="meta">Observed ${esc(dateLabel(p.t))}</div>`:""}
    <div class="card-bottom">${sourceLink(p.l,"View eligible items & terms")}</div></article>`;
}
function filtered(){
  const q=$("search").value.trim().toLowerCase();
  const group=$("group-filter").value;
  const attribute=$("attribute-filter").value;
  let items=[...(state.view==="offers" ? state.data.o||[] : state.data.p||[])];
  if(q) items=items.filter(p=>[p.n,p.b,p.c,p.t,p.A,...(state.view==="offers"?[p.m]:[])].some(x=>String(x||"").toLowerCase().includes(q)));
  items=items.filter(included);
  if(state.view!=="offers"){
    if(group) items=items.filter(p=>p.c===group);
    if(state.sizes.length) items=items.filter(p=>state.sizes.includes(sizeBucket(p.w,state.sizeBuckets)));
    if(attribute) items=items.filter(p=>hasAttribute(p,attribute));
  }
  items.sort((a,b)=>compareItems(a,b,state.view==="offers"?"name":$("sort").value,attribute));
  return items;
}
function emptyState(message){
  return `<div class="empty-state"><h3>${esc(message)}</h3><p>Try a broader search or clear the selected filters.</p><button type="button" data-reset>Clear filters</button></div>`;
}
function renderBrowse(){
  const items=filtered(), offers=state.view==="offers";
  const attribute=offers?"":$("attribute-filter").value;
  const visible=items.slice(0,state.limit);
  const noun=offers?"deals":"products";
  $("summary").innerHTML=`<strong>${items.length.toLocaleString()} ${noun}</strong><span>${items.length>visible.length?`Showing ${visible.length.toLocaleString()}`:""}</span>`;
  let note=offers ? state.data.l?.dealNote||"Check current terms at the source." : attribute ? `Products without a reported ${attribute} concentration are excluded.` : $("sort").value.startsWith("metric-h") ? "Only the selected unit is ranked. Other or missing measurements appear last; ranges use their lower value." : "";
  if(offers){
    const missing=(state.data.s||[]).filter(s=>included(s)&&s.d!=="checked");
    if(missing.length) note+=` Separate promotion coverage is incomplete for ${missing.length>3?missing.length+" stores":missing.map(s=>s.n).join(", ")}. See Sources for details.`;
  }
  $("view-note").textContent=note;
  $("content").innerHTML=visible.map(offers?offerCard:itemCard).join("") || emptyState(offers?"No matching promotions":"No matching products");
  $("load-more").classList.toggle("hidden",items.length<=visible.length);
  $("load-more").textContent=`Show ${Math.min(60,Math.max(0,items.length-visible.length))} more`;
}
function renderCompare(){
  const groups=new Map();
  for(const p of filtered()) {if(!p.x) continue;if(!groups.has(p.x)) groups.set(p.x,[]);groups.get(p.x).push(p);}
  const matches=[...groups.values()].filter(g=>new Set(g.map(x=>x.a)).size>1);
  $("summary").innerHTML=`<strong>${matches.length} cross-source matches</strong>`;
  $("view-note").textContent="Same reported brand, name, type and size. Check each source for batch details and current availability.";
  $("load-more").classList.toggle("hidden",matches.length<=state.limit);
  $("load-more").textContent=`Show ${Math.min(60,Math.max(0,matches.length-state.limit))} more`;
  $("content").innerHTML=matches.slice(0,state.limit).map(group=>{
    const p=group[0];
    const rows=group.sort((a,b)=>compareNumber(a.p,b.p)).map(x=>
      `<div class="compare-row"><div>${sourceLink(x.l,x.A||"Source")}</div><strong>${x.p==null?"Unavailable":money(x.p)}</strong></div>`
    ).join("");
    return `<article class="card"><div class="brand">${esc(p.b||"")}</div><h3>${esc(p.n||"")}</h3><div class="meta">${esc([p.c,p.z].filter(Boolean).join(" • "))}</div>${rows}</article>`;
  }).join("") || emptyState("No exact matches across these sources");
}
function renderSources(){
  const sources=state.area?state.area.rows.map(row=>row.source).filter(inArea):state.data.s||[];
  $("summary").innerHTML=`<strong>${sources.length} sources</strong>`;
  $("view-note").textContent="A refreshed catalog can include earlier store snapshots. The dates below show the last successful collection for each source.";
  $("load-more").classList.add("hidden");
  $("content").innerHTML=sources.map(s=>`<article class="card">
    <div class="store-status"><span class="dot ${isStale(s)?"stale":"fresh"}"></span><h3>${esc(s.n||"")}</h3></div>
    <div class="meta">${s.s==="unavailable"?"Unavailable":isStale(s)?"Earlier snapshot":"Latest collection available"}</div><p class="source-date">${esc(dateLabel(s.l))}</p>
    <div class="meta">Promotions: ${s.d==="checked"?"Checked":s.d==="partial"?"Collection incomplete":s.d==="not_exposed"?"Separate offers not exposed":"Not yet checked"}</div>
    <div class="card-bottom">${sourceLink(s.u,"Open menu")}</div>
  </article>`).join("");
}
function renderFilterChips(){
  const ids=state.view==="offers"?["search"]:["search","group-filter","attribute-filter"];
  const sourceChips=(state.area?[]:state.sources).map(id=>{const name=sourceState(id)?.n||id;return `<button class="filter-chip" type="button" data-source-clear="${esc(id)}" aria-label="${esc(`Remove ${name}`)}">${esc(name)} <span aria-hidden="true">×</span></button>`;}).join("");
  const sizeChips=state.view==="offers"?"":state.sizes.map(size=>`<button class="filter-chip" type="button" data-size-clear="${size}" aria-label="Remove ~${sizeLabel(size)}">~${sizeLabel(size)} <span aria-hidden="true">×</span></button>`).join("");
  $("active-filters").innerHTML=sourceChips+sizeChips+ids.filter(id=>$(id).value).map(id=>{
    const el=$(id), text=id==="search"?`Search: ${el.value}`:el.options[el.selectedIndex]?.text||el.value;
    return `<button class="filter-chip" type="button" data-clear="${id}" aria-label="${esc(`Remove ${text}`)}">${esc(text)} <span aria-hidden="true">×</span></button>`;
  }).join("");
}
function render(){
  document.querySelectorAll("nav button").forEach(b=>{b.classList.toggle("active",b.dataset.view===state.view);b.setAttribute("aria-pressed",String(b.dataset.view===state.view));});
  $("filter-panel").classList.toggle("hidden",state.view==="sources");
  document.querySelectorAll(".product-filter").forEach(el=>el.classList.toggle("hidden",state.view==="offers"));
  $("filter-panel").classList.toggle("offer-filters",state.view==="offers");
  $("content").classList.toggle("offer-grid",state.view==="offers");
  const title={browse:"Explore the menu",offers:"Deals worth a closer look",compare:"Compare across sources",sources:"Your menu sources"};
  $("view-title").textContent=title[state.view];
  renderFilterChips();
  if(state.area && !state.area.selected.size){
    $("summary").textContent="0 results";
    $("view-note").textContent="";
    $("load-more").classList.add("hidden");
    const message=!state.area.origin?"Enter a ZIP code or city to see results":
      state.area.rows.length?"Select at least one store above":"Try a wider search distance";
    $("content").innerHTML=`<div class="empty-state"><h3>${message}</h3></div>`;
  }
  else if(state.view==="compare") renderCompare();
  else if(state.view==="sources") renderSources();
  else renderBrowse();
  $("content").querySelectorAll("[data-reset]").forEach(b=>b.addEventListener("click",resetFilters));
  $("content").querySelectorAll(".item-image img").forEach(img=>{
    const hide=()=>{img.parentElement.classList.add("hidden");};
    img.addEventListener("error",hide,{once:true});
    if(img.complete && img.naturalWidth===0) hide();
  });
}
function resetFilters(){clearPlace();applyFilterState(blankFilters());state.limit=60;render();}
function filterChanged(){
  if($("group-filter").value!==state.sizeGroup) updateSizeOptions();
  state.limit=60;render();
}

function readFilterState(){
  return {
    search:$("search").value,
    source:[...state.sources],
    group:$("group-filter").value,
    size:[...state.sizes],
    attribute:$("attribute-filter").value,
    sort:$("sort").value,
  };
}
function applyFilterState(values){
  $("search").value=values.search||"";
  setSources(values.source);
  $("group-filter").value=values.group||"";
  updateSizeOptions(values.size||[]);
  $("attribute-filter").value=values.attribute||"";
  $("sort").value=values.sort==="nearest"&&!state.area?"name":values.sort||"name";
  state.previousAttribute=values.attribute||"";
}
function switchView(nextView){
  if(nextView===state.view) return;
  if(state.view==="browse") state.browseFilters=readFilterState();
  if(state.view==="offers") state.dealFilters=readFilterState();
  if(nextView==="compare"){
    applyFilterState(compareFilterDefaults(state.browseFilters||blankFilters()));
  } else if(nextView==="browse"){
    applyFilterState(state.browseFilters||blankFilters());
  } else if(nextView==="offers"){
    applyFilterState(state.dealFilters||blankFilters());
  }
  state.view=nextView;
  state.limit=60;
  render();
}

function initData(data,preserve=false){
  const current=preserve?{view:state.view,filters:readFilterState(),browse:state.browseFilters,deal:state.dealFilters,limit:state.limit}:null;
  state.data=data;
  state.view="browse";
  state.browseFilters=null;
  state.dealFilters=null;
  state.limit=60;
  state.savedFilters=null;
  state.previousAttribute="";
  const labels=data.l||{};
  $("main-title").textContent=labels.bn||"View";
  $("main-private").textContent=labels.bp||"";
  document.title=labels.bn||"View";
  $("intro").textContent=labels.intro||"";
  $("footer-note").textContent=labels.foot||"";
  state.cities=cityIndex(data.places);
  const stocked=new Set((data.p||[]).map(p=>p.a));
  const promoted=new Set((data.o||[]).map(o=>o.a));
  state.mapped=(data.s||[]).filter(s=>s.geo && (stocked.has(s.a)||promoted.has(s.a)))
    .map(s=>({...s,offersOnly:!stocked.has(s.a)}));
  $("nearby").classList.toggle("hidden",!data.places);
  if(current) updateArea({preserve:true});
  else clearPlace();
  const oldSources=(data.s||[]).filter(isStale).length;
  $("freshness").textContent=`Catalog collected ${dateLabel(data.g)}${oldSources?` · ${oldSources} earlier source snapshot${oldSources===1?"":"s"}`:""}`;
  state.lastCheck=Date.now();

  const sources=(data.s||[]).filter(s=>s.s!=="unavailable").sort((a,b)=>String(a.n).localeCompare(String(b.n)));
  $("source-options").innerHTML=`<label><input type="checkbox" id="source-all"> All Sources</label>`+sources.map(s=>`<label><input type="checkbox" data-source="${esc(s.a)}"> ${esc(s.n)}</label>`).join("");

  const groups=[...new Set((data.p||[]).map(p=>p.c).filter(Boolean))].sort();
  $("group-filter").innerHTML=`<option value="">All Types</option>`+groups.map(c=>`<option>${esc(c)}</option>`).join("");

  const attrs=[...new Set((data.p||[]).flatMap(p=>Object.entries(p.q||{}).filter(([,v])=>Number(v)>0).map(([k])=>k)))].sort((a,b)=>a.localeCompare(b));
  $("attribute-caption").textContent=labels.f||"Attribute";
  $("attribute-filter").innerHTML=`<option value="">${esc(labels.af||"Any")}</option>`+attrs.map(v=>`<option value="${esc(v)}">${esc(v)}</option>`).join("");

  $("sort").innerHTML=`
    <option value="name">Name A–Z</option>
    <option value="nearest" ${state.area?"":"hidden"}>Nearest first</option>
    <option value="price-asc">Price: Low to High</option>
    <option value="price-desc">Price: High to Low</option>
    <option value="discount">Largest Discount</option>
    <option value="metric-h">${esc(labels.sh||"Metric 1: High to Low")}</option>
    <option value="metric-h-mg">${esc(labels.shm||"Metric 1 mg: High to Low")}</option>
    <option value="metric-r">${esc(labels.sr||"Metric 2: High to Low")}</option>
    <option value="ppg">Unit Value: Low to High</option>`;

  $("lock").classList.add("hidden");
  $("age-gate").classList.add("hidden");
  $("app").classList.remove("hidden");
  document.body.classList.add("is-open");
  if(current){
    state.view=current.view;state.browseFilters=current.browse;state.dealFilters=current.deal;state.limit=current.limit;
  }
  applyFilterState(current?.filters||blankFilters());
  render();
}

async function tryUnlock(password, remember){
  $("unlock-error").textContent="Unlocking…";
  try{
    const data=await openData(password);
    const storedPassword=entryMemory("u-k");
    const storedAge=entryMemory("u-a");
    $("unlock-error").textContent="";
    if(rememberedAgeMatches(password,remember,storedPassword,storedAge)){
      state.sessionPassword=password;
      initData(data);
    } else {
      clearEntryMemory();
      showAgeGate(data,password,remember);
    }
  }catch(err){
    $("unlock-error").textContent="Incorrect password or data unavailable.";
    clearEntryMemory();
  }
}

async function checkForUpdates(manual=false){
  if(!state.data || !state.sessionPassword || state.checking) return;
  if(!manual && (document.hidden || Date.now()-state.lastCheck<5*60*1000)) return;
  state.checking=true;state.lastCheck=Date.now();
  const password=state.sessionPassword, epoch=state.refreshEpoch;
  $("refresh-button").disabled=true;
  $("refresh-status").textContent=manual?"Checking the latest published catalog…":"";
  try {
    const data=await openData(password);
    if(state.sessionPassword!==password || state.refreshEpoch!==epoch || !state.data) return;
    const newer=data.g!==state.data.g;
    if(newer) initData(data,true);
    $("refresh-status").textContent=newer?"Latest catalog loaded. Your filters are preserved.":manual?"You’re viewing the latest published catalog.":"";
  } catch {
    if(state.refreshEpoch===epoch) $("refresh-status").textContent="Could not check for updates. Showing the last loaded catalog.";
  } finally {
    state.checking=false;$("refresh-button").disabled=false;
  }
}

if(typeof document !== "undefined"){
  setupArea();
  $("unlock-form").addEventListener("submit", e=>{e.preventDefault();tryUnlock($("password").value,$("remember").checked);});
  $("age-yes").addEventListener("click",approveAge);
  $("age-no").addEventListener("click",declineAge);
  $("lock-button").addEventListener("click",()=>{state.sessionPassword=null;state.refreshEpoch++;clearEntryMemory();location.reload();});
  $("refresh-button").addEventListener("click",()=>checkForUpdates(true));
  if(typeof setInterval!=="undefined") setInterval(()=>checkForUpdates(),60*1000);
  document.addEventListener?.("visibilitychange",()=>{if(!document.hidden) checkForUpdates();});
  for(const id of ["search","group-filter","sort"]) $(id).addEventListener("input",filterChanged);
  $("source-options").addEventListener("change",e=>{
    const input=e.target;
    if(input.id==="source-all") setSources([]);
    else if(input.dataset.source){
      setSources(input.checked?[...state.sources,input.dataset.source]:state.sources.filter(id=>id!==input.dataset.source));
    }
    filterChanged();
  });
  $("size-options").addEventListener("change",e=>{
    const input=e.target;
    if(input.id==="size-all") setSizes([]);
    else if(input.dataset.size){
      const size=Number(input.dataset.size);
      setSizes(input.checked?[...state.sizes,size]:state.sizes.filter(v=>v!==size));
    }
    filterChanged();
  });
  setupPicker("source-picker","source-summary");
  setupPicker("size-picker","size-filter");
  $("attribute-filter").addEventListener("change",()=>{
    const current=$("attribute-filter").value;
    $("sort").value=nextAttributeSort(state.previousAttribute,current,$("sort").value);
    state.previousAttribute=current;
    filterChanged();
  });
  document.querySelectorAll("nav button").forEach(b=>b.addEventListener("click",()=>switchView(b.dataset.view)));

  $("reset-filters").addEventListener("click",resetFilters);
  $("load-more").addEventListener("click",()=>{state.limit+=60;render();});
  $("active-filters").addEventListener("click",e=>{
    const source=e.target.closest("[data-source-clear]");
    if(source){setSources(state.sources.filter(id=>id!==source.dataset.sourceClear));filterChanged();return;}
    const size=e.target.closest("[data-size-clear]");
    if(size){setSizes(state.sizes.filter(v=>v!==Number(size.dataset.sizeClear)));filterChanged();return;}
    const button=e.target.closest("[data-clear]");
    if(!button) return;
    $(button.dataset.clear).value="";
    state.previousAttribute=$("attribute-filter").value;
    filterChanged();
  });
  const saved=entryMemory("u-k");
  if(saved){ $("remember").checked=true; $("password").value=saved; tryUnlock(saved,true); }
}

if(typeof module !== "undefined" && module.exports){
  module.exports={
    attributeValue,hasAttribute,compareItems,metricNumber,rememberedAgeMatches,
    unitValueMarkup,nextAttributeSort,compareFilterDefaults,metricValue,safeUrl,compareNumber,
    cityIndex,findOrigin,distanceMiles,nearbyRows,sourceSelection,matchesSource,imageMarkup,sizeBucketsFor,sizeBucket,sizeSelection
  };
}

