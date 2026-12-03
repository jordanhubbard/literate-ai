import { cubicBezier } from 'motion';
import { character, arm } from '../animated-onboarding/characters.mjs';

const data = JSON.parse(document.querySelector('#scene-data').textContent);
const $ = id => document.getElementById(id);
const svg = tag => document.createElementNS('http://www.w3.org/2000/svg', tag);
for (const id of ['sam', 'litai']) {
  $(`${id}-slot`).innerHTML = character(id);
  $(`${id}-arm-slot`).innerHTML = arm(id);
}
const reduced = matchMedia('(prefers-reduced-motion: reduce)');
const resizeStage = () => $('stage').style.setProperty('--stage-scale',String($('stage').clientWidth/1280));
new ResizeObserver(resizeStage).observe($('stage')); resizeStage();
const articulation = cubicBezier(.4, 0, .2, 1);
const card = (id, ...label) => ({ id, label });
const panels = {
  scope: { kicker:'LITERATE AI 1.4.0', title:'Repeated work, removed.', cards:[card('pulls','PULL REQUESTS'),card('adoption','ADOPTION'),card('checks','CHECKS STILL RUN')], scope:['Release focus; no measured speedup is claimed.'] },
  history: { kicker:'DIFFERENT RELEASE, DIFFERENT FILM', title:'The earlier film stays labelled history.', cards:[card('history','1.3.1 HISTORY'),card('current','1.4 FILM')], scope:['Earlier recordings do not approve new dialogue.'] },
  install: { kicker:'INSTALL, THEN ASK THE HOST', title:'An exact wheel in a fresh environment.', cards:[card('baseline','PYTHON 3.11+','Git + Git LFS'),card('wheel','pip install','EXACT WHEEL'),card('doctor','litai doctor')], scope:['Doctor reports host tools and coding-assistant state.'] },
  requirements: { kicker:'TWO REQUIREMENT ROWS', title:'Native adoption and generation are distinct.', cards:[card('native','NATIVE ADOPTION','Python + Git','+ Git LFS'),card('generation','GENERATION','Adds authenticated','coding assistant')], scope:['Selected language/build Flavors add their own tools.'] },
  adopt: { kicker:'NATIVE ADOPTION', title:'Read-only plan; apply that exact plan.', cards:[card('plan','PLAN','Read only'),card('apply','APPLY','Acknowledged'),card('native','NATIVE SOURCE'),card('status','litai status')], scope:['Application source and native tools keep their authority.'] },
  contained: { kicker:'CONTAINED NATIVE ADOPTION', title:'One repository; source and framework are siblings.', cards:[card('native','NATIVE SOURCE'),card('contained','litai/'),card('status','litai status')], scope:['The framework folder is inside the repository, beside application source.'] },
  native: { kicker:'NATIVE HANDOFF', title:'Your repository owns its checks and release.', cards:[card('status','litai status'),card('native','NATIVE CHECKS','NATIVE RELEASE')], scope:['The minimal native profile does not enable framework publication.'] },
  delegate: { kicker:'EXPLICIT CURSOR DISCOVERY', title:'Select the delegate on plan and apply.', cards:[card('plan','PLAN','delegate: cursor'),card('apply','APPLY','delegate: cursor')], scope:['One reviewed Cursor rule points into the contained framework.'] },
  'adoption-repairs': { kicker:'BOUNDED ADOPTION REPAIRS', title:'Respect the existing native build.', cards:[card('cargo','CARGO FIRST'),card('dependencies','DEPENDENCIES','OUT OF DISCOVERY'),card('diagnostics','BOUNDED','DIAGNOSTICS')], scope:['Cargo workspace priority; retained dependency trees stay excluded.'] },
  measured: { kicker:'REPEATED WORK, REMOVED', title:'Fresh measurements are still required.', cards:[card('timing','NO TIMING','CLAIMED')], scope:['Earlier figures were withdrawn; they are not release evidence.'] },
  observations: { kicker:'ONE BOUNDED OBSERVATION PASS', title:'Share pure observations, then observe again.', cards:[card('pass','VALIDATION PASS'),card('reobserve','REOBSERVE','BEFORE CLOSE')], scope:['Shared observations are not cached permission or currentness.'] },
  locked: { kicker:'LOCKED COMPONENT AUTHORITY', title:'One bounded pass per read or recheck.', cards:[card('read','LOCK READ'),card('recheck','LOCK RECHECK'),card('fresh','PINNED BYTES','READ AFRESH')], scope:['Catalog-coordinate reuse preserves fresh pinned-byte checks.'] },
  timing: { kicker:'EXPLICIT CI RECORDS', title:'Timing and platform scope stay explicit.', cards:[card('records','EXPLICIT RECORDS','Critical path','Runner time'),card('smoke','FULL MATRIX','No duplicate','smoke rows')], scope:['Windows shards and macOS qualification still run the modules.'] },
  rerun: { kicker:'CHECKS STILL RUN', title:'Unknown coverage means execution.', cards:[card('e2e','INSTALLED E2E','ALWAYS RUNS'),card('unknown','UNKNOWN COVERAGE','RERUN')], scope:['Stored success does not establish current input coverage.'] },
  review: { kicker:'SOURCE-INTAKE REVIEW', title:'Policy authority is explicit and truthful.', cards:[card('review','HUMAN DEFAULT'),card('policy','EXPLICIT POLICY','REVIEWER'),card('accept','SEPARATE','ACCEPTANCE OPT-IN')], scope:['Policy review is not human approval or forge PR self-approval.'] },
  release: { kicker:'RELEASE GATES', title:'Check the exact prepared candidate.', cards:[card('prepared','PREPARED SOURCE'),card('collateral','REVIEWED','COLLATERAL')], scope:['Every minor or major release refreshes its user-facing inventory.'] },
  runner: { kicker:'CUSTODIAN-BACKED GITHUB RUNNER PATH', title:'Coordinator and runner roles stay separate.', cards:[card('coordinator','COORDINATOR','Admin credential','Mint / confirm / retire'),card('custodian','CUSTODIAN HOST','Runs the job'),card('binding','EXACT PR BINDING','Head + merge','Forks refused')], scope:['Applies when the custodian-backed GitHub runner path is configured.'] },
  deferrals: { kicker:'RECORDED APPROVAL · 1.5.0', title:'The release notes list the full deferrals.', cards:[card('sdlc','SDLC AS PRIMARY'),card('workers','DECLARED WORKER','ROUTING'),card('labs','LAB REFRESH')], scope:['Existing-project containment stays in 1.4.'] },
  upgrade: { kicker:'UPGRADE FROM 1.3.1', title:'Review the update plan before applying it.', cards:[card('wheel','FRESH WHEEL'),card('doctor','litai doctor'),card('update','UPDATE PLAN')], scope:['Review first; apply only the exact acknowledged update plan.'] },
  rebind: { kicker:'STANDARD LIFECYCLE BINDING', title:'Review and authorize the Standard rebind.', cards:[card('rebind','REBIND PLAN'),card('apply','EXPLICIT APPLY'),card('rebuild','THEN REBUILD')], scope:['After an intentional wheel upgrade; never hand-edit the pin.'] },
  closing: { kicker:'THE NEXT USEFUL STEP', title:'Doctor, a reviewed plan, your own checks.', cards:[card('guide','GETTING STARTED'),card('checks','NATIVE CHECKS'),card('coffee','COFFEE OPTIONAL')], scope:['The guide links the update and lifecycle-rebind instructions.'] },
};
// Each retained utterance is a cue. Timing comes only from its prepared WAV.
// These explicit IDs own semantic focus and acting; array position never does.
const TURN_SCORE = {
  "01-01": {"view":"scope","focus":["checks"],"pose":"rest","look":"mug","listenerLook":"speaker","expression":"question","repository":false,"framework":false,"delegate":false,"listenerPose":"rest"},
  "01-02": {"view":"scope","focus":["pulls","adoption"],"pose":"panel","look":"panel","listenerLook":"panel","expression":"assured","repository":false,"framework":false,"delegate":false,"listenerPose":"rest"},
  "01-03": {"view":"scope","focus":["checks"],"pose":"rest","look":"panel","listenerLook":"speaker","expression":"guarded","repository":false,"framework":false,"delegate":false,"listenerPose":"panel"},
  "01-04": {"view":"scope","focus":["checks"],"pose":"panel","look":"panel","listenerLook":"panel","expression":"assured","repository":false,"framework":false,"delegate":false,"listenerPose":"rest"},
  "01-05": {"view":"history","focus":["history"],"pose":"rest","look":"mug","listenerLook":"speaker","expression":"question","repository":false,"framework":false,"delegate":false,"listenerPose":"rest"},
  "01-06": {"view":"history","focus":["history"],"pose":"rest","look":"panel","listenerLook":"panel","expression":"assured","repository":false,"framework":false,"delegate":false,"listenerPose":"rest"},
  "02-01": {"view":"install","focus":["wheel"],"pose":"rest","look":"panel","listenerLook":"speaker","expression":"question","repository":false,"framework":false,"delegate":false,"listenerPose":"rest"},
  "02-02": {"view":"install","focus":["baseline","wheel"],"pose":"panel","look":"panel","listenerLook":"panel","expression":"assured","repository":false,"framework":false,"delegate":false,"listenerPose":"rest"},
  "02-03": {"view":"install","focus":["doctor"],"pose":"rest","look":"panel","listenerLook":"speaker","expression":"guarded","repository":false,"framework":false,"delegate":false,"listenerPose":"panel"},
  "02-04": {"view":"install","focus":["doctor"],"pose":"panel","look":"panel","listenerLook":"panel","expression":"assured","repository":false,"framework":false,"delegate":false,"listenerPose":"rest"},
  "02-05": {"view":"requirements","focus":["native"],"pose":"rest","look":"panel","listenerLook":"speaker","expression":"question","repository":false,"framework":false,"delegate":false,"listenerPose":"panel"},
  "02-06": {"view":"requirements","focus":["native","generation"],"pose":"panel","look":"panel","listenerLook":"panel","expression":"assured","repository":false,"framework":false,"delegate":false,"listenerPose":"rest"},
  "03-01": {"view":"adopt","focus":["native"],"pose":"rest","look":"source","listenerLook":"speaker","expression":"guarded","repository":true,"framework":false,"delegate":false,"listenerPose":"rest"},
  "03-02": {"view":"adopt","focus":["plan"],"pose":"panel","look":"panel","listenerLook":"panel","expression":"assured","repository":true,"framework":false,"delegate":false,"listenerPose":"rest"},
  "03-03": {"view":"adopt","focus":["native"],"pose":"rest","look":"source","listenerLook":"speaker","expression":"guarded","repository":true,"framework":false,"delegate":false,"listenerPose":"rest"},
  "03-04": {"view":"contained","focus":["contained"],"pose":"source","look":"source","listenerLook":"source","expression":"assured","repository":true,"framework":true,"delegate":false,"listenerPose":"rest"},
  "03-05": {"view":"adopt","focus":["status"],"pose":"rest","look":"panel","listenerLook":"speaker","expression":"question","repository":true,"framework":true,"delegate":false,"listenerPose":"rest"},
  "03-06": {"view":"native","focus":["status","native"],"pose":"panel","look":"panel","listenerLook":"panel","expression":"assured","repository":true,"framework":true,"delegate":false,"listenerPose":"rest"},
  "03-07": {"view":"delegate","focus":["plan","apply"],"pose":"rest","look":"panel","listenerLook":"speaker","expression":"question","repository":true,"framework":true,"delegate":false,"listenerPose":"panel"},
  "03-08": {"view":"delegate","focus":["plan","apply"],"pose":"panel","look":"panel","listenerLook":"source","expression":"assured","repository":true,"framework":true,"delegate":true,"listenerPose":"rest"},
  "03-09": {"view":"adoption-repairs","focus":["cargo"],"pose":"rest","look":"source","listenerLook":"speaker","expression":"question","repository":true,"framework":true,"delegate":true,"listenerPose":"rest"},
  "03-10": {"view":"adoption-repairs","focus":["cargo","dependencies","diagnostics"],"pose":"panel","look":"panel","listenerLook":"panel","expression":"assured","repository":true,"framework":true,"delegate":true,"listenerPose":"rest"},
  "04-01": {"view":"measured","focus":["timing"],"pose":"rest","look":"panel","listenerLook":"speaker","expression":"question","repository":false,"framework":false,"delegate":false,"listenerPose":"rest"},
  "04-02": {"view":"measured","focus":["timing"],"pose":"rest","look":"panel","listenerLook":"panel","expression":"assured","repository":false,"framework":false,"delegate":false,"listenerPose":"rest"},
  "04-03": {"view":"measured","focus":["timing"],"pose":"rest","look":"panel","listenerLook":"speaker","expression":"consider","repository":false,"framework":false,"delegate":false,"listenerPose":"rest"},
  "04-04": {"view":"observations","focus":["pass","reobserve"],"pose":"panel","look":"panel","listenerLook":"panel","expression":"assured","repository":false,"framework":false,"delegate":false,"listenerPose":"rest"},
  "04-05": {"view":"locked","focus":["read"],"pose":"rest","look":"panel","listenerLook":"speaker","expression":"question","repository":false,"framework":false,"delegate":false,"listenerPose":"panel"},
  "04-06": {"view":"locked","focus":["read","recheck","fresh"],"pose":"panel","look":"panel","listenerLook":"panel","expression":"assured","repository":false,"framework":false,"delegate":false,"listenerPose":"rest"},
  "04-07": {"view":"timing","focus":["records"],"pose":"rest","look":"panel","listenerLook":"speaker","expression":"question","repository":false,"framework":false,"delegate":false,"listenerPose":"panel"},
  "04-08": {"view":"timing","focus":["records","smoke"],"pose":"panel","look":"panel","listenerLook":"panel","expression":"assured","repository":false,"framework":false,"delegate":false,"listenerPose":"rest"},
  "04-09": {"view":"rerun","focus":["e2e"],"pose":"rest","look":"panel","listenerLook":"speaker","expression":"question","repository":false,"framework":false,"delegate":false,"listenerPose":"panel"},
  "04-10": {"view":"rerun","focus":["e2e","unknown"],"pose":"panel","look":"panel","listenerLook":"panel","expression":"assured","repository":false,"framework":false,"delegate":false,"listenerPose":"rest"},
  "05-01": {"view":"review","focus":["review"],"pose":"rest","look":"panel","listenerLook":"speaker","expression":"question","repository":false,"framework":false,"delegate":false,"listenerPose":"rest"},
  "05-02": {"view":"review","focus":["review","policy","accept"],"pose":"panel","look":"panel","listenerLook":"panel","expression":"assured","repository":false,"framework":false,"delegate":false,"listenerPose":"rest"},
  "05-03": {"view":"release","focus":["prepared"],"pose":"rest","look":"panel","listenerLook":"speaker","expression":"question","repository":false,"framework":false,"delegate":false,"listenerPose":"rest"},
  "05-04": {"view":"release","focus":["prepared","collateral"],"pose":"panel","look":"panel","listenerLook":"panel","expression":"assured","repository":false,"framework":false,"delegate":false,"listenerPose":"rest"},
  "05-05": {"view":"runner","focus":["coordinator"],"pose":"rest","look":"panel","listenerLook":"speaker","expression":"guarded","repository":false,"framework":false,"delegate":false,"listenerPose":"rest"},
  "05-06": {"view":"runner","focus":["coordinator","custodian","binding"],"pose":"panel","look":"panel","listenerLook":"panel","expression":"assured","repository":false,"framework":false,"delegate":false,"listenerPose":"rest"},
  "05-07": {"view":"deferrals","focus":["sdlc"],"pose":"rest","look":"panel","listenerLook":"speaker","expression":"question","repository":false,"framework":false,"delegate":false,"listenerPose":"rest"},
  "05-08": {"view":"deferrals","focus":["sdlc","workers","labs"],"pose":"panel","look":"panel","listenerLook":"panel","expression":"assured","repository":false,"framework":false,"delegate":false,"listenerPose":"rest"},
  "06-01": {"view":"upgrade","focus":["update"],"pose":"rest","look":"panel","listenerLook":"speaker","expression":"question","repository":false,"framework":false,"delegate":false,"listenerPose":"rest"},
  "06-02": {"view":"upgrade","focus":["wheel","doctor","update"],"pose":"panel","look":"panel","listenerLook":"panel","expression":"assured","repository":false,"framework":false,"delegate":false,"listenerPose":"rest"},
  "06-03": {"view":"rebind","focus":["rebind"],"pose":"rest","look":"panel","listenerLook":"speaker","expression":"question","repository":false,"framework":false,"delegate":false,"listenerPose":"rest"},
  "06-04": {"view":"rebind","focus":["rebind","apply"],"pose":"panel","look":"panel","listenerLook":"panel","expression":"assured","repository":false,"framework":false,"delegate":false,"listenerPose":"rest"},
  "06-05": {"view":"closing","focus":["guide","checks"],"pose":"rest","look":"panel","listenerLook":"speaker","expression":"consider","repository":false,"framework":false,"delegate":false,"listenerPose":"rest"},
  "06-06": {"view":"closing","focus":["guide"],"pose":"rest","look":"panel","listenerLook":"mug","expression":"assured","repository":false,"framework":false,"delegate":false,"listenerPose":"rest"},
};
const expected = Object.keys(TURN_SCORE).filter(id => id.startsWith(`${data.id}-`));
if (data.turns.length !== expected.length || new Set(data.turns.map(t => t.id)).size !== expected.length || data.turns.some(t => !expected.includes(t.id))) {
  throw new Error('Prepared chapter does not match the current 46-turn score');
}
for (const turn of data.turns) {
  const beat = TURN_SCORE[turn.id], panel = panels[beat.view];
  if (!panel || beat.focus.some(id => !panel.cards.some(item => item.id === id))) throw new Error(`Unsupported scored focus: ${turn.id}`);
}
const timed = typeof data.audio === 'string' && Number.isFinite(data.duration) && data.duration > 0 && data.turns.every(t => Number.isFinite(t.start) && Number.isFinite(t.end) && t.end > t.start);
const audio = timed ? new Audio(data.audio) : null;
if (audio) audio.preload = 'none';
let userStatic = false, playing = false, time = 0, generation = 0, currentTurn = data.turns[0], panelKey = '';
const isStatic = () => !timed || reduced.matches || userStatic;
const cardNodes = new Map();
function lines(node, values, x, y, spacing) {
  node.replaceChildren();
  values.forEach((value, index) => {
    const span = svg('tspan'); span.setAttribute('x', x); span.setAttribute('y', y + index * spacing); span.textContent = value; node.append(span);
  });
}
function fit(node, width, preferred, minimum) {
  node.setAttribute('font-size', preferred);
  const measured = Math.max(0, ...[...node.querySelectorAll('tspan')].map(t => t.getComputedTextLength()), node.children.length ? 0 : node.getComputedTextLength());
  if (measured > width) node.setAttribute('font-size', Math.max(minimum, preferred * width / measured));
  const finalWidth = Math.max(0, ...[...node.querySelectorAll('tspan')].map(t => t.getComputedTextLength()), node.children.length ? 0 : node.getComputedTextLength());
  if (finalWidth > width + .5) node.dataset.layoutOverflow = 'true'; else delete node.dataset.layoutOverflow;
}
function setPanel(beat) {
  const panel = panels[beat.view];
  if (panelKey !== beat.view) {
    panelKey = beat.view; $('panel-kicker').textContent = panel.kicker;
    $('panel-title').textContent = panel.title; fit($('panel-title'), 536, 27, 20);
    lines($('scope-label'), panel.scope, 640, 521, 17); fit($('scope-label'), 550, 14, 12);
    $('panel-cards').replaceChildren(); cardNodes.clear();
    panel.cards.forEach((item, index) => {
      const width = (536 - (panel.cards.length - 1) * 12) / panel.cards.length, x = 372 + index * (width + 12);
      const group = svg('g'), box = svg('rect'), text = svg('text');
      for (const [key, value] of Object.entries({x,y:294,width,height:88,rx:12,fill:'#254d55',stroke:'#68897f'})) box.setAttribute(key,value);
      for (const [key,value] of Object.entries({'text-anchor':'middle','font-weight':600,fill:'#fff7e7'})) text.setAttribute(key,value);
      lines(text,item.label,x + width / 2,338 - (item.label.length - 1) * 10,20);
      group.dataset.card = item.id; group.setAttribute('aria-label',item.label.join(' ')); group.append(box,text); $('panel-cards').append(group);
      fit(text,width - 14,16,12); cardNodes.set(item.id,box);
    });
  }
  for (const [id,box] of cardNodes) {
    const active = beat.focus.includes(id); box.setAttribute('stroke',active ? '#ecc16f' : '#68897f'); box.setAttribute('stroke-width',active ? '3' : '1');
  }
  $('repository-diagram').setAttribute('visibility',beat.repository ? 'visible' : 'hidden');
  $('framework-folder').setAttribute('visibility',beat.framework ? 'visible' : 'hidden');
  $('cursor-delegate').setAttribute('visibility',beat.delegate ? 'visible' : 'hidden');
}
const expressions = {
  rest:{head:0,brow:0}, question:{head:-2,brow:-2}, guarded:{head:1.5,brow:-1}, consider:{head:1,brow:1}, assured:{head:0,brow:0},
};
function targetPose(id, turn) {
  const beat = TURN_SCORE[turn.id], rest = id === 'sam' ? {x:50,y:350,e:110,ey:307} : {x:91,y:350,e:110,ey:307};
  const poses = {rest, panel:{x:230,y:258,e:143,ey:270}, source:{x:id === 'sam' ? 204 : 197,y:308,e:145,ey:286}};
  const name = turn.speaker === id ? beat.pose : beat.listenerPose, pose = poses[name];
  if (!pose) throw new Error(`Unsupported authored pose: ${name}`);
  return pose;
}
// Cue starts are measured utterance boundaries. Travel duration comes from rig
// distance and a speed bound, never a guessed location of a spoken phrase.
// Replaying these absolute cues also makes arbitrary seeks history-independent.
const RIG_SPEED = 240;
function poseAt(id, at) {
  const rest = id === 'sam' ? {x:50,y:350,e:110,ey:307} : {x:91,y:350,e:110,ey:307};
  let from = rest, target = rest, start = 0, duration = 0;
  const sample = value => {
    const u = duration ? Math.max(0,Math.min(1,(value-start)/duration)) : 1, eased = u*u*(3-2*u);
    return Object.fromEntries(Object.keys(target).map(key=>[key,from[key]+(target[key]-from[key])*eased]));
  };
  for (const turn of data.turns) {
    if (turn.start > at) break;
    const next = targetPose(id,turn);
    if (Object.keys(next).every(key=>next[key]===target[key])) continue;
    const current = sample(turn.start);
    const distance = Math.max(Math.hypot(next.x-current.x,next.y-current.y),Math.hypot(next.e-current.e,next.ey-current.ey));
    from=current; target=next; start=turn.start; duration=distance*1.5/RIG_SPEED;
  }
  return sample(at);
}
function rig(id, speaking, beat, active, settled) {
  const pose = isStatic() || settled ? targetPose(id,currentTurn) : poseAt(id,time);
  const look = active ? beat.look : beat.listenerLook, expression = active ? expressions[beat.expression] : expressions.rest;
  const gaze = look === 'audience' ? [0,0] : look === 'source' || look === 'mug' ? [3,3] : [3,0];
  const d = `M73 249 Q${(73+pose.e)/2} ${pose.ey-12} ${pose.e} ${pose.ey} Q${pose.e+10} ${pose.y-12} ${pose.x} ${pose.y}`;
  for (const part of ['arm-outline','sleeve']) $(`${id}-${part}`).setAttribute('d',d);
  $(`${id}-hand`).setAttribute('transform',`translate(${pose.x} ${pose.y})`);
  $(`${id}-pupils`).setAttribute('transform',`translate(${gaze[0]} ${gaze[1]})`);
  $(`${id}-brows`).setAttribute('transform',`translate(0 ${expression.brow})`);
  $(`${id}-head`).setAttribute('transform',`rotate(${expression.head} 0 206)`);
  $(`${id}-body`).setAttribute('transform','rotate(0 0 420)');
  // The measured audio envelope animates speech only; no guessed gesture rhythm.
  const sample = timed ? data.envelope?.[Math.min(data.envelope.length-1,Math.floor(time*50))] || 0 : 0;
  const energy = articulation(Math.max(0,Math.min(1,sample)));
  $(`${id}-mouth`).setAttribute('ry',speaking && !isStatic() ? String(1+energy*12) : '1');
  $(`${id}-badge`).setAttribute('fill',active ? (id === 'sam' ? '#e6ac47' : '#69bfae') : '#dce0d8');
}
function paintTurn(turn,speaking=false,settled=false) {
  currentTurn = turn; const beat = TURN_SCORE[turn.id]; setPanel(beat);
  $('chapter-number').textContent = `CHAPTER ${data.id} / 06`; $('chapter-title').textContent = data.title;
  $('caption-speaker').textContent = data.speakers[turn.speaker];
  if ($('caption').dataset.turn !== turn.id) {
    $('caption').dataset.turn=turn.id; $('caption').textContent=turn.text;
    const caption=$('caption'), box=caption.parentElement;
    let size=20; caption.style.fontSize=`${size}px`;
    while (600+box.offsetHeight>712 && size>16) {size-=.5; caption.style.fontSize=`${size}px`;}
    if (600+box.offsetHeight>712) caption.dataset.layoutOverflow='true'; else delete caption.dataset.layoutOverflow;
  }
  for (const id of ['sam','litai']) rig(id,speaking && turn.speaker === id,beat,turn.speaker === id,settled);
  $('static-mode').checked = isStatic(); $('seek').value = String(time);
  $('elapsed').textContent = timed ? `${time.toFixed(1)} / ${data.duration.toFixed(1)} s` : `Turn ${turn.id} · untimed authoring preview`;
}
function paintAt(value) {
  const turn = data.turns.filter(item => item.start <= value).at(-1) || data.turns[0]; paintTurn(turn,value < turn.end);
}
async function renderAt(value) {
  if (!timed) throw new Error('Measured recording boundaries are required for timed rendering');
  if (!Number.isFinite(value) || value < 0 || value > data.duration) throw new RangeError('time outside finite chapter');
  time = value; await new Promise(requestAnimationFrame); paintAt(value);
}
function pause() { playing=false; generation++; audio?.pause(); $('play').textContent='Play'; }
async function inspectTurn(id) {
  const turn = data.turns.find(item => item.id === id); if (!turn) throw new RangeError('turn outside scored chapter');
  pause(); if (timed) time=turn.start; await new Promise(requestAnimationFrame); paintTurn(turn,false,true);
}
async function play() {
  if (!timed) return; if (playing) { pause(); return; } if (time >= data.duration) await renderAt(0);
  try { audio.currentTime=time; await audio.play(); } catch { $('status').textContent='Audio unavailable; use the transcript.'; return; }
  playing=true; const token=++generation; $('play').textContent='Pause';
  const frame=async()=>{if(!playing || token!==generation)return; await renderAt(Math.min(data.duration,audio.currentTime)); if(audio.ended)pause(); else requestAnimationFrame(frame);}; requestAnimationFrame(frame);
}
$('play').disabled = !timed; $('seek').disabled = !timed; $('static-mode').disabled = !timed;
$('seek').max = timed ? data.duration : 0;
$('play').addEventListener('click',play);
$('reset').addEventListener('click',async()=>{pause(); if(timed)await renderAt(0); else await inspectTurn(data.turns[0].id);});
$('seek').addEventListener('input',async event=>{pause(); await renderAt(Number(event.target.value));});
for (const direction of [-1,1]) $(direction<0?'back':'next').addEventListener('click',async()=>{
  pause(); const index=data.turns.indexOf(currentTurn), next=data.turns[Math.max(0,Math.min(data.turns.length-1,index+direction))];
  if(timed)await renderAt(next.start); else await inspectTurn(next.id);
});
$('static-mode').addEventListener('change',event=>{userStatic=event.target.checked; paintTurn(currentTurn,timed && time<currentTurn.end);});
reduced.addEventListener('change',()=>{pause(); paintTurn(currentTurn);});
$('status').textContent = timed ? 'No autoplay. Each retained utterance has measured recording boundaries; static mode keeps the explanation.' : 'Untimed authoring preview: recording, motion and human review remain pending. No playback timing is invented.';
$('narration-status').textContent = timed ? 'Prepared synthetic narration; voice provenance and complete human review are recorded separately.' : 'Static authoring preview. No recording, measured phrase alignment or voice/motion approval is claimed.';
$('treatment-status').textContent = timed ? 'ILLUSTRATED WALKTHROUGH · ONE MEASURED UTTERANCE PER CUE' : 'UNTIMED AUTHORING PREVIEW · RECORDING AND REVIEW PENDING';
window.presentation = {
  renderAt, inspectTurn,
  setStatic(value){userStatic=!!value; paintTurn(currentTurn,timed && time<currentTurn.end);},
  snapshot(){return {time:timed?time:null,staticMode:isStatic(),playing,chapter:data.id,turn:currentTurn.id,view:TURN_SCORE[currentTurn.id].view,focus:TURN_SCORE[currentTurn.id].focus,speaker:$('caption-speaker').textContent,caption:$('caption').textContent,layoutIssues:[...document.querySelectorAll('[data-layout-overflow]')].map(n=>n.id||n.parentElement?.dataset.card),html:$('stage').innerHTML};},
  duration:timed?data.duration:null,
  ready:document.fonts.ready.then(()=>timed?renderAt(0):inspectTurn(data.turns[0].id)),
};
