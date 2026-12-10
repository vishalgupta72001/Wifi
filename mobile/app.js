/* wifiaudit mobile -- password crackability auditor.
 * Pure client-side logic ported from the Python wifiaudit package.
 * No network calls, nothing leaves the device. */

"use strict";

const CLASS_SIZES = { lower: 26, upper: 26, digit: 10, symbol: 33 };

const WPA2_GUESS_RATES = {
  laptop_cpu: 5e3,
  single_gpu: 1e6,
  gpu_rig_8x: 8e6,
  cloud_cluster: 1e8,
};
const RATE_LABELS = {
  laptop_cpu: "A laptop CPU",
  single_gpu: "One gaming GPU",
  gpu_rig_8x: "An 8-GPU rig",
  cloud_cluster: "A cloud GPU fleet",
};

const COMMON_PASSWORDS = new Set([
  "password","12345678","123456789","1234567890","qwerty123","password1",
  "password123","admin123","letmein","welcome","iloveyou","qwertyuiop",
  "1q2w3e4r","123123123","abc123456","internet","wireless","changeme",
  "default","guest1234",
]);

const WIFI_CONTEXT_WORDS = new Set([
  "wifi","wlan","router","linksys","netgear","dlink","tplink","home","house",
  "family","guest","network","admin","internet",
]);

const YEAR = 365 * 24 * 3600;

function charClasses(p) {
  return {
    lower: /[a-z]/.test(p),
    upper: /[A-Z]/.test(p),
    digit: /[0-9]/.test(p),
    symbol: /[^A-Za-z0-9]/.test(p),
  };
}
function charsetSize(cl) {
  let s = 0;
  for (const k in cl) if (cl[k]) s += CLASS_SIZES[k];
  return s || 1;
}
function looksLikeDate(s) {
  const m = s.match(/\d{4,8}/g) || [];
  return m.some((c) => /(19|20)\d{2}/.test(c));
}
function looksLikePhone(s) {
  return (s.replace(/\D/g, "").length) >= 10;
}

function detectPatterns(p) {
  const f = [];
  const low = p.toLowerCase();
  if (COMMON_PASSWORDS.has(low))
    f.push(["critical", "One of the most-guessed passwords in existence. It's in every attacker's first wordlist — cracked in seconds."]);
  for (const w of new Set([...COMMON_PASSWORDS, ...WIFI_CONTEXT_WORDS])) {
    if (w.length >= 4 && low.includes(w)) {
      f.push(["warning", `Contains the common/guessable word '${w}'. Attackers mutate dictionary words (adding digits, symbols, years) first.`]);
      break;
    }
  }
  if (/^\d+$/.test(p))
    f.push(["critical", "All digits. A pure-numeric passphrase has a tiny keyspace and is brute-forced directly."]);
  else if (/^[a-z]+$/.test(p))
    f.push(["warning", "All lowercase letters. Dictionary attacks target this first; mix in upper/digits/symbols."]);
  if (looksLikeDate(p))
    f.push(["warning", "Looks like it contains a date/year. Birthdays and anniversaries are in every targeted wordlist."]);
  if (looksLikePhone(p))
    f.push(["warning", "Looks like it contains a phone number — a prime targeted guess."]);
  if (/(qwert|asdf|zxcv|12345|09876)/.test(low))
    f.push(["warning", "Contains a keyboard walk (e.g. 'qwerty', '12345')."]);
  if (/(.)\1{3,}/.test(p))
    f.push(["warning", "A character repeated 4+ times reduces real entropy."]);
  return f;
}

function secondsHuman(sec) {
  if (sec < 1) return "under a second";
  const years = sec / YEAR;
  if (years >= 1000) {
    if (years >= 1e6) return years.toExponential(1) + " years (effectively uncrackable)";
    return Math.round(years).toLocaleString() + " years";
  }
  const units = [["year", YEAR],["day",86400],["hour",3600],["minute",60],["second",1]];
  for (const [name, size] of units) {
    if (sec >= size) {
      const v = sec / size;
      return v.toFixed(1) + " " + name + (v >= 2 ? "s" : "");
    }
  }
  return "under a second";
}

function auditPassphrase(p) {
  const length = p.length;
  const cl = charClasses(p);
  const charset = charsetSize(cl);
  const entropy = length ? length * Math.log2(charset) : 0;
  const keyspace = length ? Math.pow(charset, length) : 0;

  const findings = [];
  if (length < 8)
    findings.push(["critical", `Only ${length} characters. WPA2 requires 8+; short passphrases are brute-forced in full. Use 12+.`]);
  else if (length < 12)
    findings.push(["warning", `${length} characters is short. 12+ dramatically widens the keyspace.`]);
  findings.push(...detectPatterns(p));

  const hasDict = findings.some((f) => f[0] === "critical" || f[0] === "warning");
  let effective = keyspace;
  if (hasDict) effective = Math.min(keyspace, 1e10);
  const avg = effective / 2;

  const times = {};
  for (const k in WPA2_GUESS_RATES) times[k] = avg / WPA2_GUESS_RATES[k];

  const worst = Math.min(...Object.values(times)); // fastest attacker
  let grade;
  if (findings.some((f) => f[0] === "critical")) grade = "F";
  else if (worst < 3600) grade = "D";
  else if (worst < YEAR) grade = "C";
  else if (worst < 1000 * YEAR) grade = "B";
  else grade = "A";

  return { length, charset, entropy, keyspace, times, worst, grade, findings };
}

/* ---- attack pipeline ---- */
function mutatedHit(low) {
  let stripped = low.replace(/[0-9!@#$._-]+$/,"").replace(/^(the|my)/,"");
  const dele = stripped.replace(/@/g,"a").replace(/4/g,"a").replace(/3/g,"e")
    .replace(/1/g,"i").replace(/!/g,"i").replace(/0/g,"o").replace(/\$/g,"s")
    .replace(/5/g,"s").replace(/7/g,"t");
  for (const w of new Set([...COMMON_PASSWORDS, ...WIFI_CONTEXT_WORDS]))
    if (w.length >= 4 && (stripped.includes(w) || dele.includes(w))) return true;
  return false;
}
function buildAttackPlan(p, seeds) {
  const low = p.toLowerCase();
  seeds = (seeds || []).map((s) => s.trim().toLowerCase()).filter(Boolean);
  const a = auditPassphrase(p);
  const stages = [];
  const known = COMMON_PASSWORDS.has(low);
  stages.push({ name:"Known-password wordlist (rockyou etc.)", ok:known,
    why: known ? "In a public leaked-password list — cracked instantly."
               : "Not in the top leaked passwords (a full list is larger).", n:1.4e7 });
  const mut = mutatedHit(low);
  stages.push({ name:"Mutated wordlist (word + digits/symbols/leet)", ok:mut,
    why: mut ? "Looks like a dictionary word with common mutations — fast."
             : "No obvious base-word-plus-mutation structure.", n:1e10 });
  let tgt = false;
  for (const s of seeds) if (s && low.includes(s)) { tgt = true; break; }
  stages.push({ name:"Targeted wordlist (your personal facts)", ok:tgt,
    why: tgt ? "Contains one of your supplied facts — a targeted list would include it."
             : (seeds.length ? "None of your supplied facts appear in it."
                             : "No facts supplied — add some to test this stage."), n:1e8 });
  stages.push({ name:"Mask / brute force (by length & charset)", ok:true,
    why:`Eventually yes; keyspace ~${a.charset}^${a.length}. See the time estimate.`, n:a.keyspace });
  return stages;
}
function quickTime(sec) {
  if (sec < 1) return "under a second";
  if (sec < 60) return Math.round(sec) + " seconds";
  if (sec < 3600) return Math.round(sec/60) + " minutes";
  if (sec < 86400) return (sec/3600).toFixed(1) + " hours";
  return (sec/86400).toFixed(1) + " days";
}

/* ---- targeted wordlist generator ---- */
const LEET = { a:["a","@","4"], e:["e","3"], i:["i","1","!"], o:["o","0"], s:["s","$","5"], t:["t","7"] };
const SUFFIXES = ["","1","12","123","1234","12345","!","@","#","007","01","99",
  "2020","2021","2022","2023","2024","2025","!1","123!","@123"];
const PREFIXES = ["","the","my"];
function caps(w){ return [...new Set([w.toLowerCase(), w.toUpperCase(), w[0].toUpperCase()+w.slice(1).toLowerCase()])]; }
function leetVariants(w, max=8){
  const lower=w.toLowerCase(), opts=[...lower].map((c)=>LEET[c]||[c]);
  const out=[]; function rec(i,acc){ if(out.length>=max)return; if(i===opts.length){out.push(acc);return;} for(const ch of opts[i]){rec(i+1,acc+ch); if(out.length>=max)return;} }
  rec(0,""); return out;
}
function genWordlist(seeds, {minLen=8,maxLen=63,useLeet=true}={}){
  seeds = seeds.map((s)=>s.trim()).filter(Boolean);
  if(!seeds.length) return [];
  const base=new Set();
  for(const s of seeds){ for(const c of caps(s)){ base.add(c); if(useLeet) for(const v of leetVariants(c)) base.add(v); } }
  const cand=new Set();
  for(const w of base) for(const pre of PREFIXES) for(const suf of SUFFIXES) cand.add(pre+w+suf);
  const orig=[...new Set(seeds.map((s)=>s.toLowerCase()))];
  for(const a of orig) for(const b of orig) if(a!==b) for(const suf of SUFFIXES){
    cand.add(a+b+suf); cand.add(cap1(a)+cap1(b)+suf);
  }
  return [...cand].filter((c)=>c.length>=minLen && c.length<=maxLen).sort();
}
function cap1(w){ return w?w[0].toUpperCase()+w.slice(1):w; }

/* ================= UI ================= */
const $ = (id) => document.getElementById(id);

function seedList() {
  return ($("seeds").value || "").split(/[\n,]+/).map((s)=>s.trim()).filter(Boolean);
}

function gradeColor(g){
  return {A:"#1a9850",B:"#66bd63",C:"#fdae61",D:"#f46d43",F:"#d73027"}[g[0]] || "#888";
}

function runAudit() {
  const p = $("pw").value;
  const out = $("auditResult");
  if (!p) { out.innerHTML = '<p class="muted">Enter a passphrase above.</p>'; return; }
  const a = auditPassphrase(p);
  const seeds = seedList();
  const plan = buildAttackPlan(p, seeds);

  let html = "";
  html += `<div class="grade" style="background:${gradeColor(a.grade)}">${a.grade}</div>`;
  html += `<div class="stat"><span>Length</span><b>${a.length}</b></div>`;
  html += `<div class="stat"><span>Charset / char</span><b>${a.charset}</b></div>`;
  html += `<div class="stat"><span>Entropy (if random)</span><b>${a.entropy.toFixed(1)} bits</b></div>`;

  html += `<h3>Estimated offline crack time</h3><ul class="times">`;
  for (const k in a.times) html += `<li><span>${RATE_LABELS[k]}</span><b>${secondsHuman(a.times[k])}</b></li>`;
  html += `</ul>`;

  if (a.findings.length) {
    html += `<h3>What an attacker exploits</h3><ul class="findings">`;
    for (const [sev,msg] of a.findings) html += `<li class="${sev}">${msg}</li>`;
    html += `</ul>`;
  } else {
    html += `<p class="ok">No obvious weaknesses — only brute force remains (see times above).</p>`;
  }

  html += `<h3>Attack pipeline</h3><p class="muted">An attacker stops at the first stage that works:</p><ol class="stages">`;
  let first = null;
  plan.forEach((st,i)=>{ if(st.ok && first===null) first=i;
    html += `<li class="${st.ok?'hit':'miss'}"><b>${st.ok?'CRACKS IT':'survives'}</b> — ${st.name}<br><span class="muted">${st.why}</span></li>`;
  });
  html += `</ol>`;
  if (first!==null && first<=2) {
    const secs = plan[first].n / WPA2_GUESS_RATES.single_gpu;
    html += `<p class="verdict bad">Verdict: falls at stage ${first+1} (~${quickTime(secs)} on one GPU). Length won't save it.</p>`;
  } else {
    html += `<p class="verdict good">Verdict: survives the wordlist stages; only slow brute force remains.</p>`;
  }
  out.innerHTML = html;
}

function runWordlist() {
  const seeds = ($("wlSeeds").value||"").split(/[\n,]+/).map((s)=>s.trim()).filter(Boolean);
  const out = $("wlResult");
  if (!seeds.length) { out.innerHTML = '<p class="muted">Enter at least one fact (name, street, year, pet...).</p>'; return; }
  const list = genWordlist(seeds, {useLeet: $("wlLeet").checked});
  const preview = list.slice(0, 300);
  out.innerHTML = `<p class="muted">${list.length} candidates generated (showing ${preview.length}). `+
    `These are the guesses a targeted attacker would try against YOU.</p>`+
    `<textarea readonly class="wlout">${preview.join("\n")}</textarea>`+
    `<button id="dl">Download full list (.txt)</button>`;
  $("dl").onclick = () => {
    const blob = new Blob([list.join("\n")], {type:"text/plain"});
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob); a.download = "wordlist.txt"; a.click();
  };
}

function showTab(name) {
  document.querySelectorAll(".tab").forEach((t)=>t.classList.toggle("active", t.dataset.tab===name));
  document.querySelectorAll(".panel").forEach((p)=>p.classList.toggle("active", p.id==="panel-"+name));
}

window.addEventListener("DOMContentLoaded", () => {
  $("pw").addEventListener("input", runAudit);
  $("seeds").addEventListener("input", runAudit);
  $("toggleShow").addEventListener("click", () => {
    const f = $("pw"); f.type = f.type === "password" ? "text" : "password";
    $("toggleShow").textContent = f.type === "password" ? "Show" : "Hide";
  });
  $("wlGen").addEventListener("click", runWordlist);
  document.querySelectorAll(".tab").forEach((t)=>t.addEventListener("click",()=>showTab(t.dataset.tab)));
  if ("serviceWorker" in navigator) navigator.serviceWorker.register("sw.js").catch(()=>{});
});
