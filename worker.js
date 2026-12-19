// LGI Malumfashi: data collection form + private admin page (Cloudflare Worker + D1)
// Secret needed: ADMIN_KEY (the password for /admin). D1 binding: DB.

const LGI_NAME = "Alh. Isma'il Abdulrazaq Tsiga";
const BANKS = ["Access Bank","Citibank","Ecobank","Fidelity Bank","First Bank","First City Monument Bank (FCMB)","Globus Bank","Guaranty Trust Bank (GTB)","Heritage Bank","Jaiz Bank","Keystone Bank","Kuda Bank","Lotus Bank","Moniepoint","Opay","PalmPay","Polaris Bank","Providus Bank","Stanbic IBTC Bank","Standard Chartered","Sterling Bank","SunTrust Bank","TAJBank","Titan Trust Bank","Union Bank","United Bank for Africa (UBA)","Unity Bank","Wema Bank","Zenith Bank"];

const SEC = {
  "Content-Type": "text/html; charset=utf-8",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Cache-Control": "no-store",
};
const json = (obj, status = 200) => new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" } });

const STATE_RE = /^[A-Z]{2}\/\d{2}[A-C]\/\d{3,5}$/;
function clean(b) {
  const s = (v, n) => String(v == null ? "" : v).replace(/\s+/g, " ").trim().slice(0, n);
  const out = {
    state_code: s(b.state_code, 20).toUpperCase().replace(/\s/g, ""),
    name: s(b.name, 90).toUpperCase(),
    inec_no: s(b.inec_no, 30).toUpperCase().replace(/\s/g, ""),
    bank_name: s(b.bank_name, 60),
    account_no: s(b.account_no, 20).replace(/\D/g, ""),
    phone: s(b.phone, 20).replace(/[\s-]/g, ""),
    ppa: s(b.ppa, 120).toUpperCase(),
    email: s(b.email, 120).toLowerCase(),
  };
  if (/^\+?234\d{10}$/.test(out.phone)) out.phone = "0" + out.phone.replace(/^\+?234/, "");
  return out;
}
function check(d) {
  if (!STATE_RE.test(d.state_code)) return "State code looks wrong. Use the format KT/26B/1589.";
  if (!/^[A-Z][A-Z .'-]{2,89}$/.test(d.name)) return "Enter your full name, letters only.";
  if (!/^[A-Z0-9_\/-]{6,30}$/.test(d.inec_no)) return "INEC number looks wrong. Example: KAT_20267087909.";
  if (d.bank_name.length < 2) return "Choose your bank.";
  if (!/^\d{10}$/.test(d.account_no)) return "Account number must be exactly 10 digits.";
  if (!/^0\d{10}$/.test(d.phone)) return "Phone number must be 11 digits, like 08133820482.";
  if (d.ppa.length < 3) return "Enter your place of primary assignment (PPA).";
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(d.email)) return "Enter a valid email address.";
  return "";
}

async function sha(s) { return new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s))); }
async function isAdmin(req, env) {
  const key = req.headers.get("x-admin-key") || "";
  if (!env.ADMIN_KEY || !key) return false;
  const [a, b] = await Promise.all([sha(key), sha(env.ADMIN_KEY)]);
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const p = url.pathname.replace(/\/$/, "") || "/";

    if (p === "/" && req.method === "GET") return new Response(FORM_HTML, { headers: SEC });
    if (p === "/admin" && req.method === "GET") return new Response(ADMIN_HTML, { headers: { ...SEC, "X-Robots-Tag": "noindex" } });
    if (p === "/robots.txt") return new Response("User-agent: *\nDisallow: /\n", { headers: { "Content-Type": "text/plain" } });

    if (p === "/api/submit" && req.method === "POST") {
      let b;
      try { b = await req.json(); } catch { return json({ error: "Bad request." }, 400); }
      if (b.website) return json({ ok: true }); // honeypot
      const d = clean(b);
      const err = check(d);
      if (err) return json({ error: err }, 400);
      try {
        const old = await env.DB.prepare("SELECT id FROM submissions WHERE state_code = ?").bind(d.state_code).first();
        await env.DB.prepare(
          "INSERT INTO submissions (state_code,name,inec_no,bank_name,account_no,phone,ppa,email) VALUES (?,?,?,?,?,?,?,?) " +
          "ON CONFLICT(state_code) DO UPDATE SET name=excluded.name, inec_no=excluded.inec_no, bank_name=excluded.bank_name, account_no=excluded.account_no, phone=excluded.phone, ppa=excluded.ppa, email=excluded.email, updated_at=datetime('now')"
        ).bind(d.state_code, d.name, d.inec_no, d.bank_name, d.account_no, d.phone, d.ppa, d.email).run();
        return json({ ok: true, updated: !!old, data: d });
      } catch (e) {
        return json({ error: "Could not save right now. Please try again." }, 500);
      }
    }

    if (p === "/api/admin/list" && req.method === "POST") {
      if (!(await isAdmin(req, env))) { await new Promise((r) => setTimeout(r, 400)); return json({ error: "Wrong password." }, 401); }
      const { results } = await env.DB.prepare("SELECT id,state_code,name,inec_no,bank_name,account_no,phone,ppa,email,created_at,updated_at FROM submissions ORDER BY id ASC").all();
      return json({ rows: results || [] });
    }
    if (p === "/api/admin/delete" && req.method === "POST") {
      if (!(await isAdmin(req, env))) return json({ error: "Wrong password." }, 401);
      let b; try { b = await req.json(); } catch { return json({ error: "Bad request." }, 400); }
      await env.DB.prepare("DELETE FROM submissions WHERE id = ?").bind(Number(b.id) || 0).run();
      return json({ ok: true });
    }
    return new Response("Not found", { status: 404 });
  },
};

const BANK_OPTIONS = BANKS.map((b) => '<option value="' + b + '">' + b + "</option>").join("");

const STYLE = String.raw`
:root{
  --green:#0a6b3c; --green-dark:#074d2b; --green-soft:#e6f2ec;
  --ink:#15221b; --muted:#5b6b62; --line:#d5ded9; --bg:#f2f5f3; --card:#ffffff; --warn:#a4372a; --gold:#c9a227;
  --font:"Segoe UI",Roboto,"Helvetica Neue",Arial,system-ui,sans-serif;
}
*{box-sizing:border-box;margin:0;padding:0}
html{color-scheme:light}
body{font-family:var(--font);background:var(--bg);color:var(--ink);font-size:16px;line-height:1.5;-webkit-font-smoothing:antialiased}
`;

const FORM_HTML = String.raw`<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>Malumfashi LGA Data Form</title>
<style>` + STYLE + String.raw`
header{background:var(--green);color:#fff;border-bottom:5px solid var(--gold)}
.hd{max-width:640px;margin:0 auto;padding:20px max(16px,env(safe-area-inset-left,0px)) 18px max(16px,env(safe-area-inset-right,0px))}
.eyebrow{font-size:12px;letter-spacing:.12em;text-transform:uppercase;opacity:.85;font-weight:600}
h1{font-size:22px;line-height:1.25;margin-top:6px;font-weight:700}
.wrap{max-width:640px;margin:0 auto;padding:20px max(16px,env(safe-area-inset-left,0px)) 48px max(16px,env(safe-area-inset-right,0px))}
.notice{background:var(--green-soft);border:1px solid #bcd9c9;border-radius:6px;padding:14px 16px;font-size:14.5px;color:var(--green-dark);margin-bottom:18px}
.notice b{display:block;margin-bottom:2px}
.card{background:var(--card);border:1px solid var(--line);border-radius:6px;padding:20px 18px}
.field{margin-bottom:18px}
label{display:block;font-weight:600;font-size:14px;margin-bottom:6px}
label i{color:var(--warn);font-style:normal}
input,select{width:100%;font:inherit;font-size:16px;padding:12px 12px;border:1.5px solid #aebbb4;border-radius:4px;background:#fff;color:var(--ink)}
input:focus,select:focus{outline:3px solid #9fd1b5;border-color:var(--green)}
.hint{font-size:12.5px;color:var(--muted);margin-top:5px}
.bad input,.bad select{border-color:var(--warn)}
.msg{color:var(--warn);font-size:13px;margin-top:5px;display:none}
.bad .msg{display:block}
.hp{position:absolute;left:-9999px;height:0;width:0;overflow:hidden}
button.go{width:100%;background:var(--green);color:#fff;border:0;border-radius:4px;padding:15px;font:inherit;font-weight:700;font-size:16px;cursor:pointer}
button.go:hover{background:var(--green-dark)}
button.go:disabled{opacity:.6;cursor:default}
.err{background:#fbeceb;border:1px solid #e3b4af;color:var(--warn);padding:12px 14px;border-radius:4px;font-size:14px;margin-bottom:16px;display:none}
.done{display:none}
.done h2{font-size:20px;color:var(--green-dark);margin-bottom:6px}
.sum{margin:16px 0;border:1px solid var(--line);border-radius:4px}
.sum div{display:flex;gap:12px;padding:9px 12px;border-bottom:1px solid var(--line);font-size:14.5px}
.sum div:last-child{border-bottom:0}
.sum span{flex:0 0 120px;color:var(--muted)}
.sum b{min-width:0;overflow-wrap:anywhere}
.again{display:block;width:100%;text-align:center;background:#fff;color:var(--green);border:1.5px solid var(--green);border-radius:4px;padding:13px;font:inherit;font-weight:700;cursor:pointer}
footer{max-width:640px;margin:0 auto;padding:0 max(16px,env(safe-area-inset-left,0px)) 30px max(16px,env(safe-area-inset-right,0px));font-size:12.5px;color:var(--muted)}
</style></head><body>
<header><div class="hd">
  <div class="eyebrow">Malumfashi Local Government Area</div>
  <h1>2027 Election Duty: Corps Member Data Form</h1>
</div></header>

<div class="wrap">
  <div class="notice"><b>Who is collecting this</b>
    Your details are collected for the Local Government Inspector (LGI), Malumfashi, <strong>` + "Alh. Isma&#39;il Abdulrazaq Tsiga" + String.raw`</strong>, for the 2027 election. This is not an official INEC website.</div>

  <div id="formCard" class="card">
    <div class="err" id="err"></div>
    <form id="f" novalidate autocomplete="on">
      <div class="hp"><label>Website<input type="text" name="website" id="website" tabindex="-1" autocomplete="off"></label></div>

      <div class="field" data-f="state_code"><label for="state_code">State code <i>*</i></label>
        <input id="state_code" inputmode="text" autocapitalize="characters" placeholder="KT/26B/1589" maxlength="20">
        <div class="hint">If you submit again with the same state code, your earlier entry is replaced.</div>
        <div class="msg">Use the format KT/26B/1589.</div></div>

      <div class="field" data-f="name"><label for="name">Full name <i>*</i></label>
        <input id="name" autocapitalize="characters" autocomplete="name" placeholder="SURNAME FIRST NAME" maxlength="90">
        <div class="msg">Enter your full name, letters only.</div></div>

      <div class="field" data-f="inec_no"><label for="inec_no">INEC number <i>*</i></label>
        <input id="inec_no" autocapitalize="characters" placeholder="KAT_20267087909" maxlength="30">
        <div class="msg">Enter your INEC number, for example KAT_20267087909.</div></div>

      <div class="field" data-f="bank_name"><label for="bank_name">Bank name <i>*</i></label>
        <select id="bank_name"><option value="">Choose your bank</option>` + BANK_OPTIONS + String.raw`<option value="__other">Other bank</option></select>
        <input id="bank_other" placeholder="Type your bank name" maxlength="60" style="display:none;margin-top:8px">
        <div class="msg">Choose your bank.</div></div>

      <div class="field" data-f="account_no"><label for="account_no">Account number <i>*</i></label>
        <input id="account_no" inputmode="numeric" placeholder="10 digits" maxlength="10">
        <div class="msg">Account number must be exactly 10 digits.</div></div>

      <div class="field" data-f="phone"><label for="phone">Phone number <i>*</i></label>
        <input id="phone" type="tel" inputmode="tel" autocomplete="tel" placeholder="08133820482" maxlength="16">
        <div class="msg">Phone number must be 11 digits, like 08133820482.</div></div>

      <div class="field" data-f="ppa"><label for="ppa">PPA (place of primary assignment) <i>*</i></label>
        <input id="ppa" autocapitalize="characters" placeholder="GDSS MALUMFASHI" maxlength="120">
        <div class="msg">Enter your place of primary assignment.</div></div>

      <div class="field" data-f="email"><label for="email">Email address <i>*</i></label>
        <input id="email" type="email" inputmode="email" autocomplete="email" placeholder="name@example.com" maxlength="120">
        <div class="msg">Enter a valid email address.</div></div>

      <button class="go" id="go" type="submit">Submit my details</button>
    </form>
  </div>

  <div id="done" class="card done">
    <h2 id="doneTitle">Details received</h2>
    <p id="doneText">Thank you. Please check that everything below is correct.</p>
    <div class="sum" id="sum"></div>
    <p class="hint" style="margin-bottom:14px">Found a mistake? Fill the form again with the same state code and your earlier entry will be replaced.</p>
    <button class="again" id="again" type="button">Fill the form again</button>
  </div>
</div>
<footer>Your details are used only for the 2027 election duty arrangements of Malumfashi LGA and are seen only by the LGI office.</footer>

<script>
(function(){
  var $=function(i){return document.getElementById(i)};
  var F=["state_code","name","inec_no","bank_name","account_no","phone","ppa","email"];
  var STATE=/^[A-Z]{2}\/\d{2}[A-C]\/\d{3,5}$/;
  function val(id){
    if(id==="bank_name"){var s=$("bank_name").value;return s==="__other"?$("bank_other").value.trim():s;}
    return $(id).value.replace(/\s+/g," ").trim();
  }
  function ok(id,v){
    switch(id){
      case "state_code": return STATE.test(v.toUpperCase().replace(/\s/g,""));
      case "name": return /^[A-Za-z][A-Za-z .'-]{2,89}$/.test(v);
      case "inec_no": return /^[A-Za-z0-9_\/-]{6,30}$/.test(v.replace(/\s/g,""));
      case "bank_name": return v.length>=2;
      case "account_no": return /^\d{10}$/.test(v.replace(/\D/g,""));
      case "phone": var p=v.replace(/[\s-]/g,"");return /^0\d{10}$/.test(p)||/^\+?234\d{10}$/.test(p);
      case "ppa": return v.length>=3;
      case "email": return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(v);
    }
    return true;
  }
  function mark(id,bad){var w=document.querySelector('[data-f="'+id+'"]');if(w)w.classList.toggle("bad",bad);}
  $("bank_name").addEventListener("change",function(){var o=this.value==="__other";$("bank_other").style.display=o?"block":"none";if(o)$("bank_other").focus();});
  $("account_no").addEventListener("input",function(){this.value=this.value.replace(/\D/g,"");});
  F.forEach(function(id){var el=$(id);if(!el)return;el.addEventListener("blur",function(){if(val(id)!=="")mark(id,!ok(id,val(id)));});el.addEventListener("input",function(){var w=document.querySelector('[data-f="'+id+'"]');if(w&&w.classList.contains("bad")&&ok(id,val(id)))mark(id,false);});});
  function showErr(t){var e=$("err");e.textContent=t;e.style.display=t?"block":"none";if(t)e.scrollIntoView({behavior:"smooth",block:"center"});}
  $("f").addEventListener("submit",function(ev){
    ev.preventDefault();showErr("");
    var bad=false;
    F.forEach(function(id){var b=!ok(id,val(id));mark(id,b);if(b&&!bad){bad=true;var t=$(id==="bank_name"&&$("bank_name").value==="__other"?"bank_other":id);t.focus();}});
    if(bad){showErr("Please correct the fields marked in red.");return;}
    var body={website:$("website").value};F.forEach(function(id){body[id]=val(id);});
    var btn=$("go");btn.disabled=true;btn.textContent="Submitting...";
    fetch("/api/submit",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)})
      .then(function(r){return r.json().then(function(j){return{s:r.status,j:j}})})
      .then(function(x){
        btn.disabled=false;btn.textContent="Submit my details";
        if(!x.j.ok){showErr(x.j.error||"Something went wrong. Please try again.");return;}
        var d=x.j.data||body;
        $("doneTitle").textContent=x.j.updated?"Details updated":"Details received";
        $("doneText").textContent=x.j.updated?"Your earlier entry for this state code has been replaced.":"Thank you. Please check that everything below is correct.";
        var L=[["State code","state_code"],["Name","name"],["INEC number","inec_no"],["Bank","bank_name"],["Account number","account_no"],["Phone","phone"],["PPA","ppa"],["Email","email"]];
        var h="";L.forEach(function(p){var d2=document.createElement("div");var s=document.createElement("span");s.textContent=p[0];var b=document.createElement("b");b.textContent=d[p[1]]||"";d2.appendChild(s);d2.appendChild(b);h+=d2.outerHTML;});
        $("sum").innerHTML=h;
        $("formCard").style.display="none";$("done").style.display="block";window.scrollTo(0,0);
      })
      .catch(function(){btn.disabled=false;btn.textContent="Submit my details";showErr("No network. Check your connection and try again.");});
  });
  $("again").addEventListener("click",function(){$("f").reset();$("bank_other").style.display="none";$("done").style.display="none";$("formCard").style.display="block";window.scrollTo(0,0);});
})();
</script>
</body></html>`;

const ADMIN_HTML = String.raw`<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>Malumfashi LGA Admin</title>
<style>` + STYLE + String.raw`
header{background:var(--green);color:#fff;border-bottom:5px solid var(--gold);padding:16px max(16px,env(safe-area-inset-left,0px))}
header h1{font-size:19px}
header p{font-size:13px;opacity:.85}
main{padding:16px max(16px,env(safe-area-inset-left,0px)) 40px;max-width:1200px;margin:0 auto}
.card{background:#fff;border:1px solid var(--line);border-radius:6px;padding:18px}
input{font:inherit;font-size:16px;padding:11px 12px;border:1.5px solid #aebbb4;border-radius:4px;width:100%}
button{font:inherit;font-weight:700;border-radius:4px;padding:11px 16px;border:1.5px solid var(--green);background:var(--green);color:#fff;cursor:pointer}
button.alt{background:#fff;color:var(--green)}
button.del{background:#fff;color:var(--warn);border-color:#d9aaa5;padding:6px 10px;font-size:13px}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:14px}
.row .grow{flex:1 1 200px;min-width:0}
.err{color:var(--warn);font-size:14px;margin-top:10px}
#app{display:none}
.stat{font-size:14px;color:var(--muted)}
.tw{overflow-x:auto;border:1px solid var(--line);border-radius:6px;background:#fff}
table{border-collapse:collapse;width:100%;min-width:980px;font-size:13.5px}
th,td{padding:9px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
th{background:var(--green-soft);color:var(--green-dark);position:sticky;top:0;font-size:12px;text-transform:uppercase;letter-spacing:.04em}
td.m{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:13px}
</style></head><body>
<header><h1>Malumfashi LGA: Corps Member Data</h1><p>Private admin page</p></header>
<main>
  <div class="card" id="login" style="max-width:420px">
    <p style="margin-bottom:10px;font-weight:600">Enter the admin password</p>
    <input id="pw" type="password" autocomplete="current-password" placeholder="Password">
    <div class="row" style="margin:12px 0 0"><button id="enter">Open</button></div>
    <div class="err" id="lerr"></div>
  </div>

  <div id="app">
    <div class="row">
      <div class="grow"><input id="q" placeholder="Search name, state code, PPA, phone..."></div>
      <button id="csv">Download CSV</button>
      <button id="pdf" class="alt">Download PDF</button>
      <button id="refresh" class="alt">Refresh</button>
    </div>
    <p class="stat" id="stat" style="margin-bottom:10px"></p>
    <div class="err" id="aerr"></div>
    <div class="tw"><table><thead><tr>
      <th>S/N</th><th>State code</th><th>Name</th><th>INEC no.</th><th>Bank</th><th>Account no.</th><th>Phone</th><th>PPA</th><th>Email</th><th></th>
    </tr></thead><tbody id="tb"></tbody></table></div>
  </div>
</main>
<script src="https://cdnjs.cloudflare.com/ajax/libs/jspdf/2.5.1/jspdf.umd.min.js"></script>
<script src="https://cdnjs.cloudflare.com/ajax/libs/jspdf-autotable/3.5.31/jspdf.plugin.autotable.min.js"></script>
<script>
(function(){
  var $=function(i){return document.getElementById(i)};
  var KEY="",ROWS=[];
  try{KEY=sessionStorage.getItem("lgikey")||"";}catch(e){}
  function api(path,body){return fetch(path,{method:"POST",headers:{"Content-Type":"application/json","x-admin-key":KEY},body:JSON.stringify(body||{})}).then(function(r){return r.json().then(function(j){return{s:r.status,j:j}})});}
  function load(){
    $("aerr").textContent="";
    return api("/api/admin/list").then(function(x){
      if(x.s===401){try{sessionStorage.removeItem("lgikey");}catch(e){}KEY="";$("app").style.display="none";$("login").style.display="block";$("lerr").textContent="Wrong password.";return;}
      ROWS=x.j.rows||[];$("login").style.display="none";$("app").style.display="block";render();
    }).catch(function(){$("lerr").textContent="No network. Try again.";$("aerr").textContent="No network. Try again.";});
  }
  function filtered(){
    var q=$("q").value.trim().toLowerCase();
    if(!q)return ROWS;
    return ROWS.filter(function(r){return[r.state_code,r.name,r.inec_no,r.bank_name,r.account_no,r.phone,r.ppa,r.email].join(" ").toLowerCase().indexOf(q)>-1;});
  }
  function cell(tr,t,cls){var td=document.createElement("td");td.textContent=t;if(cls)td.className=cls;tr.appendChild(td);}
  function render(){
    var rows=filtered(),tb=$("tb");tb.textContent="";
    rows.forEach(function(r){
      var tr=document.createElement("tr");
      cell(tr,String(ROWS.indexOf(r)+1));cell(tr,r.state_code,"m");cell(tr,r.name);cell(tr,r.inec_no,"m");cell(tr,r.bank_name);cell(tr,r.account_no,"m");cell(tr,r.phone,"m");cell(tr,r.ppa);cell(tr,r.email);
      var td=document.createElement("td");var b=document.createElement("button");b.className="del";b.textContent="Delete";
      b.addEventListener("click",function(){
        if(b.dataset.sure!=="1"){b.dataset.sure="1";b.textContent="Tap again to delete";setTimeout(function(){b.dataset.sure="";b.textContent="Delete";},3000);return;}
        api("/api/admin/delete",{id:r.id}).then(load);
      });
      td.appendChild(b);tr.appendChild(td);tb.appendChild(tr);
    });
    $("stat").textContent=ROWS.length+" submitted"+(rows.length!==ROWS.length?" ("+rows.length+" shown)":"");
  }
  function stamp(){var d=new Date();return d.getFullYear()+"-"+("0"+(d.getMonth()+1)).slice(-2)+"-"+("0"+d.getDate()).slice(-2);}
  function save(blob,name){var a=document.createElement("a");a.href=URL.createObjectURL(blob);a.download=name;document.body.appendChild(a);a.click();a.remove();setTimeout(function(){URL.revokeObjectURL(a.href);},4000);}
  var HEAD=["S/N","State Code","Name","INEC No","Bank Name","Account No","Phone No","PPA","Email"];
  function line(r,i){return[String(i+1),r.state_code,r.name,r.inec_no,r.bank_name,r.account_no,r.phone,r.ppa,r.email];}
  $("csv").addEventListener("click",function(){
    var rows=filtered();
    function esc(v,txt){v=String(v==null?"":v).replace(/"/g,'""');return txt?'="'+v+'"':'"'+v+'"';}
    var out=[HEAD.map(function(h){return esc(h)}).join(",")];
    rows.forEach(function(r){var l=line(r,ROWS.indexOf(r));out.push(l.map(function(v,k){return esc(v,k===5||k===6);}).join(","));});
    save(new Blob(["\ufeff"+out.join("\r\n")],{type:"text/csv;charset=utf-8"}),"malumfashi-lga-corps-members-"+stamp()+".csv");
  });
  $("pdf").addEventListener("click",function(){
    if(!window.jspdf||!window.jspdf.jsPDF){$("aerr").textContent="PDF tool did not load. Check your network and refresh.";return;}
    var rows=filtered();
    var doc=new window.jspdf.jsPDF({orientation:"landscape",unit:"pt",format:"a4"});
    doc.setFontSize(14);doc.text("Malumfashi LGA: Corps Member Data (2027 Election)",40,38);
    doc.setFontSize(9.5);doc.text("Collected for LGI Malumfashi, Alh. Isma'il Abdulrazaq Tsiga   |   "+rows.length+" entries   |   "+stamp(),40,54);
    doc.autoTable({head:[HEAD],body:rows.map(function(r){return line(r,ROWS.indexOf(r));}),startY:66,theme:"grid",styles:{fontSize:8,cellPadding:3,overflow:"linebreak"},headStyles:{fillColor:[10,107,60],textColor:255},columnStyles:{0:{cellWidth:28}},margin:{left:40,right:40},
      didDrawPage:function(d){doc.setFontSize(8);doc.text("Page "+doc.internal.getNumberOfPages(),doc.internal.pageSize.getWidth()-70,doc.internal.pageSize.getHeight()-18);}});
    doc.save("malumfashi-lga-corps-members-"+stamp()+".pdf");
  });
  $("q").addEventListener("input",render);
  $("refresh").addEventListener("click",load);
  $("enter").addEventListener("click",function(){KEY=$("pw").value;try{sessionStorage.setItem("lgikey",KEY);}catch(e){}$("lerr").textContent="";load();});
  $("pw").addEventListener("keydown",function(e){if(e.key==="Enter")$("enter").click();});
  if(KEY)load();
})();
</script>
</body></html>`;
