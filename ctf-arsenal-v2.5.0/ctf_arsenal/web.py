"""Local web dashboard for CTF Arsenal."""
from __future__ import annotations

import asyncio
import io
import json
import shutil
import uuid
import zipfile
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import HTMLResponse, Response
from starlette.concurrency import run_in_threadpool

from .analyzer import analyze_file
from .source_analyzer import analyze_source_bundle, MAX_SOURCE_BYTES, MAX_EVIDENCE_BYTES
from .tools import tool_inventory
from .strategies import search_strategies, get_strategy, categories, verify_strategy
from .symbolic import symbolic_inventory, solve_smt2_file, angr_find_stdin

BASE_DIR = Path(__file__).resolve().parent.parent
RUNS_DIR = Path.home() / ".local" / "share" / "ctf-arsenal" / "runs"
RUNS_DIR.mkdir(parents=True, exist_ok=True)
MAX_UPLOAD_BYTES = 512 * 1024 * 1024
ANALYSIS_SEMAPHORE = asyncio.Semaphore(2)

app = FastAPI(title="CTF Arsenal", version="2.5.0", docs_url="/api/docs", redoc_url=None)

HTML = r'''<!doctype html>
<html lang="it"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>CTF Arsenal · Investigation Workbench</title>
<style>
:root{color-scheme:dark;--bg:#070b0d;--surface:#0c1315;--panel:#101a1c;--panel2:#0a1214;--line:#243633;--text:#e7f0eb;--muted:#91a39a;--accent:#39e66e;--accent2:#f2b84b;--accent-contrast:#041109;--accent-soft:rgba(57,230,110,.12);--blue:var(--accent);--green:var(--accent);--amber:var(--accent2);--red:#ff6574;--shadow:0 16px 42px #0008}
*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;min-height:100vh;background:radial-gradient(ellipse at 82% -10%,color-mix(in srgb,var(--accent) 15%,transparent),transparent 40%),radial-gradient(ellipse at 0% 50%,#11211d 0,transparent 35%),var(--bg);color:var(--text);font:14px/1.5 Inter,ui-sans-serif,system-ui,-apple-system,Segoe UI,sans-serif;transition:background .25s ease}
button,input,select{font:inherit}button{border:1px solid transparent;border-radius:9px;padding:10px 14px;font-weight:700;background:var(--accent);color:var(--accent-contrast);cursor:pointer;transition:transform .15s,border-color .15s,filter .15s}button:hover{filter:brightness(1.08);transform:translateY(-1px)}button:disabled{opacity:.5;cursor:wait;transform:none}.primary{background:linear-gradient(135deg,var(--accent),color-mix(in srgb,var(--accent) 70%,white));box-shadow:0 0 22px color-mix(in srgb,var(--accent) 22%,transparent)}.secondary{background:#172321;color:var(--text);border-color:var(--line)}.ghost{background:transparent;color:var(--text);border-color:var(--line)}
.topbar{height:78px;display:flex;align-items:center;justify-content:space-between;padding:0 28px;border-bottom:1px solid #263732;background:rgba(5,10,11,.88);backdrop-filter:blur(16px);position:sticky;top:0;z-index:20}.brand{display:flex;align-items:center;gap:13px;min-width:0}.brand-mark{width:48px;height:48px;display:grid;place-items:center;border:1px solid var(--accent);border-radius:14px;color:var(--accent);font-size:25px;background:var(--accent-soft);box-shadow:0 0 22px color-mix(in srgb,var(--accent) 15%,transparent)}.brand h1{font-size:22px;letter-spacing:.02em;margin:0;font-weight:800}.brand h1 span{color:var(--accent)}.brand .sub{font-size:11px;letter-spacing:.12em;text-transform:uppercase;color:var(--muted);margin:1px 0}.top-actions{display:flex;gap:9px;align-items:center}.icon-btn{width:40px;height:40px;padding:0;background:#101b19;color:var(--text);border:1px solid var(--line);font-size:17px}.live-state{display:flex;align-items:center;gap:8px;color:#b6c8be;font-size:12px;padding:8px 11px;border:1px solid var(--line);border-radius:99px;background:#0d1715;margin-right:8px}.live-dot{height:8px;width:8px;border-radius:100%;background:var(--accent);box-shadow:0 0 12px var(--accent)}
.app-layout{display:grid;grid-template-columns:236px minmax(0,1fr);min-height:calc(100vh - 78px)}.sidebar{border-right:1px solid #20302b;background:rgba(7,13,13,.82);padding:22px 14px;display:flex;flex-direction:column;gap:20px}.nav-label{font-size:10px;letter-spacing:.16em;color:#65776e;text-transform:uppercase;padding:0 12px 7px}.nav-list{display:grid;gap:5px}.nav-item{width:100%;text-align:left;display:flex;align-items:center;gap:12px;background:transparent;color:#becbc4;border:1px solid transparent;padding:12px;border-radius:9px;font-weight:600}.nav-item .nav-icon{font-size:17px;width:22px;text-align:center;color:#91a49a}.nav-item:hover{background:#101b18;border-color:#263b32;transform:none}.nav-item.active{color:var(--text);background:linear-gradient(90deg,var(--accent-soft),rgba(8,20,15,.2));border-color:color-mix(in srgb,var(--accent) 36%,transparent);box-shadow:inset 3px 0 var(--accent)}.nav-item.active .nav-icon{color:var(--accent)}.sidebar-bottom{margin-top:auto;border:1px solid var(--line);border-radius:12px;padding:13px;background:#0c1513}.sidebar-bottom strong{display:flex;align-items:center;gap:8px;font-size:12px}.sidebar-bottom p{color:var(--muted);font-size:11px;margin:6px 0 0}.workspace{min-width:0;padding:27px clamp(16px,2.4vw,36px) 42px;max-width:1700px;width:100%;margin:0 auto}.top{display:flex;justify-content:space-between;align-items:center;gap:12px}.page{display:none;animation:fadein .18s ease}.page.active{display:block}@keyframes fadein{from{opacity:.65;transform:translateY(4px)}to{opacity:1;transform:none}}.page-heading{display:flex;justify-content:space-between;align-items:flex-end;gap:18px;margin-bottom:20px}.page-heading h2{font-size:27px;line-height:1.15;margin:0 0 5px}.eyebrow{font-size:10px;letter-spacing:.18em;text-transform:uppercase;color:var(--accent);font-weight:800}.page-heading p{color:var(--muted);margin:0}.hero{position:relative;overflow:hidden;padding:28px 30px;border:1px solid color-mix(in srgb,var(--accent) 36%,var(--line));border-radius:17px;background:linear-gradient(110deg,rgba(8,28,18,.97),rgba(11,20,20,.96) 58%,rgba(24,22,14,.9));box-shadow:var(--shadow);margin-bottom:18px}.hero:after{content:"";position:absolute;right:-40px;top:-95px;width:390px;height:300px;border:1px solid color-mix(in srgb,var(--accent) 20%,transparent);border-radius:50%;box-shadow:0 0 0 25px color-mix(in srgb,var(--accent) 4%,transparent),0 0 0 55px color-mix(in srgb,var(--accent) 3%,transparent);pointer-events:none}.hero h2{font-size:29px;margin:7px 0}.hero p{color:#a6b8ad;max-width:620px;margin:0 0 16px}.hero-actions{display:flex;gap:9px;flex-wrap:wrap;position:relative;z-index:1}.dashboard-grid{display:grid;grid-template-columns:minmax(0,1.55fr) minmax(280px,.9fr);gap:16px}.quick-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}.quick-card{display:flex;align-items:center;gap:12px;text-align:left;background:#0b1413;color:var(--text);border:1px solid var(--line);padding:15px;min-height:78px}.quick-card:hover{border-color:var(--accent);background:var(--accent-soft)}.quick-card .qicon{width:38px;height:38px;display:grid;place-items:center;border-radius:10px;background:var(--accent-soft);color:var(--accent);font-size:19px}.quick-card b{display:block;font-size:13px}.quick-card small{display:block;color:var(--muted);font-weight:400;margin-top:2px}.panel{background:linear-gradient(145deg,rgba(17,28,27,.98),rgba(10,18,18,.98));border:1px solid var(--line);border-radius:14px;padding:18px;margin:14px 0;box-shadow:0 12px 35px #0005}.panel h2{font-size:16px;margin:0 0 11px;display:flex;align-items:center;gap:9px}.panel h2:before{content:"";height:17px;width:3px;border-radius:4px;background:var(--accent);display:inline-block}.panel-head{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:12px}.panel-head h2{margin:0}.muted{color:var(--muted)}.small{font-size:12px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:11px}.stat{background:var(--panel2);border:1px solid var(--line);border-radius:10px;padding:12px;min-width:0}.stat b{display:block;font-size:10px;color:var(--muted);text-transform:uppercase;letter-spacing:.09em}.stat span{display:block;margin-top:4px;overflow-wrap:anywhere}.pill{display:inline-block;background:color-mix(in srgb,var(--accent) 10%,#101a18);border:1px solid color-mix(in srgb,var(--accent) 24%,var(--line));color:#d8e6dd;border-radius:999px;padding:3px 9px;margin:3px 4px 3px 0;font-size:11px}.activity-list{display:grid;gap:0}.activity-row{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:10px 0;border-bottom:1px solid #21302a;font-size:12px}.activity-row:last-child{border-bottom:0}.activity-main{display:flex;align-items:center;gap:9px;min-width:0}.activity-dot{width:7px;height:7px;border-radius:50%;background:var(--accent);flex:none}.activity-name{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.empty-state{border:1px dashed #30463b;border-radius:10px;padding:18px;text-align:center;color:var(--muted);font-size:12px}
.upload{border:1.5px dashed color-mix(in srgb,var(--accent) 55%,#53665a);border-radius:13px;padding:27px 18px;text-align:center;background:radial-gradient(ellipse at top, color-mix(in srgb,var(--accent) 9%,transparent),transparent 70%),#091211}.upload strong{display:block;font-size:17px;margin-bottom:4px}.upload .upload-symbol{font-size:30px;color:var(--accent);margin-bottom:5px}.upload input[type=file]{display:block;max-width:100%;margin:15px auto;color:var(--muted)}.analysis-grid{display:grid;grid-template-columns:1fr 1fr;gap:15px}.analysis-grid .panel{margin:0}.analysis-grid .upload{min-height:190px;display:flex;flex-direction:column;justify-content:center}.form-note{font-size:12px;color:var(--muted);margin:0 0 14px}.form-actions{display:flex;align-items:center;justify-content:center;gap:9px;flex-wrap:wrap;margin-top:14px}.finding{padding:12px 13px;border-left:3px solid var(--accent);background:#0b1513;border-radius:7px;margin:9px 0}.finding.high{border-color:var(--red)}.finding.warning{border-color:var(--accent2)}.finding.info{border-color:var(--accent)}.cmd{background:#080f0e;border:1px solid #263832;border-radius:9px;padding:12px;margin:10px 0;overflow-wrap:anywhere}.cmd code,pre{font:12px/1.55 ui-monospace,SFMono-Regular,Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere;color:#c7d9ce}.cmdhead{display:flex;justify-content:space-between;gap:8px;align-items:center;margin-bottom:6px}.copy{padding:5px 9px;font-size:11px;background:#1a2a23;color:#e3eee6;border:1px solid #2e4639}.result{margin-top:8px}.result pre{max-height:230px;overflow:auto;background:#080e0d;padding:12px;border-radius:8px}.cols{display:grid;grid-template-columns:1fr 1fr;gap:14px}.hidden{display:none!important}.bar{height:5px;background:#26344b;border-radius:9px;overflow:hidden}.bar>i{display:block;height:100%;width:35%;background:var(--accent);animation:move 1.1s infinite alternate}@keyframes move{to{width:90%}}a{color:var(--accent)}.footer{color:#64766c;text-align:center;padding:25px;font-size:11px}.tool-chip{display:inline-flex;align-items:center;gap:7px;margin:3px 5px 3px 0;padding:6px 9px;border-radius:8px;border:1px solid var(--line);background:#0b1512;font-size:11px}.tool-chip:before{content:"";height:7px;width:7px;border-radius:50%;background:var(--accent)}.tool-chip.missing:before{background:#69756f}.section-note{color:var(--muted);font-size:12px;margin:-3px 0 14px}.theme-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-top:16px}.theme-choice{display:flex;align-items:center;gap:12px;text-align:left;background:#0a1311;color:var(--text);border:1px solid var(--line);padding:13px;border-radius:11px;min-height:70px}.theme-choice[aria-pressed="true"]{border-color:var(--accent);box-shadow:0 0 0 1px var(--accent),0 0 20px var(--accent-soft);background:var(--accent-soft)}.swatches{display:flex;gap:3px}.swatch{width:13px;height:34px;border-radius:5px;background:var(--swatch);box-shadow:0 0 12px color-mix(in srgb,var(--swatch) 30%,transparent)}.theme-choice b{display:block;font-size:12px}.theme-choice small{display:block;color:var(--muted);font-weight:400;margin-top:2px}.custom-color{display:flex;align-items:center;gap:12px;background:#0b1412;border:1px solid var(--line);border-radius:11px;padding:14px;margin-top:16px;flex-wrap:wrap}.custom-color input{width:46px;height:38px;border:0;background:transparent;padding:0;cursor:pointer}.custom-color label{font-size:12px;color:var(--muted);flex:1}.search-fields{display:grid;grid-template-columns:1fr 1fr;gap:12px}.search-fields input,.search-fields select,input[type=text],input[type=number],input[type=search]{padding:10px;border-radius:8px;background:#08110f;color:var(--text);border:1px solid var(--line)}summary{cursor:pointer}details.finding{padding-top:10px;padding-bottom:10px}pre{background:#080f0e;border:1px solid var(--line);border-radius:9px;padding:12px;max-height:300px;overflow:auto}.footer{border-top:1px solid #1c2a25;margin-top:25px}
@media(max-width:980px){.app-layout{grid-template-columns:190px minmax(0,1fr)}.dashboard-grid{grid-template-columns:1fr}.sidebar{padding:18px 10px}.workspace{padding:22px 16px}}
@media(max-width:720px){.topbar{height:auto;min-height:70px;padding:11px 14px}.brand h1{font-size:18px}.brand .sub{font-size:9px}.live-state{display:none}.app-layout{display:block}.sidebar{position:sticky;top:70px;z-index:15;border-right:0;border-bottom:1px solid var(--line);padding:7px 9px;overflow-x:auto;display:block}.nav-label,.sidebar-bottom{display:none}.nav-list{display:flex;gap:5px;min-width:max-content}.nav-item{width:auto;padding:9px 11px;font-size:12px}.nav-item .nav-icon{width:auto}.workspace{padding:19px 12px 30px}.analysis-grid,.cols,.search-fields{grid-template-columns:1fr}.page-heading{align-items:flex-start;flex-direction:column}.hero{padding:22px 18px}.hero h2{font-size:24px}.quick-grid{grid-template-columns:1fr 1fr}}
@media(max-width:430px){.quick-grid{grid-template-columns:1fr}.top-actions .top-new{display:none}.brand-mark{height:40px;width:40px}.page-heading h2{font-size:23px}}
</style></head><body data-theme="green">
<header class="topbar"><div class="brand"><div class="brand-mark">♜</div><div><h1>CTF <span>Arsenal</span></h1><p class="sub">Cybersecurity · Reverse · Forensics · Crypto</p></div></div><div class="top-actions"><div class="live-state"><span class="live-dot"></span><span id="headerStatus">Sistema operativo</span></div><button class="icon-btn top-new" title="Nuova analisi" data-nav="analysis">＋</button><button class="icon-btn" title="Impostazioni" data-nav="settings">⚙</button></div></header>
<div class="app-layout"><aside class="sidebar"><div><div class="nav-label">Workspace</div><nav class="nav-list" aria-label="Navigazione principale">
<button class="nav-item active" data-nav="dashboard"><span class="nav-icon">▦</span>Dashboard</button>
<button class="nav-item" data-nav="analysis"><span class="nav-icon">⌕</span>Nuova analisi</button>
<button class="nav-item" data-nav="tools"><span class="nav-icon">⌘</span>Strumenti</button>
<button class="nav-item" data-nav="knowledge"><span class="nav-icon">▤</span>Knowledge Base</button>
<button class="nav-item" data-nav="settings"><span class="nav-icon">⚙</span>Impostazioni</button>
</nav></div><div class="sidebar-bottom"><strong><span class="live-dot"></span> Workstation pronta</strong><p>Ambiente di analisi · Kali Linux</p></div></aside>
<main class="workspace">
<section class="page active" id="page-dashboard" data-page="dashboard">
<div class="page-heading"><div><div class="eyebrow">Investigation workspace</div><h2>Panoramica</h2><p>Il tuo ambiente per analizzare challenge e artefatti digitali.</p></div><button class="primary" data-nav="analysis">＋ Nuova analisi</button></div>
<div class="hero"><div class="eyebrow">CTF Arsenal Workbench</div><h2>Analizza. Esplora. Verifica.</h2><p>Carica challenge, esamina codice sorgente, individua indizi e costruisci una strategia di risoluzione riproducibile.</p><div class="hero-actions"><button class="primary" data-nav="analysis">Avvia una nuova analisi</button><button class="secondary" data-nav="knowledge">Apri Knowledge Base</button></div></div>
<div class="dashboard-grid"><div>
<section class="panel"><div class="panel-head"><h2>Accesso rapido</h2><span class="pill">Workspace</span></div><div class="quick-grid">
<button class="quick-card" data-nav="analysis"><span class="qicon">⬆</span><span><b>Analisi file</b><small>Immagini, video, PCAP, archivi</small></span></button>
<button class="quick-card" data-nav="analysis"><span class="qicon">⌘</span><span><b>Analisi sorgenti</b><small>Codice, ciphertext e recupero chiavi</small></span></button>
<button class="quick-card" data-nav="tools"><span class="qicon">∑</span><span><b>Solver simbolico</b><small>angr e constraint solving</small></span></button>
<button class="quick-card" data-nav="knowledge"><span class="qicon">▤</span><span><b>Strategie CTF</b><small>Procedure, comandi e verifiche</small></span></button>
</div></section>
<section class="panel"><div class="panel-head"><h2>Attività recenti</h2><span class="muted small">Questo browser</span></div><div id="recentActivity" class="activity-list"><div class="empty-state">Le analisi completate appariranno qui.</div></div></section>
</div><div>
<section class="panel"><h2>Strumenti disponibili</h2><p class="section-note">Rilevamento dei tool presenti nell'ambiente.</p><div id="dashboardToolList" class="muted small">Controllo strumenti…</div><button class="secondary" style="margin-top:12px" data-nav="tools">Apri strumenti</button></section>
<section class="panel"><h2>Tipi di challenge</h2><div class="pill">Cryptography</div><div class="pill">Reverse engineering</div><div class="pill">Steganography</div><div class="pill">Digital forensics</div><div class="pill">Network analysis</div><div class="pill">Multimedia</div></section>
</div></div>
</section>
<section class="page" id="page-analysis" data-page="analysis">
<div class="page-heading"><div><div class="eyebrow">Challenge intake</div><h2>Nuova analisi</h2><p>Carica un artefatto singolo o i file correlati di una challenge.</p></div></div>
<div class="analysis-grid">
<section class="panel"><h2>Analisi di un artefatto</h2><p class="form-note">Triage automatico di immagini, video, audio, PCAP, PDF, archivi, disk image, memory dump e documenti Office.</p><form id="uploadForm"><div class="upload"><div class="upload-symbol">⇧</div><strong>Seleziona un file da analizzare</strong><span class="muted small">Un file per volta · fino a 512 MiB</span><input id="sample" name="file" type="file" required><button class="primary" id="submitBtn">Avvia analisi automatica</button></div></form><div id="progress" class="hidden" style="margin-top:13px"><div class="bar"><i></i></div><p class="muted small">Analisi in corso…</p></div><p id="statusText" class="muted small"></p></section>
<section class="panel"><h2>Analisi sorgenti + ciphertext</h2><p class="form-note">Carica insieme uno o più sorgenti Python e i relativi output. Il motore ricostruisce le trasformazioni, cerca seed/chiavi deboli e prova gli attacchi supportati. Il codice non viene eseguito.</p><form id="sourceForm"><div class="upload"><div class="upload-symbol">⌘</div><strong>Seleziona i file della challenge</strong><span class="muted small">AES.py · output.txt · parametri e allegati</span><input id="sourceFiles" name="files" type="file" multiple required><button class="primary" id="sourceSubmitBtn">Analizza sorgenti</button></div></form><div id="sourceProgress" class="hidden" style="margin-top:13px"><div class="bar"><i></i></div><p class="muted small">Analisi del codice e ricerca chiavi in corso…</p></div><p id="sourceStatus" class="muted small"></p></section>
</div>
<div id="sourceOutput" class="hidden"></div>
<section id="output" class="hidden"></section>
</section>
<section class="page" id="page-tools" data-page="tools">
<div class="page-heading"><div><div class="eyebrow">Toolbox</div><h2>Strumenti</h2><p>Solver, inventario dei componenti e diagnostica dell'ambiente.</p></div></div>
<section class="panel" id="symbolicTools"><h2>Symbolic execution e constraint solving</h2><p class="section-note">Esplora percorsi di esecuzione e risolvi vincoli per challenge autorizzate. angr analizza il binario in emulazione e non lo avvia come processo host.</p><div id="symbolicInventory" class="muted small">Controllo componenti…</div>
<div class="cols" style="margin-top:14px"><form id="smtForm"><b>Risolvi file SMT-LIB2</b><p class="form-note">Il file contiene vincoli formalizzati.</p><input type="file" id="smtFile" accept=".smt2,.smt" required><br><button class="primary" type="submit">Risolvi vincoli</button><pre id="smtResult" class="hidden"></pre></form>
<form id="angrForm"><b>Analizza binario con angr</b><p class="form-note">Input simbolico su stdin; imposta testo di successo oppure indirizzo.</p><input type="file" id="angrFile" required><p class="small muted">Lunghezza stdin <input id="angrLength" type="number" min="1" max="256" value="32" style="width:75px"> · Timeout <input id="angrTimeout" type="number" min="1" max="300" value="30" style="width:75px"> s</p><input id="angrFindText" type="text" value="Correct" placeholder="Testo successo stdout" style="width:100%;margin:8px 0"><br><button class="primary" type="submit">Avvia analisi simbolica</button><pre id="angrResult" class="hidden"></pre></form></div></section>
<section class="panel"><div class="panel-head"><h2>Inventario strumenti</h2><button class="secondary" id="refreshTools">Aggiorna</button></div><div id="toolList" class="muted small">Caricamento…</div></section>
<section class="panel"><h2>Workspace</h2><span class="pill">Analisi automatica</span><span class="pill">Input in sola lettura</span><span class="pill">Report riproducibili</span><p class="section-note" style="margin-top:10px">Gli output derivati vengono scritti nel workspace del job. Gli archivi sono inventariati, non estratti automaticamente. Le symbol table di Volatility devono essere locali.</p></section>
</section>
<section class="page" id="page-knowledge" data-page="knowledge">
<div class="page-heading"><div><div class="eyebrow">Reference library</div><h2>Knowledge Base</h2><p>Strategie, spiegazioni operative, comandi e criteri di verifica.</p></div></div>
<section class="panel" id="strategyCatalog"><h2>Playbook strategie CTF</h2><p class="section-note">Cerca tecniche per categoria, consulta spiegazioni e workflow, copia i comandi e verifica localmente i prerequisiti.</p>
<div class="search-fields"><div class="stat"><b>Ricerca</b><input id="strategyQuery" type="search" placeholder="es. pcap, rsa, LSB, angr, hash" style="width:100%;margin-top:7px"></div><div class="stat"><b>Categoria</b><select id="strategyCategory" style="width:100%;margin-top:7px"><option value="">Tutte le categorie</option></select></div></div>
<div id="strategyResults" style="margin-top:14px"><p class="muted">Caricamento catalogo…</p></div><p id="strategyStatus" class="muted small"></p></section>
</section>
<section class="page" id="page-settings" data-page="settings">
<div class="page-heading"><div><div class="eyebrow">Personalizzazione</div><h2>Impostazioni</h2><p>Scegli il colore principale dell'interfaccia. La preferenza resta salvata in questo browser.</p></div></div>
<section class="panel"><h2>Colore dell'interfaccia</h2><p class="section-note">Seleziona una palette oppure imposta un colore personalizzato. Il cambiamento viene applicato immediatamente.</p>
<div class="theme-grid" id="themeChoices">
<button class="theme-choice" data-theme-choice="green" aria-pressed="true"><span class="swatches"><i class="swatch" style="--swatch:#39e66e"></i><i class="swatch" style="--swatch:#f2b84b"></i></span><span><b>Verde Arsenal</b><small>Neon verde e ambra</small></span></button>
<button class="theme-choice" data-theme-choice="amber" aria-pressed="false"><span class="swatches"><i class="swatch" style="--swatch:#ffb547"></i><i class="swatch" style="--swatch:#ff6b45"></i></span><span><b>Amber Ops</b><small>Ambra e arancio</small></span></button>
<button class="theme-choice" data-theme-choice="cyan" aria-pressed="false"><span class="swatches"><i class="swatch" style="--swatch:#35d8d0"></i><i class="swatch" style="--swatch:#7da9ff"></i></span><span><b>Cyan Matrix</b><small>Turchese e blu</small></span></button>
<button class="theme-choice" data-theme-choice="violet" aria-pressed="false"><span class="swatches"><i class="swatch" style="--swatch:#ad83ff"></i><i class="swatch" style="--swatch:#f078b5"></i></span><span><b>Violet Trace</b><small>Viola e magenta</small></span></button>
<button class="theme-choice" data-theme-choice="red" aria-pressed="false"><span class="swatches"><i class="swatch" style="--swatch:#ff6574"></i><i class="swatch" style="--swatch:#ffb44c"></i></span><span><b>Crimson Alert</b><small>Rosso e ambra</small></span></button>
<button class="theme-choice" data-theme-choice="blue" aria-pressed="false"><span class="swatches"><i class="swatch" style="--swatch:#63a8ff"></i><i class="swatch" style="--swatch:#53e0bb"></i></span><span><b>Ice Protocol</b><small>Blu glaciale e menta</small></span></button>
</div>
<div class="custom-color"><input id="customAccent" type="color" value="#39e66e" aria-label="Scegli un colore personalizzato"><label for="customAccent"><b>Colore personalizzato</b><br>Usa il selettore per scegliere qualsiasi colore principale.</label><button class="secondary" id="applyCustomTheme">Applica colore</button></div>
<div class="panel" style="margin:18px 0 0;background:#080f0d"><div class="panel-head"><h2>Anteprima</h2><span class="pill">Live preview</span></div><p class="muted small">Così appariranno pulsanti, bordi e indicatori con il colore selezionato.</p><div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap"><button class="primary">Azione principale</button><button class="secondary">Azione secondaria</button><span class="pill">Indicatore</span><span style="color:var(--accent);font-weight:700">● Stato operativo</span></div></div>
</section>
</section>
<div class="footer">CTF Arsenal · Investigation Workbench · Progettato per Kali Linux</div>
</main></div>
<script>
const $=s=>document.querySelector(s), esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const THEME_KEY='ctf-arsenal-theme-v1', RECENT_KEY='ctf-arsenal-recent-v1';
const THEMES={green:{accent:'#39e66e',accent2:'#f2b84b'},amber:{accent:'#ffb547',accent2:'#ff6b45'},cyan:{accent:'#35d8d0',accent2:'#7da9ff'},violet:{accent:'#ad83ff',accent2:'#f078b5'},red:{accent:'#ff6574',accent2:'#ffb44c'},blue:{accent:'#63a8ff',accent2:'#53e0bb'}};
function applyTheme(name,custom){let colors=THEMES[name];if(name==='custom'&&/^#[0-9a-fA-F]{6}$/.test(custom||'')){colors={accent:custom,accent2:'#f2b84b'}}else if(!colors){name='green';colors=THEMES.green}document.body.dataset.theme=name;document.documentElement.style.setProperty('--accent',colors.accent);document.documentElement.style.setProperty('--accent2',colors.accent2);document.documentElement.style.setProperty('--accent-contrast',readableText(colors.accent));document.documentElement.style.setProperty('--accent-soft',hexToRgba(colors.accent,.12));document.querySelectorAll('[data-theme-choice]').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.themeChoice===name)));if(name==='custom')document.querySelectorAll('[data-theme-choice]').forEach(b=>b.setAttribute('aria-pressed','false'));const picker=$('#customAccent');if(picker&&name==='custom')picker.value=custom;try{localStorage.setItem(THEME_KEY,JSON.stringify({name,custom:custom||''}))}catch(e){}}
function hexToRgba(hex,a){const n=parseInt(hex.slice(1),16);return `rgba(${(n>>16)&255},${(n>>8)&255},${n&255},${a})`}
function readableText(hex){const n=parseInt(hex.slice(1),16),parts=[(n>>16)&255,(n>>8)&255,n&255].map(v=>{v/=255;return v<=.04045?v/12.92:Math.pow((v+.055)/1.055,2.4)});const lum=.2126*parts[0]+.7152*parts[1]+.0722*parts[2];return lum>.42?'#07110b':'#f5f8f6'}
function showPage(name){const valid=['dashboard','analysis','tools','knowledge','settings'];if(!valid.includes(name))name='dashboard';document.querySelectorAll('[data-page]').forEach(p=>p.classList.toggle('active',p.dataset.page===name));document.querySelectorAll('.nav-item[data-nav]').forEach(b=>b.classList.toggle('active',b.dataset.nav===name));if(name==='knowledge')loadStrategies();if(name==='tools'){loadTools();loadSymbolic()}window.scrollTo({top:0,behavior:'smooth'})}
document.addEventListener('click',e=>{const nav=e.target.closest('[data-nav]');if(nav){showPage(nav.dataset.nav)}});
document.querySelectorAll('[data-theme-choice]').forEach(b=>b.addEventListener('click',()=>applyTheme(b.dataset.themeChoice)));
$('#applyCustomTheme').addEventListener('click',()=>applyTheme('custom',$('#customAccent').value));
try{const saved=JSON.parse(localStorage.getItem(THEME_KEY)||'null');if(saved)applyTheme(saved.name,saved.custom)}catch(e){applyTheme('green')}
function renderRecent(){const host=$('#recentActivity');if(!host)return;let items=[];try{items=JSON.parse(localStorage.getItem(RECENT_KEY)||'[]')}catch(e){}if(!Array.isArray(items)||!items.length){host.innerHTML='<div class="empty-state">Le analisi completate appariranno qui.</div>';return}host.innerHTML=items.slice(0,6).map(x=>`<div class="activity-row"><div class="activity-main"><span class="activity-dot"></span><span class="activity-name"><b>${esc(x.name)}</b><br><span class="muted">${esc(x.kind)}</span></span></div><span class="muted">${esc(x.when)}</span></div>`).join('')}
function rememberActivity(name,kind){let items=[];try{items=JSON.parse(localStorage.getItem(RECENT_KEY)||'[]')}catch(e){}if(!Array.isArray(items))items=[];items.unshift({name:String(name||'Challenge').slice(0,120),kind,when:new Date().toLocaleString()});try{localStorage.setItem(RECENT_KEY,JSON.stringify(items.slice(0,6)))}catch(e){}renderRecent()}
renderRecent();
async function loadTools(){try{const r=await fetch('/api/tools');const d=await r.json();const chips=Object.entries(d).map(([k,v])=>`<span class="tool-chip ${v.available?'':'missing'}">${esc(k)} ${v.available?'✓':'—'}</span>`).join('');$('#toolList').innerHTML=chips;$('#dashboardToolList').innerHTML=chips}catch(e){$('#toolList').textContent='Impossibile caricare inventario'}}
function commandCard(item){return `<div class="cmd"><div class="cmdhead"><b>${esc(item.tool)}</b><button class="copy" data-copy="${encodeURIComponent(item.command)}">Copia</button></div><code>${esc(item.command)}</code><div class="muted small">${esc(item.reason)}</div><span class="pill">${item.available?'installato':'non rilevato'}</span></div>`}
function renderSource(d){
const solutions=(d.solutions||[]).map(s=>`<div class="finding high"><b>${esc((s.flags||[]).join(', ')||'Plaintext candidato')}</b><div><code>${esc(s.plaintext)}</code></div><div class="muted small">Sorgente: ${esc(s.source||'')} · Evidenza: ${esc(s.evidence||'')} · Seed: ${esc(s.seed_repr||'n/d')} · Chiave espansa: ${esc(s.expanded_key_hex||'n/d')}</div><div class="muted small">Pipeline inversa: ${esc((s.pipeline||[]).join(' → '))}</div><div class="muted small">Verifica: ${esc(s.verification||'')}</div></div>`).join('') || '<p class="muted">Nessuna soluzione verificabile con gli attacchi supportati.</p>';
const findings=(d.findings||[]).map(f=>`<div class="finding ${esc(f.severity)}"><b>${esc(f.title)}</b><div>${esc(f.detail)}</div><div class="muted small">${esc(f.source||'')}</div></div>`).join('')||'<p class="muted">Nessun indicatore.</p>';
const attacks=(d.attacks||[]).map(a=>`<div class="cmd"><b>${esc(a.attack||'Attacco')}</b><div class="muted small">Sorgente: ${esc(a.source)} · Stato: ${esc(a.status)} · Spazio chiavi: ${Number(a.keyspace||0).toLocaleString()} · Tentativi: ${Number(a.seeds_tested??a.keys_tested??0).toLocaleString()} · Tempo: ${esc(a.elapsed_seconds??'n/d')} s</div><div class="muted small">Pipeline rilevata: ${esc((a.pipeline_forward||[]).join(' → '))}</div>${a.reason?`<div>${esc(a.reason)}</div>`:''}</div>`).join('')||'<p class="muted">Nessun attacco automatico applicabile.</p>';
const sourceFiles=(d.source_files||[]).map(f=>`<div class="cmd"><b>${esc(f.file)}</b><div class="muted small">Funzioni: ${esc((f.function_names||[]).join(', ')||'nessuna')} · Import: ${esc((f.imports||[]).join(', ')||'nessuno')}</div><div class="muted small">Trasformazioni: ${esc(JSON.stringify(f.transform_functions||{}))}</div><div class="muted small">Costanti: ${esc(JSON.stringify(f.constant_shapes||{}))}</div></div>`).join('');
$('#sourceOutput').classList.remove('hidden');showPage('analysis');rememberActivity((d.source_files||[]).map(f=>f.file).slice(0,2).join(' + ')||'Sorgenti challenge','Analisi sorgenti completata');$('#sourceOutput').innerHTML=`<section class="panel"><div class="grid"><div class="stat"><b>Sorgenti</b><span>${d.summary.sources}</span></div><div class="stat"><b>File evidenza</b><span>${d.summary.evidence_files}</span></div><div class="stat"><b>Attacchi avviati</b><span>${d.summary.attacks_attempted}</span></div><div class="stat"><b>Soluzioni</b><span>${d.summary.solutions}</span></div></div><p class="muted small">Analisi statica AST · Il codice sorgente non viene eseguito.</p><button id="downloadSourceReport" class="secondary">Scarica report JSON</button></section><section class="panel"><h2>Flag e plaintext recuperati</h2>${solutions}</section><section class="panel"><h2>Attacchi e spazio di ricerca</h2>${attacks}</section><section class="panel"><h2>Indicatori dal codice</h2>${findings}</section><section class="panel"><h2>Sorgenti analizzate</h2>${sourceFiles||'<p class="muted">Nessun sorgente Python riconosciuto.</p>'}</section>`;
$('#downloadSourceReport').onclick=()=>downloadJsonNamed(d,'ctf-arsenal-source-report.json');
}
function render(d){let findings=(d.findings||[]).map(f=>`<div class="finding ${esc(f.severity)}"><b>${esc(f.title)}</b><div>${esc(f.detail)}</div></div>`).join('')||'<p class="muted">Nessun finding aggiuntivo.</p>';
let runs=(d.commands_run||[]).map(x=>`<div class="cmd"><div class="cmdhead"><b>${esc(x.tool)}</b><span class="pill">${x.ok?'OK':x.timed_out?'TIMEOUT':'exit '+esc(x.returncode??'errore')}</span></div><code>${esc(x.command||'')}</code>${x.error?`<p class="muted small">${esc(x.error)}</p>`:''}${x.output?`<div class="result"><pre>${esc(x.output)}</pre></div>`:''}</div>`).join('')||'<p class="muted">Nessuno strumento esterno disponibile o necessario.</p>';
let suggested=(d.suggested_commands||[]).map(commandCard).join('')||'<p class="muted">Nessun comando aggiuntivo suggerito.</p>';
let strings=(d.strings?.items||[]).slice(0,100).map(s=>`<div><span class="muted small">0x${Number(s.offset).toString(16)} · ${esc(s.encoding)}</span> <code>${esc(s.text)}</code></div>`).join('');
let artifacts=(d.artifacts||[]).map(a=>`<div class="pill">${esc(a.type)} · ${esc(a.name)}</div>`).join('')||'<span class="muted">Nessun artefatto derivato</span>';
let flags=(d.flag_candidates||[]).map(f=>`<div class="pill">${esc(f)}</div>`).join('')||'<span class="muted">Nessun candidato trovato</span>';
let cryptoInfo=d.crypto_analysis?`<section class="panel"><h2>Crypto solver · cifrari e combinazioni</h2><div class="grid"><div class="stat"><b>Input testuali</b><span>${d.crypto_analysis.inputs_examined}</span></div><div class="stat"><b>Stati esplorati</b><span>${Number(d.crypto_analysis.states_explored).toLocaleString()}</span></div><div class="stat"><b>Trasformazioni provate</b><span>${Number(d.crypto_analysis.compositions_tested).toLocaleString()}</span></div><div class="stat"><b>Profondità massima</b><span>${d.crypto_analysis.max_depth} passaggi</span></div></div><p class="muted small">Ricerca a beam: prova anche pipeline concatenate, ad esempio Base64 → Caesar → Atbash.</p>${(d.crypto_analysis.solutions||[]).map(x=>`<div class="finding high"><b>Flag candidate: ${esc(x.flag)}</b><div>Pipeline: ${esc((x.pipeline||[]).join(' → '))}</div><div class="muted small">Fonte: ${esc(x.source)} · score ${esc(x.score)}</div></div>`).join('')||'<p class="muted">Nessuna soluzione con riscontro indipendente.</p>'}${(d.crypto_analysis.flag_hypotheses||[]).length?`<h3>Ipotesi basate su prefisso noto</h3>${d.crypto_analysis.flag_hypotheses.slice(0,8).map(x=>`<div class="finding warning"><b>${esc(x.flag)}</b><div>${esc((x.pipeline||[]).join(' → '))}</div><div class="muted small">Da verificare: il solver ha assunto un prefisso noto (${esc(x.verification)}).</div></div>`).join('')}`:''}<details><summary>Altri candidati decifrati</summary>${(d.crypto_analysis.inputs||[]).flatMap(x=>(x.candidates||[]).slice(0,5).map(c=>`<div class="cmd"><div><b>Score ${esc(c.score)} · ${esc(x.source)}</b></div><code>${esc(c.text)}</code><div class="muted small">${esc((c.pipeline||[]).join(' → '))}</div></div>`)).slice(0,12).join('')||'<p class="muted">Nessun candidato.</p>'}</details></section>`:'';
let sourceBundleInfo=d.source_analysis?`<section class="panel"><h2>Analisi statica dei sorgenti</h2><p class="muted small">AST · il codice sorgente non viene eseguito</p><div class="grid"><div class="stat"><b>Sorgenti</b><span>${d.source_analysis.summary?.sources??0}</span></div><div class="stat"><b>Output/evidenze</b><span>${d.source_analysis.summary?.evidence_files??0}</span></div><div class="stat"><b>Attacchi avviati</b><span>${d.source_analysis.summary?.attacks_attempted??0}</span></div><div class="stat"><b>Soluzioni</b><span>${d.source_analysis.summary?.solutions??0}</span></div></div>${(d.source_analysis.solutions||[]).map(x=>`<div class="finding high"><b>${esc((x.flags||[]).join(', ')||'Plaintext candidato')}</b><div><code>${esc(x.plaintext||'')}</code></div><div class="muted small">Sorgente: ${esc(x.source||'')} · Evidenza: ${esc(x.evidence||'')} · Seed: ${esc(x.seed_repr||'n/d')} · Ricifratura: ${x.reencryption_verified?'verificata':'non verificata'}</div><div class="muted small">Pipeline inversa: ${esc((x.pipeline||[]).join(' → '))}</div></div>`).join('')||'<p class="muted">Nessuna soluzione verificata con gli attacchi attualmente supportati.</p>'}<details><summary>Attacchi e diagnostica</summary>${(d.source_analysis.attacks||[]).map(a=>`<div class="cmd"><b>${esc(a.attack||'Attacco')}</b><div class="muted small">Stato: ${esc(a.status||'n/d')} · Spazio chiavi: ${Number(a.keyspace||0).toLocaleString()} · Tentativi: ${Number(a.seeds_tested??a.keys_tested??0).toLocaleString()}</div><div>${esc(a.reason||'')}</div></div>`).join('')}</details></section>`:'';
let imageInfo=d.image_analysis?`<section class="panel"><h2>Analisi pixel immagine</h2><div class="grid"><div class="stat"><b>Dimensioni</b><span>${d.image_analysis.width} × ${d.image_analysis.height}</span></div><div class="stat"><b>Modalità</b><span>${esc(d.image_analysis.mode)}</span></div><div class="stat"><b>Bit-plane</b><span>${d.image_analysis.bitplanes_generated?'generati':'saltati per limite pixel'}</span></div></div><div style="margin-top:12px">${Object.entries(d.image_analysis.channels||{}).map(([k,v])=>`<div class="stat" style="display:inline-block;margin:4px"><b>${esc(k)} · LSB 1 ratio</b><span>${esc(v.lsb_one_ratio)} (${Number(v.lsb_one_count).toLocaleString()} bit a 1)</span></div>`).join('')}</div></section>`:'';
let mediaInfo=d.media_probe?`<section class="panel"><h2>Flussi multimediali</h2><p class="muted small">Formato: ${esc(d.media_probe.format?.format_name||'n/d')} · Durata: ${esc(d.media_probe.format?.duration||'n/d')} s</p>${(d.media_probe.streams||[]).map(s=>`<div class="finding info"><b>Stream ${esc(s.index)} · ${esc(s.codec_type)} · ${esc(s.codec_name)}</b><div>${s.width?`${s.width}×${s.height}`:''} ${s.sample_rate?`· ${s.sample_rate} Hz`:''} ${s.channels?`· ${s.channels} canali`:''}</div></div>`).join('')}</section>`:'';
let archiveInfo=d.archive_inventory?`<section class="panel"><h2>Inventario archivio (${d.archive_inventory.entry_count} entry)</h2>${(d.archive_inventory.warnings||[]).map(w=>`<div class="finding warning">${esc(w)}</div>`).join('')}<div style="max-height:300px;overflow:auto">${(d.archive_inventory.entries||[]).map(x=>`<div class="stat" style="margin:5px 0"><b>${esc(x.name)}</b><span>${Number(x.size||0).toLocaleString()} byte · ${x.safe_relative_path?'percorso relativo':'percorso da verificare'}</span></div>`).join('')}</div><p class="muted small">Nessun file estratto.</p></section>`:'';
let frameInfo=d.frame_differences_top?`<section class="panel"><h2>Variazioni tra frame</h2>${d.frame_differences_top.map(x=>`<div class="finding info">${esc(x.from)} → ${esc(x.to)} · differenza media ${esc(x.mean_absolute_difference)}</div>`).join('')}</section>`:'';
let dbInfo=d.database_inventory?`<section class="panel"><h2>Schema database</h2>${(d.database_inventory.tables||[]).map(x=>`<div class="finding info"><b>${esc(x.type)} · ${esc(x.name)}</b><div><code>${esc(x.schema||'')}</code></div></div>`).join('')||'<span class="muted">Nessuna tabella rilevata</span>'}</section>`:'';
$('#output').classList.remove('hidden');showPage('analysis');rememberActivity(d.filename||'Artefatto','Analisi completata');$('#output').innerHTML=`<section class="panel"><div class="top"><div><h2>${esc(d.filename)}</h2><span class="pill">${esc(d.category)}</span><span class="pill">${esc(d.signature_type)}</span><p class="muted small">${esc(d.file_utility_type||'')}</p></div><button id="downloadReport" class="secondary">Scarica report JSON</button></div><div class="grid"><div class="stat"><b>Dimensione</b><span>${Number(d.size_bytes).toLocaleString()} byte</span></div><div class="stat"><b>Entropia</b><span>${esc(d.entropy)} / 8</span></div><div class="stat"><b>Comandi eseguiti</b><span>${d.summary.tools_run}</span></div><div class="stat"><b>SHA-256</b><span>${esc(d.sha256)}</span></div></div></section>
${imageInfo}${mediaInfo}${archiveInfo}${frameInfo}${dbInfo}${cryptoInfo}${sourceBundleInfo}
<section class="panel"><h2>Risultati e indicatori</h2>${findings}</section><section class="panel"><h2>Flag candidate</h2>${flags}<p class="muted small">Il match di un pattern non certifica la validità della flag.</p></section>
<section class="panel"><h2>Comandi eseguiti</h2>${runs}</section><section class="panel"><h2>Prossimi comandi suggeriti</h2>${suggested}</section>
<section class="panel"><h2>Stringhe</h2><div style="max-height:330px;overflow:auto">${strings||'<span class="muted">Nessuna stringa significativa nel prefisso analizzato.</span>'}</div></section>
<section class="panel"><h2>Artefatti</h2>${artifacts}<p class="muted small">Workspace job: ${esc(d.run_id||'')}</p><button id="downloadBundle" class="secondary">Scarica bundle del job</button> <button id="deleteJob" class="secondary">Elimina job</button></section>
<section class="panel"><h2>Passi successivi</h2><ol>${(d.next_steps||[]).map(x=>`<li>${esc(x)}</li>`).join('')}</ol></section>`;
$('#downloadReport').onclick=()=>downloadJson(d);$('#downloadBundle').onclick=()=>window.location=`/api/runs/${encodeURIComponent(d.run_id)}/bundle`;
$('#deleteJob').onclick=async()=>{if(!confirm('Eliminare workspace e artefatti di questo job?'))return;await fetch(`/api/runs/${encodeURIComponent(d.run_id)}`,{method:'DELETE'});$('#output').classList.add('hidden');$('#statusText').textContent='Job eliminato'};
$('#output').querySelectorAll('[data-copy]').forEach(b=>b.onclick=()=>navigator.clipboard.writeText(decodeURIComponent(b.dataset.copy)));
}
function downloadJson(d){downloadJsonNamed(d,'ctf-arsenal-report.json')}
function downloadJsonNamed(d,name){const blob=new Blob([JSON.stringify(d,null,2)],{type:'application/json'});const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download=name;a.click();URL.revokeObjectURL(a.href)}
$('#sourceForm').addEventListener('submit',async e=>{e.preventDefault();const selected=[...$('#sourceFiles').files];if(!selected.length)return;$('#sourceSubmitBtn').disabled=true;$('#sourceProgress').classList.remove('hidden');$('#sourceStatus').textContent='Analisi statica del codice e ricerca chiavi in corso';$('#sourceOutput').classList.add('hidden');try{const fd=new FormData();selected.forEach(f=>fd.append('files',f));const r=await fetch('/api/analyze-source',{method:'POST',body:fd});const d=await r.json();if(!r.ok)throw Error(d.detail||'Errore');renderSource(d);$('#sourceStatus').textContent='Analisi sorgenti completata'}catch(err){$('#sourceStatus').textContent='Errore: '+err.message}finally{$('#sourceSubmitBtn').disabled=false;$('#sourceProgress').classList.add('hidden')}});
$('#uploadForm').addEventListener('submit',async e=>{e.preventDefault();const f=$('#sample').files[0];if(!f)return;$('#submitBtn').disabled=true;$('#progress').classList.remove('hidden');$('#statusText').textContent='Upload e analisi locale in corso';$('#output').classList.add('hidden');try{const fd=new FormData();fd.append('file',f);const r=await fetch('/api/analyze',{method:'POST',body:fd});const d=await r.json();if(!r.ok)throw Error(d.detail||'Errore');render(d);$('#statusText').textContent='Analisi completata'}catch(err){$('#statusText').textContent='Errore: '+err.message}finally{$('#submitBtn').disabled=false;$('#progress').classList.add('hidden')}});
async function loadStrategies(){
 try{const params=new URLSearchParams({q:$('#strategyQuery').value,category:$('#strategyCategory').value});const r=await fetch('/api/strategies?'+params);const d=await r.json();
  const select=$('#strategyCategory');if(select.options.length===1){(d.categories||[]).forEach(c=>{const o=document.createElement('option');o.value=c;o.textContent=c;select.appendChild(o)})}
  $('#strategyResults').innerHTML=(d.items||[]).map(x=>`<details class="finding info"><summary><b>${esc(x.title)}</b> <span class="pill">${esc(x.category)}</span><span class="pill">${esc(x.difficulty)}</span><div class="muted small">${esc(x.summary)}</div></summary><p><b>Quando usar</b><br>${esc(x.when)}</p><p><b>Come funziona</b><br>${esc(x.how)}</p><b>Procedura consigliata</b><ol>${x.workflow.map(v=>`<li>${esc(v)}</li>`).join('')}</ol><b>Come verificare il risultato</b><ul>${(x.validation||[]).map(v=>`<li>${esc(v)}</li>`).join('')}</ul><b>Comandi</b>${x.commands.map(c=>`<div class="cmd"><div class="cmdhead"><code>${esc(c)}</code><button class="copy" data-copy="${encodeURIComponent(c)}">Copia</button></div></div>`).join('')}<p><b>Precauzioni</b></p><ul>${x.cautions.map(v=>`<li>${esc(v)}</li>`).join('')}</ul><button class="secondary" data-verify="${esc(x.id)}">Verifica prerequisiti e test locali</button><pre id="verify-${esc(x.id)}" class="hidden"></pre></details>`).join('')||'<p class="muted">Nessuna strategia corrispondente alla ricerca.</p>';
  $('#strategyStatus').textContent=`${d.count} strategie trovate`;
 }catch(e){$('#strategyResults').textContent='Errore caricamento catalogo: '+e.message}
}
async function loadSymbolic(){try{const r=await fetch('/api/symbolic/inventory');const d=await r.json();$('#symbolicInventory').innerHTML=Object.entries(d).map(([k,v])=>`<span class="pill" style="opacity:${v.available?1:.5}">${esc(v.label)}: ${v.available?'disponibile '+esc(v.version):'non installato'}</span>`).join('')}catch(e){$('#symbolicInventory').textContent='Inventario symbolic non disponibile'}}
$('#refreshTools').addEventListener('click',()=>loadTools());
$('#strategyQuery').addEventListener('input',()=>loadStrategies());$('#strategyCategory').addEventListener('change',()=>loadStrategies());
$('#strategyResults').addEventListener('click',async e=>{const copy=e.target.closest('[data-copy]');if(copy){navigator.clipboard.writeText(decodeURIComponent(copy.dataset.copy));return}const button=e.target.closest('[data-verify]');if(!button)return;button.disabled=true;const id=button.dataset.verify;const pre=document.getElementById('verify-'+id);pre.classList.remove('hidden');pre.textContent='Verifica non invasiva in corso…';try{const r=await fetch(`/api/strategies/${encodeURIComponent(id)}/verify`,{method:'POST'});const d=await r.json();pre.textContent=JSON.stringify(d,null,2)}catch(err){pre.textContent='Errore: '+err.message}finally{button.disabled=false}});
$('#smtForm').addEventListener('submit',async e=>{e.preventDefault();const f=$('#smtFile').files[0];if(!f)return;const pre=$('#smtResult');pre.classList.remove('hidden');pre.textContent='Risoluzione Z3…';const fd=new FormData();fd.append('file',f);try{const r=await fetch('/api/symbolic/smt',{method:'POST',body:fd});const d=await r.json();if(!r.ok)throw Error(d.detail||'Errore');pre.textContent=JSON.stringify(d,null,2)}catch(err){pre.textContent='Errore: '+err.message}});
$('#angrForm').addEventListener('submit',async e=>{e.preventDefault();const f=$('#angrFile').files[0];if(!f)return;const pre=$('#angrResult');pre.classList.remove('hidden');pre.textContent='Analisi simbolica in corso…';const fd=new FormData();fd.append('file',f);fd.append('stdin_length',$('#angrLength').value);fd.append('timeout_seconds',$('#angrTimeout').value);fd.append('find_text',$('#angrFindText').value);try{const r=await fetch('/api/symbolic/angr',{method:'POST',body:fd});const d=await r.json();if(!r.ok)throw Error(d.detail||'Errore');pre.textContent=JSON.stringify(d,null,2)}catch(err){pre.textContent='Errore: '+err.message}});
loadTools();loadSymbolic();

</script></body></html>'''


def _job_dir(job_id: str) -> Path:
    if not job_id or any(ch not in "0123456789abcdef" for ch in job_id.lower()) or len(job_id) != 32:
        raise HTTPException(400, "ID job non valido")
    path = (RUNS_DIR / job_id).resolve()
    if path.parent != RUNS_DIR.resolve():
        raise HTTPException(400, "ID job non valido")
    return path


@app.get("/", response_class=HTMLResponse)
def home() -> str:
    return HTML


@app.get("/api/health")
def health() -> dict:
    return {"status": "ok", "version": "2.5.0", "llm_used": False, "network_calls": False, "source_execution": False}


@app.get("/api/tools")
def tools() -> dict:
    return tool_inventory()


@app.get("/api/strategies")
def strategies_api(q: str = "", category: str = "") -> dict:
    matches = search_strategies(q, category)
    items = [get_strategy(item["id"]) for item in matches]
    return {"count": len(items), "categories": categories(), "items": items}


@app.get("/api/strategies/{strategy_id}")
def strategy_detail_api(strategy_id: str) -> dict:
    item = get_strategy(strategy_id)
    if item is None:
        raise HTTPException(404, "Strategia non trovata")
    return item


@app.post("/api/strategies/{strategy_id}/verify")
def strategy_verify_api(strategy_id: str) -> dict:
    try:
        return verify_strategy(strategy_id)
    except KeyError as exc:
        raise HTTPException(404, "Strategia non trovata") from exc


@app.get("/api/symbolic/inventory")
def symbolic_inventory_api() -> dict:
    return symbolic_inventory()


@app.post("/api/symbolic/smt")
async def symbolic_smt_api(file: UploadFile = File(...), timeout_ms: int = Form(10000),
                          max_models: int = Form(1)) -> dict:
    filename = Path(file.filename or "constraints.smt2").name
    if Path(filename).suffix.lower() not in {".smt2", ".smt"}:
        raise HTTPException(400, "Carica un file .smt2 o .smt")
    target = RUNS_DIR / f"{uuid.uuid4().hex}_{filename}"
    try:
        content = await file.read(2 * 1024 * 1024 + 1)
        if len(content) > 2 * 1024 * 1024:
            raise HTTPException(413, "File SMT-LIB oltre il limite di 2 MiB")
        target.write_bytes(content)
        return await run_in_threadpool(solve_smt2_file, target,
                                       timeout_ms=timeout_ms, max_models=max_models)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    finally:
        target.unlink(missing_ok=True)
        await file.close()


@app.post("/api/symbolic/angr")
async def symbolic_angr_api(file: UploadFile = File(...), stdin_length: int = Form(32),
                           find_text: str = Form("Correct"), find_address: str = Form(""),
                           timeout_seconds: int = Form(30), max_steps: int = Form(2000)) -> dict:
    filename = Path(file.filename or "challenge.bin").name
    target = RUNS_DIR / f"{uuid.uuid4().hex}_{filename}"
    total = 0
    try:
        with target.open("wb") as handle:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > 128 * 1024 * 1024:
                    raise HTTPException(413, "Binario oltre il limite di 128 MiB")
                handle.write(chunk)
        parsed_address = int(find_address, 0) if find_address.strip() else None
        return await run_in_threadpool(angr_find_stdin, target,
                                       stdin_length=stdin_length,
                                       find_text=find_text or None,
                                       find_address=parsed_address,
                                       timeout_seconds=timeout_seconds,
                                       max_steps=max_steps)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    finally:
        target.unlink(missing_ok=True)
        await file.close()


@app.post("/api/analyze")
async def analyze_upload(file: UploadFile = File(...)) -> dict:
    original_name = Path(file.filename or "evidence.bin").name
    if not original_name or original_name in {".", ".."}:
        raise HTTPException(400, "Nome file non valido")
    job_id = uuid.uuid4().hex
    job_dir = RUNS_DIR / job_id
    job_dir.mkdir(parents=True, exist_ok=False)
    target = job_dir / original_name.replace("/", "_").replace("\\", "_")

    total = 0
    try:
        with target.open("wb") as handle:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_UPLOAD_BYTES:
                    raise HTTPException(413, "File oltre il limite di 512 MiB")
                handle.write(chunk)
        if total == 0:
            raise HTTPException(400, "File vuoto")
        async with ANALYSIS_SEMAPHORE:
            report = await run_in_threadpool(analyze_file, target, job_dir, profile="auto", extract_media=True)
        report["run_id"] = job_id
        report_path = job_dir / "report.json"
        report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        return report
    except HTTPException:
        shutil.rmtree(job_dir, ignore_errors=True)
        raise
    except ValueError as exc:
        shutil.rmtree(job_dir, ignore_errors=True)
        raise HTTPException(400, str(exc)) from exc
    except Exception as exc:
        shutil.rmtree(job_dir, ignore_errors=True)
        raise HTTPException(500, f"Analisi non riuscita: {exc}") from exc
    finally:
        await file.close()


@app.post("/api/analyze-source")
async def analyze_source_upload(files: list[UploadFile] = File(...)) -> dict:
    if not files or len(files) > 30:
        raise HTTPException(400, "Caricare da 1 a 30 file")
    job_id = uuid.uuid4().hex
    job_dir = RUNS_DIR / job_id
    input_dir = job_dir / "inputs"
    input_dir.mkdir(parents=True, exist_ok=False)
    saved_paths: list[Path] = []
    total = 0
    try:
        for index, upload in enumerate(files):
            original = Path(upload.filename or f"evidence_{index}.bin").name
            suffix = Path(original).suffix[:16]
            is_source = suffix.lower() in {".py", ".pyw", ".pyi"}
            per_file_limit = MAX_SOURCE_BYTES if is_source else MAX_EVIDENCE_BYTES
            original = original.replace("\\", "_").replace("/", "_")
            part_dir = input_dir / f"part_{index:02d}"
            part_dir.mkdir(parents=True, exist_ok=True)
            target = part_dir / original
            written = 0
            with target.open("wb") as handle:
                while True:
                    chunk = await upload.read(1024 * 1024)
                    if not chunk:
                        break
                    written += len(chunk)
                    total += len(chunk)
                    if written > per_file_limit or total > (64 * 1024 * 1024):
                        raise HTTPException(413, "Superato il limite: sorgenti 2 MiB, evidenze 32 MiB ciascuna, bundle 64 MiB")
                    handle.write(chunk)
            if written == 0:
                raise HTTPException(400, f"File vuoto: {original}")
            saved_paths.append(target)
        async with ANALYSIS_SEMAPHORE:
            result = await run_in_threadpool(analyze_source_bundle, saved_paths)
        result["run_id"] = job_id
        (job_dir / "report.json").write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
        return result
    except HTTPException:
        shutil.rmtree(job_dir, ignore_errors=True)
        raise
    except (OSError, ValueError) as exc:
        shutil.rmtree(job_dir, ignore_errors=True)
        raise HTTPException(400, f"Analisi sorgente non riuscita: {exc}") from exc
    except Exception as exc:
        shutil.rmtree(job_dir, ignore_errors=True)
        raise HTTPException(500, f"Analisi sorgente non riuscita: {exc}") from exc
    finally:
        for upload in files:
            await upload.close()


@app.get("/api/runs/{job_id}")
def get_run(job_id: str) -> dict:
    directory = _job_dir(job_id)
    report_file = directory / "report.json"
    if not report_file.is_file():
        raise HTTPException(404, "Job non trovato")
    return json.loads(report_file.read_text(encoding="utf-8"))


@app.get("/api/runs/{job_id}/bundle")
def download_bundle(job_id: str) -> Response:
    directory = _job_dir(job_id)
    report_file = directory / "report.json"
    if not report_file.is_file():
        raise HTTPException(404, "Job non trovato")
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in directory.rglob("*"):
            if path.is_file() and path.name != "report.json":
                archive.write(path, path.relative_to(directory))
        archive.write(report_file, "report.json")
    return Response(buffer.getvalue(), media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="ctf-arsenal-{job_id}.zip"'})


@app.delete("/api/runs/{job_id}")
def delete_run(job_id: str) -> dict:
    directory = _job_dir(job_id)
    if not directory.exists():
        raise HTTPException(404, "Job non trovato")
    shutil.rmtree(directory)
    return {"deleted": True, "run_id": job_id}
