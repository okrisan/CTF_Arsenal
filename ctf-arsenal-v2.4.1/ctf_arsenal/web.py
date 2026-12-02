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

app = FastAPI(title="CTF Arsenal", version="2.4.1", docs_url="/api/docs", redoc_url=None)

HTML = r'''<!doctype html>
<html lang="it"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>CTF Arsenal · Forensics Workbench</title>
<style>
:root{color-scheme:dark;--bg:#0b1020;--panel:#131d31;--panel2:#0e1728;--line:#293a56;--text:#e9effb;--muted:#9eafca;--blue:#8bb7ff;--green:#73d3ad;--amber:#f0c77a;--red:#f58d8d}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 10% 0%,#172748 0,transparent 42%),var(--bg);color:var(--text);font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}
main{max-width:1180px;margin:36px auto;padding:0 20px}.top{display:flex;justify-content:space-between;align-items:center;gap:20px;margin-bottom:22px}.brand{display:flex;align-items:center;gap:14px}.logo{width:46px;height:46px;border-radius:13px;background:#203659;display:grid;place-items:center;font-size:23px;border:1px solid #39547c}h1{font-size:26px;margin:0}h2{font-size:18px;margin:0 0 12px}.sub{color:var(--muted);margin:2px 0}.status{border:1px solid #315b4e;background:#102d27;color:#a6e9cf;padding:7px 11px;border-radius:99px;font-size:12px;white-space:nowrap}
.panel{background:linear-gradient(145deg,rgba(21,32,53,.98),rgba(15,24,41,.98));border:1px solid var(--line);border-radius:16px;padding:20px;margin:16px 0;box-shadow:0 12px 35px #03081655}.upload{border:1.5px dashed #50698f;border-radius:13px;padding:28px;text-align:center;background:#0d1729}.upload strong{display:block;font-size:17px;margin-bottom:4px}input[type=file]{max-width:100%;margin:16px auto;color:var(--muted)}button{border:0;border-radius:9px;padding:11px 16px;font-weight:700;background:var(--blue);color:#071326;cursor:pointer}button:disabled{opacity:.5;cursor:wait}.secondary{background:#263b5d;color:#d9e7ff}.muted{color:var(--muted)}.small{font-size:12px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:11px}.stat{background:var(--panel2);border:1px solid var(--line);border-radius:11px;padding:12px;min-width:0}.stat b{display:block;font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.07em}.stat span{display:block;margin-top:4px;overflow-wrap:anywhere}.pill{display:inline-block;background:#223656;border:1px solid #344d72;color:#d2e3ff;border-radius:999px;padding:3px 9px;margin:3px 4px 3px 0;font-size:12px}.finding{padding:12px 13px;border-left:3px solid #6989b7;background:#0d1729;border-radius:7px;margin:9px 0}.finding.high{border-color:var(--red)}.finding.warning{border-color:var(--amber)}.finding.info{border-color:var(--blue)}.cmd{background:#08111f;border:1px solid #21324b;border-radius:9px;padding:12px;margin:10px 0;overflow-wrap:anywhere}.cmd code,pre{font:12px/1.55 ui-monospace,SFMono-Regular,Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere;color:#c9dcff}.cmdhead{display:flex;justify-content:space-between;gap:8px;align-items:center;margin-bottom:6px}.copy{padding:5px 9px;font-size:11px;background:#233b5d;color:#e3eeff}.result{margin-top:8px}.result pre{max-height:230px;overflow:auto;background:#080f1c;padding:12px;border-radius:8px}.cols{display:grid;grid-template-columns:1fr 1fr;gap:14px}.hidden{display:none!important}.bar{height:5px;background:#26344b;border-radius:9px;overflow:hidden}.bar>i{display:block;height:100%;width:35%;background:var(--blue);animation:move 1.1s infinite alternate}@keyframes move{to{width:90%}}a{color:var(--blue)}.footer{color:#7385a1;text-align:center;padding:26px;font-size:12px}@media(max-width:720px){.top{align-items:flex-start;flex-direction:column}.cols{grid-template-columns:1fr}}
</style></head><body><main>
<div class="top"><div class="brand"><div class="logo">⌕</div><div><h1>CTF Arsenal</h1><p class="sub">Deterministic Forensics Workbench · Kali Linux</p></div></div><div class="status">● LOCAL · NO LLM · NO API</div></div>
<section class="panel"><h2>Nuova analisi</h2><p class="muted">Carica un artefatto CTF. L'app esegue verifiche statiche e strumenti locali consentiti; non lancia il campione.</p>
<form id="uploadForm"><div class="upload"><strong>Seleziona un file da analizzare</strong><span class="muted small">Immagini · Video · Audio · PCAP · PDF · Archivi · Disk image · Memory dump · Office</span><br><input id="sample" name="file" type="file" required><br><button id="submitBtn">Avvia analisi automatica</button></div></form>
<div id="progress" class="hidden" style="margin-top:13px"><div class="bar"><i></i></div><p class="muted small">Analisi in corso…</p></div><p id="statusText" class="muted small"></p></section>
<section class="panel"><h2>Analisi sorgenti + ciphertext</h2><p class="muted">Carica insieme uno o più file Python e i relativi output. Il motore ricostruisce le trasformazioni dal codice, cerca seed/chiavi deboli e prova gli attacchi supportati. Il sorgente viene analizzato con AST e non viene mai eseguito.</p><form id="sourceForm"><div class="upload"><strong>Seleziona più file della stessa challenge</strong><span class="muted small">Esempio: AES.py + output.txt + flag parameters</span><br><input id="sourceFiles" name="files" type="file" multiple required><br><button id="sourceSubmitBtn">Analizza sorgenti e recupera chiavi</button></div></form><div id="sourceProgress" class="hidden" style="margin-top:13px"><div class="bar"><i></i></div><p class="muted small">Analisi statica e attacchi deterministici in corso…</p></div><p id="sourceStatus" class="muted small"></p><div id="sourceOutput" class="hidden"></div></section>
<section class="panel" id="strategyCatalog">
<h2>Playbook strategie CTF</h2><p class="muted">Cerca tecniche comuni per categoria, leggi spiegazioni e workflow, copia i comandi e verifica localmente i prerequisiti. La verifica non lancia i comandi della challenge.</p>
<div class="grid"><div class="stat"><b>Ricerca</b><input id="strategyQuery" type="search" placeholder="es. pcap, rsa, LSB, angr, hash" style="width:100%;margin-top:7px;padding:9px;border-radius:8px;background:#0b1526;color:var(--text);border:1px solid var(--line)"></div><div class="stat"><b>Categoria</b><select id="strategyCategory" style="width:100%;margin-top:7px;padding:9px;border-radius:8px;background:#0b1526;color:var(--text);border:1px solid var(--line)"><option value="">Tutte</option></select></div></div>
<div id="strategyResults" style="margin-top:14px"><p class="muted">Caricamento catalogo…</p></div><p id="strategyStatus" class="muted small"></p></section>
<section class="panel" id="symbolicTools"><h2>Symbolic execution e constraint solving</h2><p class="muted">Integrazione opzionale con angr e Z3. Il solver è deterministico, senza LLM. angr analizza il binario in emulazione VEX e non lo avvia come processo host; analizza soltanto eseguibili CTF autorizzati.</p><div id="symbolicInventory" class="muted small">Controllo dipendenze…</div>
<div class="cols" style="margin-top:14px"><form id="smtForm"><b>Risolvi file SMT-LIB2 con Z3</b><p class="muted small">Il file contiene vincoli formalizzati, non codice Python eseguibile.</p><input type="file" id="smtFile" accept=".smt2,.smt" required><br><button type="submit">Risolvi vincoli</button><pre id="smtResult" class="hidden"></pre></form>
<form id="angrForm"><b>Analizza binario con angr</b><p class="muted small">Input simbolico su stdin; imposta testo di successo oppure indirizzo.</p><input type="file" id="angrFile" required><p class="small muted">Lunghezza stdin <input id="angrLength" type="number" min="1" max="256" value="32" style="width:75px"> · Timeout <input id="angrTimeout" type="number" min="1" max="300" value="30" style="width:75px"> s</p><input id="angrFindText" type="text" value="Correct" placeholder="Testo successo stdout" style="width:100%;padding:9px;border-radius:8px;background:#0b1526;color:var(--text);border:1px solid var(--line)"><br><button type="submit">Avvia analisi simbolica</button><pre id="angrResult" class="hidden"></pre></form></div></section>
<section id="output" class="hidden"></section>
<section class="panel"><div class="cols"><div><h2>Profilo di esecuzione</h2><span class="pill">AUTO</span><span class="pill">Offline</span><span class="pill">No shell</span><span class="pill">Read-only input</span><p class="muted small">Gli output derivati vengono scritti nel workspace del job. Gli archivi sono inventariati, non estratti automaticamente. Volatility viene proposto ma non avviato: le symbol table devono essere locali.</p></div><div><h2>Strumenti rilevati</h2><div id="toolList" class="muted small">Caricamento…</div></div></div></section>
<div class="footer">CTF Arsenal 2.4 · Analisi offline e riproducibili · Esegui preferibilmente in una VM Kali dedicata</div></main>
<script>
const $=s=>document.querySelector(s), esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
async function loadTools(){try{const r=await fetch('/api/tools');const d=await r.json();$('#toolList').innerHTML=Object.entries(d).map(([k,v])=>`<span class="pill" style="opacity:${v.available?1:.45}">${esc(k)} ${v.available?'✓':'—'}</span>`).join('')}catch(e){$('#toolList').textContent='Impossibile caricare inventario'}}
function commandCard(item){return `<div class="cmd"><div class="cmdhead"><b>${esc(item.tool)}</b><button class="copy" data-copy="${encodeURIComponent(item.command)}">Copia</button></div><code>${esc(item.command)}</code><div class="muted small">${esc(item.reason)}</div><span class="pill">${item.available?'installato':'non rilevato'}</span></div>`}
function renderSource(d){
const solutions=(d.solutions||[]).map(s=>`<div class="finding high"><b>${esc((s.flags||[]).join(', ')||'Plaintext candidato')}</b><div><code>${esc(s.plaintext)}</code></div><div class="muted small">Sorgente: ${esc(s.source||'')} · Evidenza: ${esc(s.evidence||'')} · Seed: ${esc(s.seed_repr||'n/d')} · Chiave espansa: ${esc(s.expanded_key_hex||'n/d')}</div><div class="muted small">Pipeline inversa: ${esc((s.pipeline||[]).join(' → '))}</div><div class="muted small">Verifica: ${esc(s.verification||'')}</div></div>`).join('') || '<p class="muted">Nessuna soluzione verificabile con gli attacchi supportati.</p>';
const findings=(d.findings||[]).map(f=>`<div class="finding ${esc(f.severity)}"><b>${esc(f.title)}</b><div>${esc(f.detail)}</div><div class="muted small">${esc(f.source||'')}</div></div>`).join('')||'<p class="muted">Nessun indicatore.</p>';
const attacks=(d.attacks||[]).map(a=>`<div class="cmd"><b>${esc(a.attack||'Attacco')}</b><div class="muted small">Sorgente: ${esc(a.source)} · Stato: ${esc(a.status)} · Spazio chiavi: ${Number(a.keyspace||0).toLocaleString()} · Tentativi: ${Number(a.seeds_tested??a.keys_tested??0).toLocaleString()} · Tempo: ${esc(a.elapsed_seconds??'n/d')} s</div><div class="muted small">Pipeline rilevata: ${esc((a.pipeline_forward||[]).join(' → '))}</div>${a.reason?`<div>${esc(a.reason)}</div>`:''}</div>`).join('')||'<p class="muted">Nessun attacco automatico applicabile.</p>';
const sourceFiles=(d.source_files||[]).map(f=>`<div class="cmd"><b>${esc(f.file)}</b><div class="muted small">Funzioni: ${esc((f.function_names||[]).join(', ')||'nessuna')} · Import: ${esc((f.imports||[]).join(', ')||'nessuno')}</div><div class="muted small">Trasformazioni: ${esc(JSON.stringify(f.transform_functions||{}))}</div><div class="muted small">Costanti: ${esc(JSON.stringify(f.constant_shapes||{}))}</div></div>`).join('');
$('#sourceOutput').classList.remove('hidden');$('#sourceOutput').innerHTML=`<section class="panel"><div class="grid"><div class="stat"><b>Sorgenti</b><span>${d.summary.sources}</span></div><div class="stat"><b>File evidenza</b><span>${d.summary.evidence_files}</span></div><div class="stat"><b>Attacchi avviati</b><span>${d.summary.attacks_attempted}</span></div><div class="stat"><b>Soluzioni</b><span>${d.summary.solutions}</span></div></div><p class="muted small">Analisi statica AST · No LLM · No network · Source execution: ${d.source_execution?'sì':'no'}</p><button id="downloadSourceReport" class="secondary">Scarica report JSON</button></section><section class="panel"><h2>Flag e plaintext recuperati</h2>${solutions}</section><section class="panel"><h2>Attacchi e spazio di ricerca</h2>${attacks}</section><section class="panel"><h2>Indicatori dal codice</h2>${findings}</section><section class="panel"><h2>Sorgenti analizzate</h2>${sourceFiles||'<p class="muted">Nessun sorgente Python riconosciuto.</p>'}</section>`;
$('#downloadSourceReport').onclick=()=>downloadJsonNamed(d,'ctf-arsenal-source-report.json');
}
function render(d){let findings=(d.findings||[]).map(f=>`<div class="finding ${esc(f.severity)}"><b>${esc(f.title)}</b><div>${esc(f.detail)}</div></div>`).join('')||'<p class="muted">Nessun finding aggiuntivo.</p>';
let runs=(d.commands_run||[]).map(x=>`<div class="cmd"><div class="cmdhead"><b>${esc(x.tool)}</b><span class="pill">${x.ok?'OK':x.timed_out?'TIMEOUT':'exit '+esc(x.returncode??'errore')}</span></div><code>${esc(x.command||'')}</code>${x.error?`<p class="muted small">${esc(x.error)}</p>`:''}${x.output?`<div class="result"><pre>${esc(x.output)}</pre></div>`:''}</div>`).join('')||'<p class="muted">Nessuno strumento esterno disponibile o necessario.</p>';
let suggested=(d.suggested_commands||[]).map(commandCard).join('')||'<p class="muted">Nessun comando aggiuntivo suggerito.</p>';
let strings=(d.strings?.items||[]).slice(0,100).map(s=>`<div><span class="muted small">0x${Number(s.offset).toString(16)} · ${esc(s.encoding)}</span> <code>${esc(s.text)}</code></div>`).join('');
let artifacts=(d.artifacts||[]).map(a=>`<div class="pill">${esc(a.type)} · ${esc(a.name)}</div>`).join('')||'<span class="muted">Nessun artefatto derivato</span>';
let flags=(d.flag_candidates||[]).map(f=>`<div class="pill">${esc(f)}</div>`).join('')||'<span class="muted">Nessun candidato trovato</span>';
let cryptoInfo=d.crypto_analysis?`<section class="panel"><h2>Crypto solver · cifrari e combinazioni</h2><div class="grid"><div class="stat"><b>Input testuali</b><span>${d.crypto_analysis.inputs_examined}</span></div><div class="stat"><b>Stati esplorati</b><span>${Number(d.crypto_analysis.states_explored).toLocaleString()}</span></div><div class="stat"><b>Trasformazioni provate</b><span>${Number(d.crypto_analysis.compositions_tested).toLocaleString()}</span></div><div class="stat"><b>Profondità massima</b><span>${d.crypto_analysis.max_depth} passaggi</span></div></div><p class="muted small">Ricerca deterministica a beam: prova anche pipeline concatenate, ad esempio Base64 → Caesar → Atbash. Nessun LLM.</p>${(d.crypto_analysis.solutions||[]).map(x=>`<div class="finding high"><b>Flag candidate: ${esc(x.flag)}</b><div>Pipeline: ${esc((x.pipeline||[]).join(' → '))}</div><div class="muted small">Fonte: ${esc(x.source)} · score ${esc(x.score)}</div></div>`).join('')||'<p class="muted">Nessuna soluzione con riscontro indipendente.</p>'}${(d.crypto_analysis.flag_hypotheses||[]).length?`<h3>Ipotesi basate su prefisso noto</h3>${d.crypto_analysis.flag_hypotheses.slice(0,8).map(x=>`<div class="finding warning"><b>${esc(x.flag)}</b><div>${esc((x.pipeline||[]).join(' → '))}</div><div class="muted small">Da verificare: il solver ha assunto un prefisso noto (${esc(x.verification)}).</div></div>`).join('')}`:''}<details><summary>Altri candidati decifrati</summary>${(d.crypto_analysis.inputs||[]).flatMap(x=>(x.candidates||[]).slice(0,5).map(c=>`<div class="cmd"><div><b>Score ${esc(c.score)} · ${esc(x.source)}</b></div><code>${esc(c.text)}</code><div class="muted small">${esc((c.pipeline||[]).join(' → '))}</div></div>`)).slice(0,12).join('')||'<p class="muted">Nessun candidato.</p>'}</details></section>`:'';
let sourceBundleInfo=d.source_analysis?`<section class="panel"><h2>Analisi statica dei sorgenti</h2><p class="muted small">AST · nessuna esecuzione del codice · nessun LLM</p><div class="grid"><div class="stat"><b>Sorgenti</b><span>${d.source_analysis.summary?.sources??0}</span></div><div class="stat"><b>Output/evidenze</b><span>${d.source_analysis.summary?.evidence_files??0}</span></div><div class="stat"><b>Attacchi avviati</b><span>${d.source_analysis.summary?.attacks_attempted??0}</span></div><div class="stat"><b>Soluzioni</b><span>${d.source_analysis.summary?.solutions??0}</span></div></div>${(d.source_analysis.solutions||[]).map(x=>`<div class="finding high"><b>${esc((x.flags||[]).join(', ')||'Plaintext candidato')}</b><div><code>${esc(x.plaintext||'')}</code></div><div class="muted small">Sorgente: ${esc(x.source||'')} · Evidenza: ${esc(x.evidence||'')} · Seed: ${esc(x.seed_repr||'n/d')} · Ricifratura: ${x.reencryption_verified?'verificata':'non verificata'}</div><div class="muted small">Pipeline inversa: ${esc((x.pipeline||[]).join(' → '))}</div></div>`).join('')||'<p class="muted">Nessuna soluzione verificata con gli attacchi attualmente supportati.</p>'}<details><summary>Attacchi e diagnostica</summary>${(d.source_analysis.attacks||[]).map(a=>`<div class="cmd"><b>${esc(a.attack||'Attacco')}</b><div class="muted small">Stato: ${esc(a.status||'n/d')} · Spazio chiavi: ${Number(a.keyspace||0).toLocaleString()} · Tentativi: ${Number(a.seeds_tested??a.keys_tested??0).toLocaleString()}</div><div>${esc(a.reason||'')}</div></div>`).join('')}</details></section>`:'';
let imageInfo=d.image_analysis?`<section class="panel"><h2>Analisi pixel immagine</h2><div class="grid"><div class="stat"><b>Dimensioni</b><span>${d.image_analysis.width} × ${d.image_analysis.height}</span></div><div class="stat"><b>Modalità</b><span>${esc(d.image_analysis.mode)}</span></div><div class="stat"><b>Bit-plane</b><span>${d.image_analysis.bitplanes_generated?'generati':'saltati per limite pixel'}</span></div></div><div style="margin-top:12px">${Object.entries(d.image_analysis.channels||{}).map(([k,v])=>`<div class="stat" style="display:inline-block;margin:4px"><b>${esc(k)} · LSB 1 ratio</b><span>${esc(v.lsb_one_ratio)} (${Number(v.lsb_one_count).toLocaleString()} bit a 1)</span></div>`).join('')}</div></section>`:'';
let mediaInfo=d.media_probe?`<section class="panel"><h2>Flussi multimediali</h2><p class="muted small">Formato: ${esc(d.media_probe.format?.format_name||'n/d')} · Durata: ${esc(d.media_probe.format?.duration||'n/d')} s</p>${(d.media_probe.streams||[]).map(s=>`<div class="finding info"><b>Stream ${esc(s.index)} · ${esc(s.codec_type)} · ${esc(s.codec_name)}</b><div>${s.width?`${s.width}×${s.height}`:''} ${s.sample_rate?`· ${s.sample_rate} Hz`:''} ${s.channels?`· ${s.channels} canali`:''}</div></div>`).join('')}</section>`:'';
let archiveInfo=d.archive_inventory?`<section class="panel"><h2>Inventario archivio (${d.archive_inventory.entry_count} entry)</h2>${(d.archive_inventory.warnings||[]).map(w=>`<div class="finding warning">${esc(w)}</div>`).join('')}<div style="max-height:300px;overflow:auto">${(d.archive_inventory.entries||[]).map(x=>`<div class="stat" style="margin:5px 0"><b>${esc(x.name)}</b><span>${Number(x.size||0).toLocaleString()} byte · ${x.safe_relative_path?'percorso relativo':'percorso da verificare'}</span></div>`).join('')}</div><p class="muted small">Nessun file estratto.</p></section>`:'';
let frameInfo=d.frame_differences_top?`<section class="panel"><h2>Variazioni tra frame</h2>${d.frame_differences_top.map(x=>`<div class="finding info">${esc(x.from)} → ${esc(x.to)} · differenza media ${esc(x.mean_absolute_difference)}</div>`).join('')}</section>`:'';
let dbInfo=d.database_inventory?`<section class="panel"><h2>Schema database</h2>${(d.database_inventory.tables||[]).map(x=>`<div class="finding info"><b>${esc(x.type)} · ${esc(x.name)}</b><div><code>${esc(x.schema||'')}</code></div></div>`).join('')||'<span class="muted">Nessuna tabella rilevata</span>'}</section>`:'';
$('#output').classList.remove('hidden');$('#output').innerHTML=`<section class="panel"><div class="top"><div><h2>${esc(d.filename)}</h2><span class="pill">${esc(d.category)}</span><span class="pill">${esc(d.signature_type)}</span><p class="muted small">${esc(d.file_utility_type||'')}</p></div><button id="downloadReport" class="secondary">Scarica report JSON</button></div><div class="grid"><div class="stat"><b>Dimensione</b><span>${Number(d.size_bytes).toLocaleString()} byte</span></div><div class="stat"><b>Entropia</b><span>${esc(d.entropy)} / 8</span></div><div class="stat"><b>Comandi eseguiti</b><span>${d.summary.tools_run}</span></div><div class="stat"><b>SHA-256</b><span>${esc(d.sha256)}</span></div></div></section>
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
$('#strategyQuery').addEventListener('input',()=>loadStrategies());$('#strategyCategory').addEventListener('change',()=>loadStrategies());
$('#strategyResults').addEventListener('click',async e=>{const copy=e.target.closest('[data-copy]');if(copy){navigator.clipboard.writeText(decodeURIComponent(copy.dataset.copy));return}const button=e.target.closest('[data-verify]');if(!button)return;button.disabled=true;const id=button.dataset.verify;const pre=document.getElementById('verify-'+id);pre.classList.remove('hidden');pre.textContent='Verifica non invasiva in corso…';try{const r=await fetch(`/api/strategies/${encodeURIComponent(id)}/verify`,{method:'POST'});const d=await r.json();pre.textContent=JSON.stringify(d,null,2)}catch(err){pre.textContent='Errore: '+err.message}finally{button.disabled=false}});
$('#smtForm').addEventListener('submit',async e=>{e.preventDefault();const f=$('#smtFile').files[0];if(!f)return;const pre=$('#smtResult');pre.classList.remove('hidden');pre.textContent='Risoluzione Z3…';const fd=new FormData();fd.append('file',f);try{const r=await fetch('/api/symbolic/smt',{method:'POST',body:fd});const d=await r.json();if(!r.ok)throw Error(d.detail||'Errore');pre.textContent=JSON.stringify(d,null,2)}catch(err){pre.textContent='Errore: '+err.message}});
$('#angrForm').addEventListener('submit',async e=>{e.preventDefault();const f=$('#angrFile').files[0];if(!f)return;const pre=$('#angrResult');pre.classList.remove('hidden');pre.textContent='Analisi simbolica in corso…';const fd=new FormData();fd.append('file',f);fd.append('stdin_length',$('#angrLength').value);fd.append('timeout_seconds',$('#angrTimeout').value);fd.append('find_text',$('#angrFindText').value);try{const r=await fetch('/api/symbolic/angr',{method:'POST',body:fd});const d=await r.json();if(!r.ok)throw Error(d.detail||'Errore');pre.textContent=JSON.stringify(d,null,2)}catch(err){pre.textContent='Errore: '+err.message}});
loadTools();loadStrategies();loadSymbolic();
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
    return {"status": "ok", "version": "2.4.1", "llm_used": False, "network_calls": False, "source_execution": False}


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
