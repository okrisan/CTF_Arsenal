# CTF Arsenal 2.5.0

**Workbench locale e deterministico per digital forensics e challenge CTF su Kali Linux.**

## Configurazione della V2

- **Interfacce:** dashboard Web locale + menu interattivo da terminale (TUI) + CLI.
- **Autonomia:** triage automatico ed esecuzione limitata degli strumenti locali compatibili.
- **LLM:** nessuno. Nessun modello locale o cloud, nessuna API AI, nessuna pianificazione tramite prompt.
- **Ambito:** digital forensics, steganografia, immagini, video, audio, PCAP, archivi, documenti, disk image, memory dump e analisi file.

Il motore decisionale usa regole esplicite, firme dei formati, analisi statica, algoritmi deterministici e strumenti specialistici già esistenti. Non promette di risolvere ogni challenge: mostra ciò che ha osservato, i comandi effettivamente eseguiti, i limiti incontrati e i test successivi suggeriti.


## 0. Dashboard Web e personalizzazione (2.5.0)

La dashboard Web adotta una grafica scura tra Cyberpunk Terminal e Digital Forensics.
La navigazione separa Panoramica, Nuova analisi, Strumenti, Knowledge Base e Impostazioni.
La Knowledge Base si apre su una pagina dedicata e non occupa la schermata iniziale.

In **Impostazioni** puoi scegliere tra sei palette (Verde Arsenal, Amber Ops, Cyan Matrix,
Violet Trace, Crimson Alert e Ice Protocol) oppure selezionare un colore personalizzato.
La preferenza viene salvata nel browser e riapplicata alla visita successiva.

Le attività recenti mostrate nella dashboard sono un riepilogo locale del browser corrente;
i report completi restano nel workspace server dell'applicazione.

## 1. Installazione automatica su Kali Linux

La distribuzione include tre script per configurare e avviare tutto senza
attivare manualmente il virtualenv. Dalla directory del progetto esegui:

```bash
chmod +x setup.sh start.sh activate.sh
./setup.sh
```

`setup.sh` esegue in modo idempotente queste operazioni:

1. controlla Python (richiesto >= 3.10) e i privilegi necessari;
2. aggiorna APT e installa i pacchetti Kali disponibili per forensics, immagini,
   multimedia, PCAP, PDF, disk forensics, reverse engineering e strumenti CTF;
3. crea o riutilizza `.venv` nella directory del progetto;
4. installa CTF Arsenal e le dipendenze Python principali;
5. tenta l'installazione di angr, Z3, oletools, Volatility 3, hashid,
   PyCryptodome e zsteg;
6. controlla la CLI, l'inventario Kali e i motori symbolic.

Per impostazione predefinita tenta l'installazione di tutti i componenti. Alcuni
strumenti sono opzionali e possono non essere presenti nei repository configurati
o non avere una wheel compatibile con la versione Python: in tal caso il setup
mostra un avviso e mantiene installata la parte principale dell'applicazione.

Opzioni utili:

```bash
./setup.sh --help
./setup.sh --skip-system-tools   # non modifica i pacchetti APT
./setup.sh --skip-symbolic       # non installa angr e Z3
./setup.sh --skip-python-extras  # salta oletools/Volatility/hashid/PyCryptodome
./setup.sh --skip-zsteg          # salta zsteg/RubyGems
```

### Avvio

La dashboard Web è l'avvio predefinito; `start.sh` usa sempre il Python del
virtualenv del progetto:

```bash
./start.sh             # Web su http://127.0.0.1:8000
./start.sh tui         # menu interattivo TUI
./start.sh doctor      # inventario degli strumenti installati
./start.sh strategies search pcap
```

Per attivare il virtualenv nella shell corrente e usare direttamente i comandi:

```bash
source ./activate.sh
ctf-arsenal doctor
ctf-arsenal symbolic-doctor
ctf-arsenal serve
```

### Installazione manuale

Se preferisci gestire manualmente i pacchetti, installa le dipendenze base e
quelle di sistema indicate da `setup.sh`, quindi esegui:

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip build-essential
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip setuptools wheel
pip install -e .
pip install -r requirements-symbolic.txt  # opzionale: angr + Z3
```

`requirements.txt` contiene soltanto le dipendenze Python core; i motori symbolic
restano separati in `requirements-symbolic.txt`.

Verifica quali strumenti sono presenti:

```bash
ctf-arsenal doctor
ctf-arsenal symbolic-doctor
```

Gli strumenti non disponibili vengono segnalati come tali. Il programma continua
a funzionare con quelli installati e genera comandi suggeriti per gli altri.

## 2. Solver crypto deterministico e composito

CTF Arsenal esegue il solver anche sulle stringhe estratte dagli artefatti testuali. Non si limita a provare un solo cifrario: esplora pipeline concatenate fino a quattro passaggi, con beam search e budget configurabili.

Tecniche incluse: Caesar/ROT, Atbash, affine, Rail Fence, ROT47, Vigenère con dizionario locale, XOR a byte singolo, XOR repeating-key con chiavi comuni e ipotesi known-plaintext basate su prefissi noti, Base16/32/58/64/Base64url/Base85, URL percent-encoding e HTML entities. La stessa famiglia di encoding può essere applicata più volte per gestire livelli annidati.

Esempi di catene tentate: `Base64 → URL decode`, `Base64 → Caesar`, `Hex → XOR`, `Base64 → Atbash → Vigenère`. Le soluzioni con un prefisso flag assunto a priori sono mostrate separatamente come **ipotesi**, non come risultati indipendenti.

Solver diretto da terminale:

```bash
python -m ctf_arsenal crypto 'cixd{xsb_zxbpxo_jlofqrof_qb_pxirqxkq}'
python -m ctf_arsenal crypto 'CIPHERTEXT' --max-depth 5 --beam-width 64
```

Il solver è deterministico e offline. I limiti di profondità, ampiezza della beam e numero di stati evitano ricerche combinatorie senza bound; non equivale a una ricerca esaustiva di ogni possibile cifratura.

## 3. Interfaccia terminale

```bash
python -m ctf_arsenal
# oppure esplicitamente
python -m ctf_arsenal tui
```

Il menu consente di analizzare un artefatto, verificare gli strumenti e avviare la dashboard Web.

Analisi diretta dalla CLI:

```bash
python -m ctf_arsenal analyze ./challenge.pcap
python -m ctf_arsenal analyze ./evidence.png --output-dir ./runs
python -m ctf_arsenal analyze ./recording.mp4 --no-media-extraction
```

Ogni analisi CLI crea una directory dedicata in `./runs/<job-id>/`. Il campione originale viene copiato byte per byte e il workspace contiene `report.json` e gli eventuali artefatti derivati.

## 4. Dashboard Web

```bash
python -m ctf_arsenal serve
```

Apri <http://127.0.0.1:8000>.

La documentazione API è disponibile su <http://127.0.0.1:8000/api/docs>.

I job Web e i relativi artefatti vengono salvati in:

```text
~/.local/share/ctf-arsenal/runs/<job-id>/
```

Con **Scarica bundle del job** si scarica uno ZIP con report, campione originale e artefatti derivati. L'evidenza originale resta nel workspace finché il job non viene eliminato.

Il server Web usa `127.0.0.1` come indirizzo predefinito. Non esporlo direttamente a Internet o a una rete non fidata.

## 5. Pipeline automatiche

| Tipo di evidenza | Controlli automatici / strumenti integrati |
|---|---|
| Tutti i file | SHA-256/MD5, entropia globale e a blocchi, stringhe ASCII e UTF-16LE, riconoscimento firme, `file`, `exiftool`, `binwalk`; solver crypto composito sulle stringhe testuali |
| Immagini | Statistiche dei canali con Pillow, stream LSB per canale, immagini bit-plane 0/1, `identify`, `pngcheck`, `zsteg`, `steghide info`, OCR con `tesseract`; verifica dati dopo marker JPEG/PNG |
| Video | `ffprobe`, campionamento adattivo dei frame con `ffmpeg`, contact sheet, classifica delle differenze tra frame, OCR su frame selezionati, estrazione audio e spettrogramma |
| Audio | `ffprobe`, conversione WAV limitata, generazione dello spettrogramma quando il filtro FFmpeg è disponibile |
| PCAP/PCAPNG | Gerarchia protocolli e conversazioni IP con `tshark`, campi dei pacchetti e filtri suggeriti; risoluzione nomi disabilitata (`-n`) |
| ZIP/TAR | Inventario, controllo dei percorsi e avvisi su rapporti di compressione sospetti; **nessuna estrazione automatica** |
| 7z/RAR/GZIP | Elenco con `7z l`, se disponibile; **nessuna estrazione automatica** |
| PDF | `pdfinfo`, `qpdf --check`, `pdfdetach -list`, `pdftotext`, rendering delle prime quattro pagine con `pdftoppm` e OCR, se disponibile |
| Office/OLE | Analisi statica con `oleid` e `olevba`; le macro non vengono mai eseguite |
| Disk image | `ewfinfo`, `mmls`, `fsstat`; nessun mount e nessuna scrittura sull'immagine |
| Memory dump | Rilevamento di Volatility e suggerimenti di comandi offline; nessuna esecuzione automatica |
| Candidati ELF/PE | `readelf`, `objdump`; il binario non viene mai avviato |
| SQLite | Apertura immutabile read-only e inventario dello schema; nessuna query SQL fornita dall'utente viene eseguita |

Un comando compare in **commands_run** solo se CTF Arsenal lo ha effettivamente tentato. Vengono conservati comando, codice di uscita, durata, output e stato di timeout. I comandi in **suggested_commands** sono proposte e non vengono eseguiti automaticamente.

## 6. Garanzia di assenza LLM

- Nessun LLM viene usato per classificare, pianificare, risolvere o spiegare una challenge.
- Nessun Ollama, download di modelli, API AI, prompt, telemetria o analytics.
- L'analisi non richiede chiamate remote.
- La selezione dei tool si basa su evidenze osservabili: firma, categoria, estensione, metadata e disponibilità degli strumenti.
- Le flag candidate vengono individuate con espressioni regolari statiche e devono essere verificate manualmente o con un controllo specifico della challenge.
- I processi esterni usano una allowlist, argomenti separati e `shell=False`: non vengono eseguite pipeline shell generate dinamicamente.

Il nome è **CTF Arsenal**: questa versione è un motore forensics deterministico, non un'applicazione basata su LLM.

## 7. Sicurezza e limiti operativi

- Le evidenze caricate sono input non fidati. Non analizzare file sconosciuti su una macchina che contiene dati sensibili.
- Usa Kali in una VM aggiornata e sacrificabile; non eseguire l'applicazione come root.
- L'applicazione non avvia il campione, ma i parser specialistici possono contenere vulnerabilità. Mantienili aggiornati e usa snapshot della VM.
- I processi hanno timeout e output registrato limitato. Il limite predefinito per upload/input è 512 MiB.
- Gli archivi ZIP/TAR vengono inventariati, non estratti. `foremost` viene suggerito ma non avviato automaticamente.
- Volatility viene suggerito ma non avviato automaticamente, per evitare download automatici di symbol table.
- Le conversioni audio/video scrivono i file derivati esclusivamente nel workspace del job.
- Non vengono inviati pacchetti di rete. L'analisi PCAP è locale e usa `tshark -n`.
- La dashboard usa `127.0.0.1`; questa build locale single-user non include autenticazione.

## 8. Struttura del progetto

```text
ctf-arsenal-v2/
├── ctf_arsenal/
│   ├── analyzer.py       # pipeline forensics deterministiche
│   ├── signatures.py     # firme, entropia ed estrazione stringhe
│   ├── crypto_solver.py  # cifrari/encoding e ricerca di combinazioni
│   ├── tools.py          # runner allowlist degli strumenti locali
│   ├── cli.py            # CLI + TUI
│   └── web.py            # dashboard FastAPI ed endpoint dei job
├── tests/
├── pyproject.toml
└── README.md
```

## 9. Test

Per eseguire l'intera suite (inclusi i test funzione) installa le dipendenze di sviluppo ed esegui:

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

I test verificano firme, entropia, estrazione stringhe, inventario archivi senza estrazione, runner allowlist, pipeline immagini, solver crypto composto, analisi statica dei sorgenti, API Web, Playbook, motori symbolic opzionali e script di setup/avvio.

## 10. Limiti attuali e prossimi sviluppi

Questa versione implementa l'ambito forensics selezionato e entrambe le interfacce, più un solver deterministico di cifrari classici e combinazioni. Non è ancora un solver universale: AES/RSA richiedono parametri, attacchi e spazio di ricerca dedicati. Le estensioni più utili sono:

1. Rilevatori deterministici Morse/DTMF/SSTV sugli spettrogrammi audio.
2. Ricostruzione stream TCP PCAP ed estrazione oggetti in workspace dedicato.
3. Workflow Sleuth Kit con offset partizioni e carving dei file cancellati previa conferma.
4. Selezione dei plugin Volatility dopo il rilevamento delle symbol table locali.
5. Sandbox container per i parser con una superficie d'attacco più ampia.
6. Regole di evidenza configurabili e formati flag specifici per challenge.

Tutti questi moduli possono essere sviluppati senza LLM.


## Source-assisted cryptanalysis (2.3)

Analyze multiple Python source files and their ciphertext/output together. The engine
uses Python AST and bounded, explicit attack models; challenge code is never imported
or executed. It currently recognizes and attacks:

- Python `random.seed(bytes)` + `random.getrandbits()` **and** `random.Random(seed)` +
  `getrandbits()` when the seed has a statically visible, bounded length.
- Custom block pipelines statically recoverable as XOR → S-Box → P-Box → XOR: the
  tool validates that the S-Box/P-Box are invertible, enumerates candidate seeds,
  reverses the pipeline, checks padding/flag structure, then re-encrypts the result
  and accepts it only when the produced ciphertext matches byte for byte.
- Small rotating-alphabet substitution keys generated from `random.randint(1,25)`.
- AES mode/primitive use, ECB, PRNG use, XOR operations, S-Box/P-Box constants and
  permutation validity, small keyspace assertions, and invalid literal AES key lengths.
- ZIP bundles containing safe relative `.py` source files and related `.txt`, `.out`,
  `.enc`, `.cipher`, `.bin` or `.dat` evidence files.

CLI example:

```bash
ctf-arsenal source AES.py output.txt challenge.py --output source-report.json
```

The Web dashboard includes a multi-file **Analisi sorgenti + ciphertext** upload and
`POST /api/analyze-source`. ZIPs uploaded in the ordinary analysis form are also scanned
for safe, relative source/output members. The default maximum enumerated seed is two
bytes and 1,000,000 candidates. Increase limits deliberately; the search is deterministic.

Examples:

```bash
# Source files + related ciphertext/output files
ctf-arsenal source AES.py output.txt --output source-report.json

# One ZIP challenge bundle; source-assisted analysis is embedded in report.json
ctf-arsenal analyze challenge_bundle.zip
```

This is not a general-purpose decompiler or universal symbolic executor. It does not
execute challenge code, import uploaded Python modules or evaluate expressions with
`eval`. Unsupported custom transformations are reported as findings rather than guessed.


## CTF Arsenal 2.4.1: symbolic solving and strategy playbook

### Symbolic tools (optional)

The core application remains usable without the advanced dependencies. Install
angr and Z3 only when required:

```bash
pip install -e '.[symbolic]'
# or: pip install -r requirements-symbolic.txt
ctf-arsenal symbolic-doctor
```

Solve a user-authored SMT-LIB2 model:

```bash
ctf-arsenal solve-smt examples/simple_xor.smt2 --timeout-ms 10000 --models 1
```

Analyze an authorized local crackme using symbolic stdin (angr VEX emulation;
the native executable is not launched as a host process):

```bash
ctf-arsenal symbolic ./challenge --stdin-length 32 \
  --find-text 'Correct' --timeout 45 --max-steps 3000
```

You can instead identify the success basic-block address and one or more failure
addresses:

```bash
ctf-arsenal symbolic ./challenge --stdin-length 24 \
  --find-address 0x401234 --avoid 0x401280 --timeout 45
```

The initial angr integration symbolically models printable stdin, limits the
input length, active states, steps and wall-clock runtime. It is a CTF-oriented
path exploration helper, not a general binary sandbox and not a universal
symbolic executor for every syscall, anti-debug trick or library.

### Strategy playbook

Il catalogo incluso contiene 23 strategie in 10 categorie (forensics, steganografia, multimedia, PCAP, disk/memory/document forensics, crittografia, reverse engineering e web CTF).

Search strategies from the terminal:

```bash
ctf-arsenal strategies search pcap
ctf-arsenal strategies search rsa --category cryptography
ctf-arsenal strategies show image-lsb
ctf-arsenal strategies verify image-lsb
```

The Web dashboard also contains a searchable Playbook. Each strategy includes:
- when to use it and how the technique works;
- an ordered workflow;
- Kali-oriented command templates with placeholders;
- cautions and prerequisites;
- a local verification action.

Verification checks tool presence/version/help using fixed argument arrays and
runs small internal test vectors for supported built-in solvers. It does **not**
execute the operational command templates, send network traffic, run uploaded
source code, or attack arbitrary targets.

### No-LLM guarantee

No LLM, local model, prompt-based decision engine or remote AI API is used.
All symbolic constraints and attack goals are explicit inputs; strategy ranking
is search/filter logic over a curated catalogue.
