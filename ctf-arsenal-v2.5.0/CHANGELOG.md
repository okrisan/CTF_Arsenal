## 2.5.0

- Ridisegnata la dashboard con stile Cyberpunk Terminal + Digital Forensics.
- Aggiunta navigazione separata per Dashboard, Nuova analisi, Strumenti, Knowledge Base e Impostazioni.
- Spostata la Knowledge Base su una schermata dedicata, accessibile dal menu.
- Aggiunte sei palette cromatiche e un selettore colore personalizzato.
- Salvata la preferenza di colore nel browser e mantenute le funzionalità/API esistenti.
- Rimossi dalla GUI i riferimenti all'architettura interna non pertinenti all'uso.
- Aggiunta una lista delle analisi recenti salvata localmente nel browser.

## 2.4.1

- Added `setup.sh` for Kali/Debian: installs available APT tools, creates/reuses `.venv`, installs core and optional Python dependencies, and runs post-install checks.
- Added `start.sh` to launch Web/TUI/CLI using the project venv without manual activation.
- Added `activate.sh` for users who want to activate the venv in their current shell, including the user Ruby gem path for zsteg.
- Split `requirements.txt` (core runtime) from `requirements-symbolic.txt` (optional angr/Z3), matching `pyproject.toml`.
- Added setup flags to skip system packages or selected optional components; unavailable packages are reported without blocking core installation.
- Bumped application version to 2.4.1.

# Changelog

## 2.3.0

- Aggiunto `source_analyzer.py`: analisi statica Python tramite AST, senza importare o eseguire il codice della challenge.
- Rilevamento di import, funzioni, costanti, chiamate PRNG, XOR, S-Box/P-Box, AES/ECB e controlli di lunghezza chiave.
- Aggiunto recupero seed deterministico per pipeline custom XOR → S-Box → P-Box → XOR quando `random.seed(bytes)`, `getrandbits`, block size e tabelle sono ricostruibili dal sorgente.
- Aggiunta enumerazione della sostituzione ad alfabeto rotante con 25 chiavi iniziali.
- Aggiunta CLI `ctf-arsenal source <sorgenti...> <output...>` con limiti espliciti sullo spazio di ricerca e report JSON.
- Aggiunta UI multi-file e API `POST /api/analyze-source`.
- I bundle ZIP CTF possono analizzare in workspace i sorgenti Python sicuri e i relativi file `.txt/.out/.enc/.cipher/.bin/.dat`, senza eseguire i sorgenti.
- Integrati i risultati source-assisted nei report forensics e nella lista delle flag candidate.
- Aggiunti test per seed brute force, cifrario ad alfabeto rotante, chiave AES vuota, bundle ZIP e API Web.
- Nessun LLM, nessuna API AI e nessuna esecuzione dei sorgenti caricati.


## 2.1.0

- Aggiunto `crypto_solver.py`: solver deterministico per Caesar/ROT, Atbash, affine, Rail Fence, ROT47, Vigenere, XOR single-byte/repeating-key, Base16/32/58/64/Base64url/Base85, URL e HTML entities.
- Aggiunta ricerca di combinazioni fino a quattro passaggi con beam search, deduplicazione degli stati, priorità per famiglie di trasformazioni e limiti su byte, profondità, beam e stati.
- Integrato il solver nell'analisi automatica dei testi e delle stringhe estratte dagli artefatti.
- Aggiunto pannello Web con pipeline di decodifica, statistiche di ricerca, soluzioni e ipotesi known-plaintext separate.
- Aggiunto comando `crypto` alla CLI e opzione dedicata nel menu TUI.
- Aggiunti test per la challenge Caesar e per una catena Base64 → URL decode.
- Nessun LLM, nessuna API, nessuna chiamata di rete.



## 2.0.0

- Aggiunta dashboard Web locale e CLI/TUI interattiva.
- Rimosso ogni riferimento operativo a LLM e API AI: motore interamente deterministico.
- Aggiunti inventario strumenti Kali, runner allowlist `shell=False`, timeout e output limitato.
- Aggiunti hash, entropia globale/a blocchi, stringhe ASCII/UTF-16LE e riconoscimento firme.
- Aggiunta analisi immagini con bit-plane 0/1, estrazione LSB per canale, OCR e steganografia tramite tool esistenti.
- Aggiunta analisi video con ffprobe, estrazione limitata di frame, contact sheet, differenze e traccia audio.
- Aggiunto audio WAV derivato e spettrogramma FFmpeg.
- Aggiunte pipeline per PCAP, PDF, Office/OLE, archivi, SQLite, disk image, memory dump e binari ELF/PE.
- Aggiunti report JSON, workspace per job, bundle ZIP e comandi suggeriti.
- Aggiunti test automatici per regole, runner e pipeline immagine.


## 2.4.0

- Added optional Z3 SMT-LIB2 solver with timeouts and bounded model enumeration.
- Added optional angr stdin symbolic execution with find/avoid addresses or
  success-output text, step/state caps, and a hard child-process timeout.
- Added a searchable strategy playbook with command templates, explanations,
  workflows, cautions and non-invasive local verification.
- Added CLI, TUI and Web API/UI entry points for the new features.
- Kept all LLM and remote AI integrations excluded.
