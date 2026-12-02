# CTF Arsenal 2.4 – architettura senza LLM

Questa build non include un modello linguistico e non contiene un adapter per servizi LLM.

## Flusso deterministico

`file -> firma -> categoria -> regole -> tool/algoritmo -> evidenza -> verifica`

La selezione delle pipeline è esplicita nel codice. Ogni esecuzione è associata a:
- file di input e relativo SHA-256;
- categoria e firma riconosciuta;
- nome del tool, argomenti, durata, return code e output limitato;
- artefatti derivati salvati nel workspace;
- candidati di flag individuati con pattern statici.

## Vincoli

- Nessun modello locale o remoto.
- Nessuna chiamata API o download di modelli.
- Nessuna telemetria.
- Nessun comando shell generato o interpretato: gli eseguibili sono allowlisted e invocati con `shell=False`.
- I comandi suggeriti sono testo da revisione umana e non vengono eseguiti automaticamente.
- I campioni non vengono avviati; macro e contenuti incorporati non vengono eseguiti.
- Gli archivi vengono inventariati. Per i bundle ZIP CTF, solo file sorgente e piccoli
  file di output con percorsi relativi sicuri possono essere copiati in un workspace
  dedicato; non vengono mai eseguiti.
- Volatility viene proposto ma non lanciato automaticamente per evitare tentativi di download di symbol table.

La classificazione può usare euristiche esplicite e punteggi documentabili, ma non inferenza linguistica. Il modulo `crypto_solver.py` usa una ricerca deterministica a profondità limitata: prova cifrari e encoding singoli e concatenati (beam search), registra l'ordine dei passaggi e distingue le soluzioni indipendenti dalle ipotesi che assumono un noto prefisso di flag.

Il modulo `source_analyzer.py` analizza i sorgenti Python tramite AST, estrae import, funzioni, costanti, chiamate e trasformazioni; non importa né esegue il codice della challenge. Attualmente include attacchi verificabili per un modello di cifrario custom composto da XOR/S-Box/P-Box/XOR con seed Python `random` di lunghezza ridotta, e per una sostituzione ad alfabeto rotante con chiave da 1 a 25. Rileva inoltre pattern AES/ECB, uso di PRNG, tabelle S/P e lunghezze chiave palesemente errate. Non è un decompilatore generale: trasformazioni non riconosciute vengono segnalate come non supportate, non indovinate.


## Symbolic execution and strategy catalogue (2.4)

- Z3 consumes SMT-LIB2 constraints supplied by the analyst; it does not invent
  constraints or infer source semantics automatically.
- angr explores local CTF binaries using VEX symbolic emulation, with bounded
  stdin, path steps, active states and a killable child process timeout.
- angr is not represented as a malware sandbox. Only authorized CTF binaries
  should be analyzed; use a disposable Kali VM for untrusted samples.
- The playbook is a curated deterministic catalogue. Search is local string/tag
  filtering. Verification checks fixed, benign version/help invocations and
  small built-in test vectors; it never runs the attack command templates.
