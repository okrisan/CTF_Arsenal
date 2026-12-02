"""Searchable CTF strategy playbook with safe local verification checks."""
from __future__ import annotations

import shutil
import subprocess
import time
from typing import Any


# Commands are instructional templates with placeholders; verification never executes them.
STRATEGIES: list[dict[str, Any]] = [
    {
        "id": "file-identification", "title": "Identificazione reale del file", "category": "forensics",
        "difficulty": "base", "tags": ["magic bytes", "mime", "estensione", "file"],
        "summary": "Determina il formato dai magic bytes, non fidarti dell'estensione.",
        "when": "Primo passo quando ricevi un file sconosciuto o con estensione sospetta.",
        "how": "file confronta le firme binarie con il database magic e propone il tipo più probabile. Una discrepanza tra estensione e tipo è un indizio di file rinominato o incorporato.",
        "commands": ["file -k <file>", "xxd -g 1 -l 128 <file>", "hexdump -C -n 256 <file>"],
        "workflow": ["Calcola hash e conserva l'originale.", "Esegui file -k e controlla i primi byte.", "Confronta firma, MIME ed estensione.", "Se emerge un contenitore, passa a binwalk o al parser specifico."],
        "verify_tools": {"file": ["--version"], "xxd": ["-h"]},
        "cautions": ["Non aprire né eseguire un file sconosciuto.", "Le firme possono essere alterate o ambigue."],
    },
    {
        "id": "strings-hex", "title": "Stringhe e ispezione esadecimale", "category": "forensics",
        "difficulty": "base", "tags": ["strings", "xxd", "ascii", "header"],
        "summary": "Estrae stringhe leggibili e ispeziona header, trailer e strutture binarie.",
        "when": "File binari, eseguibili, dump, immagini o output di cifrari custom.",
        "how": "strings individua sequenze stampabili; xxd mostra gli offset e i byte. Le stringhe possono rivelare path, flag, nomi di funzioni o dati incorporati, ma non sono una prova autonoma.",
        "commands": ["strings -a -n 5 <file> | head -200", "xxd -g 1 -l 512 <file>", "strings -a -el <file> | head -100"],
        "workflow": ["Parti dalle prime e ultime 512 byte.", "Estrai stringhe ASCII e UTF-16LE.", "Cerca pattern, URL, path, flag e messaggi d'errore.", "Correla ogni stringa con offset e hash del campione."],
        "verify_tools": {"strings": ["--version"], "xxd": ["-h"]},
        "cautions": ["Pipe e redirezioni sono esempi da terminale, non vengono eseguiti dalla verifica interna.", "Non interpretare stringhe isolate senza contesto."],
    },
    {
        "id": "metadata-exif", "title": "Metadati eEXIF", "category": "steganography",
        "difficulty": "base", "tags": ["exif", "metadata", "comment", "gps"],
        "summary": "Esamina metadati, commenti, software, timestamp e campi non standard.",
        "when": "JPEG, TIFF, PNG, audio/video e documenti con metadata.",
        "how": "ExifTool legge tag standard e proprietari. I metadati possono contenere indizi, testo aggiunto o timestamp incoerenti; normalmente non alterano i pixel dell'immagine.",
        "commands": ["exiftool -a -u -g1 <file>", "exiftool -b -Comment <file>", "exiftool -json -G1 <file>"],
        "workflow": ["Salva l'output completo dei tag.", "Controlla commenti, author, software e date.", "Cerca tag duplicati o sconosciuti.", "Confronta metadata con il contenuto effettivo del file."],
        "verify_tools": {"exiftool": ["-ver"]},
        "cautions": ["I metadati possono essere falsificati.", "Attenzione a dati GPS o identificativi personali nei report."],
    },
    {
        "id": "binwalk-carve", "title": "Firmware e file incorporati con Binwalk", "category": "forensics",
        "difficulty": "intermedio", "tags": ["binwalk", "carving", "embedded", "firmware"],
        "summary": "Individua firme di archivi, filesystem, immagini e oggetti incorporati.",
        "when": "Blob binari, firmware, file con dimensioni anomale o magic bytes multipli.",
        "how": "Binwalk scansiona offset per firme note e può proporre carving. Prima usa la modalità di sola scansione; estrai soltanto in una directory isolata e controlla i percorsi prima di usare i risultati.",
        "commands": ["binwalk <file>", "binwalk -E <file>", "binwalk -e --directory <out> <file>  # estrazione solo in workspace isolato"],
        "workflow": ["Esegui prima la scansione senza estrazione.", "Annota offset e firme.", "Carva una singola regione in un workspace dedicato.", "Rianalizza ogni oggetto estratto separatamente."],
        "verify_tools": {"binwalk": ["--help"]},
        "cautions": ["L'estrazione può creare molti file: usa quote di spazio e directory usa-e-getta.", "Non lanciare gli oggetti estratti."],
    },
    {
        "id": "image-lsb", "title": "Steganografia LSB e bit-plane", "category": "steganography",
        "difficulty": "intermedio", "tags": ["lsb", "zsteg", "bit plane", "png", "bmp"],
        "summary": "Esamina bit meno significativi, canali colore, alpha e piani di bit.",
        "when": "PNG/BMP o immagini con colori/rumore apparentemente anomali.",
        "how": "I dati possono essere codificati nei bit meno significativi dei canali RGB o alpha. zsteg automatizza test comuni su PNG/BMP; analisi personalizzate devono provare ordine dei canali, bit, endianness e compressione.",
        "commands": ["zsteg -a <image.png>", "zsteg -E 'b1,rgb,lsb,xy' <image.png> > extracted.bin", "identify -verbose <image.png>"],
        "workflow": ["Controlla dimensioni, palette e alpha.", "Esegui zsteg -a e conserva tutti i match.", "Estrai separatamente ogni ipotesi e applica file/strings/binwalk.", "Prova bit-plane e canali alternativi se zsteg non trova nulla."],
        "verify_tools": {"zsteg": ["--help"], "identify": ["-version"]},
        "cautions": ["I falsi positivi LSB sono comuni.", "Lavora su una copia e non risalvare l'originale con strumenti lossy."],
    },
    {
        "id": "steghide", "title": "Steghide e ricerca passphrase", "category": "steganography",
        "difficulty": "intermedio", "tags": ["steghide", "stegseek", "passphrase", "jpeg", "bmp"],
        "summary": "Controlla contenuti Steghide e verifica passphrase candidate in modo autorizzato.",
        "when": "JPEG/BMP/WAV/AU in challenge che cita steghide o allegati sospetti.",
        "how": "steghide info mostra se il contenitore è compatibile; extract richiede una passphrase. stegseek può testare dizionari contro contenuti Steghide, utile soltanto su challenge autorizzate.",
        "commands": ["steghide info <file>", "steghide extract -sf <file> -xf <out> -p '<passphrase>'", "stegseek <file> <wordlist>"],
        "workflow": ["Esegui info senza estrarre.", "Cerca indizi per la passphrase nella challenge.", "Testa una wordlist circoscritta se autorizzato.", "Verifica il file estratto con hash, file e strings."],
        "verify_tools": {"steghide": ["--version"], "stegseek": ["--help"]},
        "cautions": ["Non usare wordlist enormi senza un limite di tempo.", "Non riutilizzare passphrase o dati di terzi."],
    },
    {
        "id": "video-keyframes", "title": "Video: stream, keyframe e frame OCR", "category": "multimedia",
        "difficulty": "intermedio", "tags": ["ffmpeg", "ffprobe", "keyframe", "ocr", "frame"],
        "summary": "Inventaria tracce e campiona frame per trovare messaggi o anomalie temporali.",
        "when": "MP4/MKV/AVI o challenge basate su frame nascosti.",
        "how": "ffprobe elenca codec, stream e durata. FFmpeg estrae frame a intervalli o keyframe; Tesseract può leggere testo visibile. Per contenuti brevi usa estrazione più fitta e confronta frame consecutivi.",
        "commands": ["ffprobe -hide_banner -show_format -show_streams <video>", "ffmpeg -i <video> -vf 'fps=1' frames/frame_%05d.png", "ffmpeg -skip_frame nokey -i <video> -vsync vfr keyframes/%05d.png", "for f in frames/*.png; do tesseract \"$f\" stdout 2>/dev/null; done"],
        "workflow": ["Inventaria tutti gli stream.", "Estrai keyframe e poi campioni a intervalli.", "Genera contact sheet per ispezione visiva.", "Esegui OCR e confronta timestamp/frame sospetti.", "Estrai l'audio separatamente se presente."],
        "verify_tools": {"ffprobe": ["-version"], "ffmpeg": ["-version"], "tesseract": ["--version"]},
        "cautions": ["Il loop shell è illustrativo e non viene eseguito dal catalogo.", "Controlla durata e risoluzione per evitare output eccessivi."],
    },
    {
        "id": "audio-spectrogram", "title": "Audio: spettrogramma, Morse e DTMF", "category": "multimedia",
        "difficulty": "intermedio", "tags": ["audio", "spectrogram", "morse", "dtmf", "sstv"],
        "summary": "Converte audio in forme ispezionabili e cerca toni, pattern e dati visivi.",
        "when": "WAV/MP3/AAC o tracce audio estratte da un video.",
        "how": "FFmpeg converte il flusso in WAV PCM. Uno spettrogramma rende visibili variazioni di frequenza nel tempo; Morse e DTMF possono essere decodificati da durata e frequenze. SSTV richiede un decoder dedicato.",
        "commands": ["ffmpeg -i <input> -ac 1 -ar 44100 -c:a pcm_s16le audio.wav", "ffmpeg -i audio.wav -lavfi showspectrumpic=s=1600x900:legend=1 spectrogram.png", "sox audio.wav -n spectrogram -o spectrogram.png"],
        "workflow": ["Ascolta il file e controlla durata/canali.", "Normalizza una copia in PCM mono.", "Esamina spettrogramma e intervalli di silenzio.", "Prova decoder Morse/DTMF/SSTV coerenti con il pattern."],
        "verify_tools": {"ffmpeg": ["-version"], "sox": ["--version"]},
        "cautions": ["La normalizzazione può nascondere dinamiche: conserva l'originale.", "Non assumere Morse o DTMF senza evidenza spettrale."],
    },
    {
        "id": "pcap-overview", "title": "PCAP: inventario protocolli e conversazioni", "category": "network-forensics",
        "difficulty": "base", "tags": ["pcap", "tshark", "wireshark", "dns", "http"],
        "summary": "Costruisce una prima mappa dei protocolli, endpoint e flussi di rete.",
        "when": "PCAP/PCAPNG in challenge di network forensics.",
        "how": "TShark legge i pacchetti senza dover aprire una GUI. Le statistiche protocollo e conversation aiutano a trovare servizi inaspettati, beacon o trasferimenti voluminosi.",
        "commands": ["capinfos <capture.pcapng>", "tshark -r <capture.pcapng> -q -z io,phs", "tshark -r <capture.pcapng> -q -z conv,ip", "tshark -r <capture.pcapng> -Y 'dns or http'"],
        "workflow": ["Controlla durata, interfacce e numero pacchetti.", "Genera gerarchia protocolli e conversazioni.", "Filtra DNS, HTTP, TLS e protocolli insoliti.", "Segui i flussi interessanti e annota timestamp/stream ID."],
        "verify_tools": {"tshark": ["--version"], "capinfos": ["--version"]},
        "cautions": ["Il PCAP può contenere credenziali e dati personali.", "Non trasmettere i pacchetti catturati su reti reali."],
    },
    {
        "id": "pcap-follow-stream", "title": "PCAP: ricostruzione stream TCP", "category": "network-forensics",
        "difficulty": "intermedio", "tags": ["tcp stream", "follow", "http", "ftp", "tshark"],
        "summary": "Ricostruisce conversazioni applicative da segmenti TCP.",
        "when": "Trasferimenti, richieste HTTP, banner, protocolli testuali o dati frammentati.",
        "how": "I filtri Wireshark/TShark identificano lo stream TCP. Follow TCP stream concatena i payload nella sequenza logica; il numero stream si ricava dai campi tcp.stream.",
        "commands": ["tshark -r <capture.pcap> -Y 'tcp' -T fields -e tcp.stream | sort -nu", "tshark -r <capture.pcap> -q -z follow,tcp,raw,<stream_id>", "tshark -r <capture.pcap> -Y 'tcp.stream == <id>' -w stream.pcap"],
        "workflow": ["Elenca gli ID tcp.stream.", "Seleziona gli stream con endpoint e volumi interessanti.", "Ricostruisci i dati e controlla entrambe le direzioni.", "Riconosci eventuali file trasferiti e valida magic bytes/hash."],
        "verify_tools": {"tshark": ["--version"]},
        "cautions": ["La ricostruzione può contenere credenziali in chiaro.", "Non confondere payload TCP con un file completo."],
    },
    {
        "id": "disk-timeline", "title": "Disk forensics: partizioni e timeline", "category": "disk-forensics",
        "difficulty": "avanzato", "tags": ["sleuth kit", "mmls", "fls", "icat", "timeline"],
        "summary": "Mappa le partizioni e crea una timeline del filesystem senza montare in scrittura.",
        "when": "Immagini RAW/E01 e challenge su file cancellati o timeline.",
        "how": "mmls individua partizioni e offset; fls elenca entry incluse cancellate; icat legge i contenuti per inode. Sleuth Kit lavora direttamente sull'immagine e permette analisi riproducibili.",
        "commands": ["mmls <disk.img>", "fsstat -o <sector_offset> <disk.img>", "fls -r -d -o <sector_offset> <disk.img>", "icat -o <sector_offset> <disk.img> <inode> > recovered.bin"],
        "workflow": ["Calcola hash dell'immagine.", "Identifica partizioni e offset.", "Elenca file attivi/cancellati e costruisci timeline.", "Recupera singoli inode in una directory di output.", "Verifica hash e formato dei file recuperati."],
        "verify_tools": {"mmls": ["-V"], "fls": ["-V"], "icat": ["-V"]},
        "cautions": ["Usa immagini forensi in sola lettura.", "Gli offset sono spesso in settori: controlla l'unità richiesta dal tool."],
    },
    {
        "id": "memory-volatility", "title": "Memory forensics con Volatility 3", "category": "memory-forensics",
        "difficulty": "avanzato", "tags": ["memory", "volatility", "pslist", "netscan", "dump"],
        "summary": "Identifica processi, moduli, connessioni e artefatti da un memory dump.",
        "when": "Dump RAM in challenge di incident response o malware forensics.",
        "how": "Volatility 3 usa plugin specifici per enumerare processi, moduli, handle e connessioni. Il simbolismo deve essere disponibile localmente; il catalogo non scarica symbol table.",
        "commands": ["vol -f <memory.raw> windows.info", "vol -f <memory.raw> windows.pslist", "vol -f <memory.raw> windows.pstree", "vol -f <memory.raw> windows.netscan", "vol -f <memory.raw> windows.cmdline"],
        "workflow": ["Identifica OS e build con info.", "Esamina processi e albero processi.", "Correla cmdline, connessioni e moduli.", "Dumppa solo oggetti pertinenti e analizza le copie."],
        "verify_tools": {"vol": ["-h"], "volatility": ["-h"]},
        "cautions": ["Plugin e nomi possono variare con versione/OS.", "I dump possono contenere segreti e credenziali."],
    },
    {
        "id": "pdf-analysis", "title": "PDF: metadata, oggetti e allegati", "category": "document-forensics",
        "difficulty": "intermedio", "tags": ["pdfinfo", "pdfdetach", "qpdf", "objects", "javascript"],
        "summary": "Esamina struttura PDF, metadati, allegati, JavaScript e revisioni incrementali.",
        "when": "PDF con contenuti nascosti, allegati o messaggi sospetti.",
        "how": "pdfinfo mostra metadati; pdfdetach elenca allegati; qpdf --qdf rende più leggibile la struttura degli oggetti. La scansione è statica: non aprire il PDF in un viewer non aggiornato.",
        "commands": ["pdfinfo <file.pdf>", "pdfdetach -list <file.pdf>", "qpdf --qdf --object-streams=disable <file.pdf> expanded.pdf", "pdftotext -layout <file.pdf> -"],
        "workflow": ["Calcola hash e metadata.", "Estrai testo e inventaria allegati.", "Espandi gli object stream su una copia.", "Cerca oggetti /JavaScript, /EmbeddedFile e revisioni."],
        "verify_tools": {"pdfinfo": ["-v"], "pdfdetach": ["-v"], "qpdf": ["--version"]},
        "cautions": ["Non attivare JavaScript o link incorporati.", "Il rendering può attivare parser complessi: usa sandbox aggiornata."],
    },
    {
        "id": "office-macros", "title": "Office: macro e oggetti incorporati", "category": "document-forensics",
        "difficulty": "avanzato", "tags": ["oletools", "oleid", "olevba", "vba", "docm"],
        "summary": "Individua macro VBA, stream OLE e oggetti incorporati senza eseguirli.",
        "when": "DOC/DOCM/XLS/XLSM/PPT o file Office anomali.",
        "how": "oleid classifica indicatori OLE; olevba estrae e analizza macro VBA staticamente. strings e 7z possono aiutare sui formati OOXML che sono archivi ZIP.",
        "commands": ["oleid <office-file>", "olevba -a <office-file>", "7z l <office-file>", "7z x <office-file> -o<out>"],
        "workflow": ["Determina se è OLE o OOXML.", "Usa oleid per classificare.", "Estrai il codice VBA con olevba senza avviarlo.", "Cerca URL, PowerShell, AutoOpen e stringhe concatenate."],
        "verify_tools": {"oleid": ["--help"], "olevba": ["--help"], "7z": ["--help"]},
        "cautions": ["Non abilitare macro.", "L'estrazione degli archivi va fatta in una directory isolata."],
    },
    {
        "id": "crypto-classical", "title": "Cifrari classici e analisi di frequenza", "category": "cryptography",
        "difficulty": "base", "tags": ["caesar", "rot", "atbash", "vigenere", "affine", "rail fence"],
        "summary": "Classifica e prova cifrari classici con enumerazione di chiavi e statistiche linguistiche.",
        "when": "Ciphertext alfabetico, challenge con hint storici o flag trasformate.",
        "how": "Caesar e Affine hanno spazi chiave piccoli; Atbash è una sostituzione fissa; Vigenère richiede stima della lunghezza chiave con Kasiski/Friedman e scoring; trasposizioni cambiano l'ordine, non i simboli.",
        "commands": ["ctf-arsenal crypto '<ciphertext>' --max-depth 5", "python -m ctf_arsenal crypto '<ciphertext>' --beam-width 80"],
        "workflow": ["Verifica alfabeto e preservazione di spazi/punteggiatura.", "Prova Caesar, ROT, Atbash e Affine.", "Calcola frequenze e IC per sostituzioni/Vigenère.", "Prova trasposizioni e composizioni limitate.", "Verifica la flag con contesto o checksum esterno."],
        "verify_tools": {}, "builtin_test": "crypto-classical",
        "cautions": ["Lo score linguistico non certifica plaintext o flag.", "Per cifrari custom serve modellare l'algoritmo."],
    },
    {
        "id": "crypto-encoding", "title": "Encoding a strati e trasformazioni concatenate", "category": "cryptography",
        "difficulty": "base", "tags": ["base64", "hex", "base32", "url", "rot", "pipeline"],
        "summary": "Cerca più livelli di encoding/decoding in sequenza, senza confondere encoding e cifratura.",
        "when": "Stringhe con alfabeti Base-N, percent-encoding, esadecimale o pattern ripetuti.",
        "how": "Ogni decoder deve produrre output strutturalmente plausibile; il solver concatena trasformazioni entro profondità/beam limitati e conserva la pipeline usata.",
        "commands": ["ctf-arsenal crypto '<text>' --max-depth 6 --beam-width 100", "printf '%s' '<base64>' | base64 -d | xxd"],
        "workflow": ["Identifica charset e padding.", "Prova decoder Base/Hex/URL/HTML.", "Riclassifica ogni output dopo ciascun passaggio.", "Prova cifrari classici solo quando il testo risultante è compatibile."],
        "verify_tools": {"base64": ["--version"]}, "builtin_test": "crypto-encoding",
        "cautions": ["Base64 non è cifratura.", "Non trattare byte arbitrari come UTF-8 senza controlli."],
    },
    {
        "id": "rsa-common", "title": "RSA: controlli di debolezza più comuni", "category": "cryptography",
        "difficulty": "avanzato", "tags": ["rsa", "n e c", "factorization", "wiener", "rsa-ctf-tool"],
        "summary": "Esamina parametri RSA e prova attacchi noti solo quando le ipotesi sono soddisfatte.",
        "when": "Challenge fornisce n/e/c, più ciphertext o chiavi pubbliche.",
        "how": "Controlla dimensione di n, primi condivisi tra moduli, e piccolo, broadcast, p−q vicini e chiave privata piccola. Gli attacchi non si applicano a RSA correttamente parametrizzato.",
        "commands": ["RsaCtfTool --publickey pub.pem --attack all", "python - <<'PY'\nfrom math import gcd\n# confronta moduli n1,n2: gcd(n1,n2)\nPY", "openssl rsa -pubin -in pub.pem -text -noout"],
        "workflow": ["Raccogli n, e, c e tutti i parametri.", "Controlla moduli condivisi e dimensioni.", "Prova attacchi coerenti: Wiener, broadcast, common modulus, factoring.", "Verifica il plaintext ricifrando con i parametri pubblici."],
        "verify_tools": {"openssl": ["version"], "RsaCtfTool": ["--help"]},
        "cautions": ["Non usare 'attack all' su materiale non autorizzato.", "Il successo dipende da ipotesi specifiche; non è un attacco universale."],
    },
    {
        "id": "hash-audit", "title": "Hash: identificazione e audit wordlist", "category": "cryptography",
        "difficulty": "intermedio", "tags": ["hashcat", "john", "md5", "sha", "password hash"],
        "summary": "Identifica il formato hash e verifica password deboli su hash di challenge autorizzati.",
        "when": "Challenge fornisce hash, shadow simulato o dump di credenziali CTF.",
        "how": "Prima identifica algoritmo e formato; hashcat/John applicano wordlist, regole e maschere. Gli hash veloci non implicano necessariamente password facilmente recuperabili.",
        "commands": ["hashid '<hash>'", "john --wordlist=<wordlist> hashes.txt", "hashcat -m <mode> hashes.txt <wordlist>"],
        "workflow": ["Identifica algoritmo e parametri.", "Verifica integrità e formato degli hash.", "Scegli una wordlist contestuale e un budget.", "Usa regole/mask in modo progressivo.", "Convalida il candidato confrontando l'hash."],
        "verify_tools": {"john": ["--list=build-info"], "hashcat": ["--version"], "hashid": ["--help"]},
        "cautions": ["Usare esclusivamente hash forniti per la challenge o autorizzati.", "Attenzione a GPU, consumo energetico e limiti di tempo."],
    },
    {
        "id": "z3-smt", "title": "Constraint solving con Z3 / SMT-LIB", "category": "reverse-engineering",
        "difficulty": "avanzato", "tags": ["z3", "smt2", "bitvector", "constraints", "solver"],
        "summary": "Modella vincoli aritmetici/bitwise e lascia che Z3 trovi input o chiavi compatibili.",
        "when": "Crackme o sorgente con confronti, operazioni bitwise, checksum o condizioni concatenabili.",
        "how": "Si definiscono variabili simboliche, larghezze BitVec coerenti con overflow macchina e assert che rappresentano i controlli del programma. Z3 risolve SAT/UNSAT e restituisce un modello.",
        "commands": ["ctf-arsenal solve-smt constraints.smt2 --timeout-ms 10000", "z3 -smt2 constraints.smt2"],
        "workflow": ["Traduci i controlli in vincoli, mantenendo larghezza e signedness.", "Crea un file SMT-LIB2 e aggiungi check-sat/get-model.", "Imposta timeout e numero massimo di modelli.", "Convalida il modello con una reimplementazione indipendente del controllo."],
        "verify_tools": {"z3": ["--version"]}, "builtin_test": "z3",
        "cautions": ["Un modello soddisfa solo i vincoli inseriti: non dimostra che la traduzione sia fedele.", "Attenzione a overflow, endianness e signed/unsigned."],
    },
    {
        "id": "angr-symbolic", "title": "Symbolic execution con angr", "category": "reverse-engineering",
        "difficulty": "avanzato", "tags": ["angr", "symbolic execution", "stdin", "binary", "path exploration"],
        "summary": "Esplora percorsi di un binario nativo sostituendo stdin con byte simbolici.",
        "when": "Crackme ELF/PE/Mach-O che valida input e raggiunge un messaggio o indirizzo di successo.",
        "how": "angr carica il binario in un progetto VEX, crea uno stato simbolico e percorre i rami. Il risultato è un input che raggiunge il criterio find, con stati avoid e limiti di tempo/passi.",
        "commands": ["ctf-arsenal symbolic <binary> --stdin-length 32 --find-text 'Correct' --timeout 45", "ctf-arsenal symbolic <binary> --stdin-length 24 --find-address 0x401234 --avoid 0x401280"],
        "workflow": ["Analizza prima il binario con file, checksec e strings.", "Identifica il messaggio/indirizzo di successo e un eventuale ramo di fallimento.", "Imposta lunghezza stdin realistica e limiti.", "Esamina l'input trovato e riprovalo in un harness di laboratorio.", "Se il path space esplode, aggiungi avoid, hook mirati o vincoli Z3."],
        "verify_tools": {}, "builtin_test": "angr",
        "cautions": ["angr non è un sandbox per malware; analizza solo binari CTF fidati.", "Non esegue il target come processo host, ma analizza il codice in emulazione VEX.", "Può non modellare correttamente syscall, anti-debug o librerie complesse."],
    },
    {
        "id": "elf-reversing", "title": "ELF: checksec, simboli e disassembly", "category": "reverse-engineering",
        "difficulty": "intermedio", "tags": ["elf", "readelf", "objdump", "checksec", "ghidra"],
        "summary": "Classifica protezioni e struttura ELF prima del reverse engineering.",
        "when": "Binary Linux, crackme, pwn o challenge di reverse.",
        "how": "readelf mostra header/segmenti/simboli; objdump disassembla; checksec riassume NX, PIE, Canary e RELRO. Ghidra è utile per analisi statica interattiva.",
        "commands": ["file <binary>", "checksec --file=<binary>", "readelf -h -l -s <binary>", "objdump -d -M intel <binary> | less", "strings -a <binary>"],
        "workflow": ["Identifica architettura e formato.", "Controlla protezioni e simboli.", "Cerca stringhe e funzioni interessanti.", "Disassembla le routine di input/verifica.", "Usa angr/Z3 solo dopo aver identificato il modello d'ingresso."],
        "verify_tools": {"readelf": ["--version"], "objdump": ["--version"], "checksec": ["--help"]},
        "cautions": ["Non eseguire binari sconosciuti sull'host.", "Le protezioni non dicono da sole se esiste una vulnerabilità."],
    },
    {
        "id": "web-enumeration", "title": "Web CTF: enumerazione HTTP e contenuti", "category": "web-security",
        "difficulty": "intermedio", "tags": ["curl", "http", "robots", "headers", "dirsearch"],
        "summary": "Mappa endpoint e metadati HTTP su un target di laboratorio autorizzato.",
        "when": "Challenge web con URL esplicitamente fornito e autorizzazione CTF.",
        "how": "curl mostra headers, redirect e contenuti. robots.txt, sitemap e sorgente client possono rivelare route o commenti. La scansione directory va limitata a host di challenge.",
        "commands": ["curl -i --max-time 10 <challenge-url>/", "curl -sS <challenge-url>/robots.txt", "curl -sS <challenge-url>/sitemap.xml", "curl -sS <challenge-url>/ | less"],
        "workflow": ["Verifica che il dominio/IP sia il target assegnato.", "Raccogli status, headers, cookies e redirect.", "Esamina robots, sitemap e sorgente client.", "Mappa endpoint e parametri prima di testare input."],
        "verify_tools": {"curl": ["--version"]},
        "cautions": ["Esegui richieste solo verso il target CTF autorizzato.", "Il catalogo non invia richieste HTTP durante la verifica."],
    },
    {
        "id": "archive-password", "title": "Archivi: metadati, integrità e password", "category": "forensics",
        "difficulty": "intermedio", "tags": ["7z", "zip", "rar", "zipinfo", "john", "hashcat"],
        "summary": "Identifica tipo archivio, file interni, cifratura e possibili password hint.",
        "when": "ZIP/7z/RAR con contenuti non accessibili o formati rinominati.",
        "how": "7z l lista gli entry senza estrarli; zipinfo mostra flag e compressione. Per archivi protetti, l'attacco alla password deve usare hash estratti e wordlist consentite.",
        "commands": ["7z l <archive>", "zipinfo -v <archive.zip>", "7z t <archive> -p'<password>'", "7z x <archive> -o<out>"],
        "workflow": ["Conferma il formato con file.", "Elenca nomi, dimensioni e metodi di compressione.", "Cerca password hint nei file e nel contesto.", "Testa integrità con password candidate.", "Estrai in workspace isolato e controlla path traversal."],
        "verify_tools": {"7z": ["--help"], "zipinfo": ["-h"]},
        "cautions": ["Non estrarre archivi non fidati nella home o in directory condivise.", "Controlla path assoluti, ../ e symlink."],
    },
]

_VALIDATION = {
    "file-identification": ["La firma e il MIME concordano con il formato effettivo.", "L'eventuale differenza rispetto all'estensione è spiegata e annotata."],
    "strings-hex": ["Le stringhe interessanti sono associate a offset riproducibili.", "I byte estratti hanno struttura coerente quando riclassificati con file/xxd."],
    "metadata-exif": ["I tag sospetti sono confermati da altri elementi del campione o della challenge.", "Timestamp e software sono annotati come indizi, non come prova."],
    "binwalk-carve": ["La firma individuata ricade all'offset segnalato.", "L'oggetto carverizzato si apre/analizza come formato valido e ha hash registrato."],
    "image-lsb": ["Il payload estratto è riproducibile con stesso canale, bit order e traversal.", "Il contenuto passa controlli di formato, lunghezza o checksum."],
    "steghide": ["L'estrazione termina senza errore con passphrase della challenge.", "Il file estratto viene identificato e verificato separatamente."],
    "video-keyframes": ["Il testo OCR o il frame anomalo è associato a timestamp e numero frame.", "Lo stesso contenuto è visibile rivedendo il frame originale."],
    "audio-spectrogram": ["La sequenza decodificata corrisponde a frequenze e durate osservate.", "Il messaggio si ripete o supera un controllo indipendente."],
    "pcap-overview": ["I protocolli e gli endpoint sono coerenti con i pacchetti originali.", "Ogni stream interessante è identificato da un preciso stream ID."],
    "pcap-follow-stream": ["La ricostruzione mantiene direzione, ordine e payload attesi.", "Un eventuale file estratto ha magic bytes e dimensione plausibili."],
    "disk-timeline": ["Partizione e offset sono confermati da mmls/fsstat.", "Il file recuperato è associato a inode e hash, senza scritture sull'immagine."],
    "memory-volatility": ["Processi/connessioni sono confermati da più artefatti indipendenti.", "Plugin, OS e symbol table corrispondono alla build del dump."],
    "pdf-analysis": ["Il testo/allegato estratto è leggibile e collegato all'oggetto PDF.", "Oggetti e revisioni sono riferiti a numeri/offset riproducibili."],
    "office-macros": ["Macro e stringhe sono estratte staticamente e ricondotte al modulo VBA.", "Indicatori sospetti sono contestualizzati senza eseguire macro."],
    "crypto-classical": ["La decifratura produce testo coerente su tutto il ciphertext.", "Quando applicabile, ricifrando con la chiave recuperata si ricrea l'input originale."],
    "crypto-encoding": ["Ogni passaggio produce byte validi e una pipeline ripetibile.", "Il risultato finale ha struttura coerente o passa un controllo di flag."],
    "rsa-common": ["Il plaintext candidato soddisfa c = m^e mod n.", "Le ipotesi dell'attacco (es. d piccolo, moduli condivisi) sono dimostrate dai parametri."],
    "hash-audit": ["Il candidato riproduce esattamente l'hash nel formato originale.", "Tipo hash, salt e parametri sono identificati senza ambiguità."],
    "z3-smt": ["Il modello soddisfa tutte le asserzioni del file SMT-LIB.", "Il candidato è verificato anche contro la logica originale o una reimplementazione indipendente."],
    "angr-symbolic": ["L'input trovato raggiunge il criterio find e non un ramo avoid.", "Il candidato è ripetibile e raggiunge lo stesso comportamento nel laboratorio di test."],
    "elf-reversing": ["Architettura, entry point e protezioni sono coerenti con l'header ELF.", "Il flusso di controllo della routine di validazione è stato identificato."],
    "web-enumeration": ["Gli endpoint sono confermati da status, header e contenuto HTTP.", "Le richieste sono rimaste limitate al target CTF autorizzato."],
    "archive-password": ["Il test integrità dell'archivio riesce con la password candidata.", "I file estratti hanno path relativi sicuri e formato valido."],
}

_BY_ID = {item["id"]: {**item, "validation": _VALIDATION.get(item["id"], [])} for item in STRATEGIES}


def search_strategies(query: str = "", category: str = "") -> list[dict[str, Any]]:
    terms = [term.casefold() for term in query.split() if term.strip()]
    cat = category.strip().casefold()
    results = []
    for item in STRATEGIES:
        if cat and item["category"].casefold() != cat:
            continue
        haystack = " ".join([item["id"], item["title"], item["category"], item["difficulty"],
                             item["summary"], item["when"], item["how"], *item["tags"],
                             *item["commands"], *item["workflow"], *_VALIDATION.get(item["id"], [])]).casefold()
        if all(term in haystack for term in terms):
            results.append({k: item[k] for k in ("id", "title", "category", "difficulty", "tags", "summary")})
    return results


def get_strategy(strategy_id: str) -> dict[str, Any] | None:
    return _BY_ID.get(strategy_id)


def categories() -> list[str]:
    return sorted({item["category"] for item in STRATEGIES})


def _builtin_test(test_id: str) -> dict[str, Any]:
    if test_id == "crypto-classical":
        from .crypto_solver import solve_text
        result = solve_text("iodj{whvw}", max_depth=3, beam_width=80, max_states=5000)
        found = any("flag{test}" in str(candidate.get("text", "")).lower()
                    for candidate in result.get("solutions", []))
        return {"ok": bool(found), "detail": "Vettore Caesar noto; verifica del solver classico."}
    if test_id == "crypto-encoding":
        import base64
        original = b"ctf-arsenal-test"
        encoded = base64.b64encode(original)
        ok = base64.b64decode(encoded, validate=True) == original
        return {"ok": ok, "detail": "Round-trip Base64 locale."}
    if test_id == "z3":
        try:
            import z3  # type: ignore
            x = z3.BitVec("ctf_strategy_test", 8)
            solver = z3.Solver()
            solver.add(x ^ 0x20 == 0x42)
            ok = solver.check() == z3.sat and solver.model()[x].as_long() == 0x62
            return {"ok": bool(ok), "detail": "Mini test BitVec XOR risolto da Z3."}
        except ImportError:
            return {"ok": False, "detail": "Z3 non installato."}
    if test_id == "angr":
        try:
            import angr  # type: ignore
            return {"ok": True, "detail": f"angr importato ({getattr(angr, '__version__', 'versione n/d')}); nessun binario eseguito."}
        except ImportError:
            return {"ok": False, "detail": "angr non installato."}
    return {"ok": True, "detail": "Nessun test algoritmico interno previsto; controllati i tool richiesti."}


def verify_strategy(strategy_id: str, *, timeout_seconds: int = 3) -> dict[str, Any]:
    item = _BY_ID.get(strategy_id)
    if item is None:
        raise KeyError(strategy_id)
    timeout_seconds = max(1, min(int(timeout_seconds), 5))
    checks = []
    for executable, args in item.get("verify_tools", {}).items():
        path = shutil.which(executable)
        if not path:
            checks.append({"tool": executable, "available": False, "ok": False,
                           "detail": "Comando non trovato nel PATH"})
            continue
        try:
            completed = subprocess.run([path, *args], capture_output=True, text=True,
                                       timeout=timeout_seconds, check=False, shell=False)
            output = (completed.stdout or completed.stderr or "").strip().splitlines()
            checks.append({"tool": executable, "available": True,
                           "ok": completed.returncode in (0, 1, 2),
                           "returncode": completed.returncode,
                           "detail": output[0][:240] if output else "Eseguibile presente; nessun output"})
        except subprocess.TimeoutExpired:
            checks.append({"tool": executable, "available": True, "ok": False,
                           "detail": f"Timeout del controllo versione/help ({timeout_seconds}s)"})
        except OSError as exc:
            checks.append({"tool": executable, "available": True, "ok": False,
                           "detail": str(exc)[:240]})
    builtin = _builtin_test(item["builtin_test"]) if item.get("builtin_test") else None
    required_ok = all(check["ok"] for check in checks) and (builtin is None or builtin["ok"])
    if not checks and builtin is None:
        required_ok = True
    return {"strategy_id": strategy_id, "title": item["title"],
            "status": "ready" if required_ok else "needs_attention",
            "checks": checks, "builtin_test": builtin,
            "note": "Verifica locale non invasiva: i comandi operativi mostrati nella scheda non vengono eseguiti."}
