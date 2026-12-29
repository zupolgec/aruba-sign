# Stato verificato — 0.1.1-dev, 22 ottobre 2026

Questo registro prevale sulle funzionalità future descritte nella specifica.
La review indipendente ha individuato errori poi corretti in 0.1.1: [registro](REVIEW.md).
Le prove live sotto sono storiche della 0.1.0, con la riserva sulle controfirme
indicata nella tabella; 0.1.1 è verificata con PKI sintetiche e OpenSSL, senza nuove
firme personali o richieste TSA live.
La CLI è utilizzabile per le operazioni sotto, ma non è ancora una release di
validazione AdES completa o una distribuzione firmata per tutti i sistemi.

## Prove reali

Tutte le prove della nuova CLI usano documenti sintetici, nessun contratto o
pratica reale. Le evidenze personali restano in `test-output/go-live/`, ignorata.

| Operazione | Prova ed esito |
|---|---|
| 1Password e certificato | Profilo personale esplicito, `doctor` riuscito; segreti catturati solo in memoria |
| Batch CAdES + marca (prova storica 0.1.0, `pkcs7signV2`) | Tre file: testo, binario NUL/FF e PDF; una sessione, tre output verificati, tre marche (`pkcs7signV2` rimosso nella versione hash-only) |
| Interoperabilità CAdES (prova storica 0.1.0, `pkcs7signV2`) | OpenSSL verifica le firme e recupera esattamente i tre contenuti originali |
| Cosign CAdES (prova storica 0.1.0, `addpkcs7sign`) | Due SignerInfo sul medesimo contenuto; conservate firma e marca precedenti (`addpkcs7sign` rimosso nella versione hash-only) |
| Controfirma CAdES (prova storica 0.1.0) | La prova interna non rilevava un errore DER; quei campioni non sono prova di interoperabilità e vengono rifiutati da 0.1.1 |
| PAdES + marca | Firma integra, token corrispondente; OpenSSL verifica il CMS detached sul ByteRange |
| PAdES visibile | 22 ottobre 2026, documenti sintetici A4: senza immagine Aruba disegna nome e data UTC; con `--image` logo a sinistra e testo a destra, come l'app. Prima firma scartata localmente (filtri ASCII85 non confrontabili), seconda conservata `.unverified` per diagnosi, terza pubblicata dopo la correzione. Poi aspetto identico all'app: comandi di disegno uguali (logo 55×55, Lato 11, tre righe) con testo composto dalla CLI, `bScaleFont` e `bShowDateTime=false` |
| Profili multipli | Secondo profilo 1Password in altro account: `doctor` riuscito, certificato letto senza OTP; nessuna firma eseguita con quell'identità |
| Cosign PAdES | Due firme incrementali; entrambe verificate separatamente con OpenSSL; revisione originale conservata |
| TSR autonomo | File non firmato marcato con TSA pubblica di test; nonce e imprint verificati; OpenSSL legge la risposta |
| TSD autonomo | Contenitore con testo non firmato e contenitore con p7m esistente; integrità e recupero dei byte verificati |
| DocTimeStamp | Aggiunto al PDF già firmato; originale preservato; firma e marca verificabili sulle rispettive revisioni |
| Marca sulla controfirma (prova storica 0.1.0) | Target e binding corretti, ma controfirma sottostante affetta dall’errore DER: campione non utilizzabile come prova completa |

Le marche autonome live utilizzano `https://freetsa.org/tsr`, solo come TSA di test.
Non dimostrano qualificazione, attendibilità della CA sul sistema o disponibilità
dell'account marche Aruba. Il profilo di test è locale, non preconfigurato nelle
build distribuite. Le marche incorporate da Aruba sono state verificate per firma,
EKU, binding e imprint; non si dichiara per questo validazione qualificata completa.

La prima emissione PAdES ha evidenziato dati DSS aggiunti da Aruba dopo il ByteRange.
La CLI rifiutava inizialmente il risultato. Una seconda emissione diagnostica è
stata conservata solo con opzione esplicita `.unverified`; dopo la correzione il
medesimo file è stato verificato e pubblicato, senza una terza firma. Il registro
di errore iniziale resta disponibile: non va confuso con una prova riuscita.

## Rifiuto 0004 fra comandi ravvicinati

22 ottobre 2026, firme reali di un batch fatto con un comando per file: il secondo
comando, partito 4 secondi dopo la fine del primo, è stato rifiutato con codice
Aruba 0004. Dai report entrambi gli OTP cadono nella stessa finestra TOTP di 30
secondi (15:57:16 e 15:57:20 UTC, finestra 15:57:00–15:57:30): lo stesso codice è
stato inviato due volte. Il significato ufficiale del codice non è documentato nel
WSDL; la causa è dedotta dagli orari. Dalla 0.1.1-dev la CLI attende la finestra
successiva (test `TestOTPWindowNotReusedAcrossInvocations`, che riproduce il
riuso senza la protezione) e `--placements` evita i comandi multipli.

## CAdES assemblato in locale (23 dicembre 2026)

`sign` e `cosign` in formato CAdES (`.p7m`) non usano più `pkcs7signV2` né
`addpkcs7sign` e non inviano mai il documento originale né la busta `.p7m` ai server
Aruba. La CLI calcola in locale l'impronta SHA-256 del contenuto originale, richiede
ad ARSS solo `pkcs7signhash` sui 32 byte dell'impronta (con
`excludeSigningTime=false` per ETSI EN 319 122-1 CAdES-B-B/B-T, così da preservare
eventuali marche temporali dell'account Aruba, catena dei certificati ed evidenze
OCSP/CRL restituite dal servizio), valida il CMS detached ricevuto (attributi firmati
DER canonici sul filo, `SignerInfo` v1 con SHA-256, esattamente un `contentType=id-data`,
`messageDigest` corrispondente, `signingCertificateV2` e `signingTime`) e assembla
localmente il `.p7m` in DER canonico (inclusi `SignedData.version` calcolato dai
campi presenti e `UnsignedAttributes` ordinati in DER):
- `sign --format cades`: incorpora `eContent` nel `SignedData` normalizzato in DER;
- `cosign --format cades`: valida in preflight la busta esistente (incluso il limite
  di 64 firme e la ricodifica dei set locali) prima di leggere credenziali o OTP,
  estrae localmente `eContent`, firma solo il suo digest SHA-256 e fonde il nuovo
  `SignerInfo` insieme a `digestAlgorithms`, `certificates`, `crls` (inclusi OCSP CMS
  v5 e CRL) e versione, preservando semanticamente contenuto, firme, controfirme,
  marche ed ID (con set esterni normalizzati in DER).
- Se l'assemblaggio o i controlli locali falliscono dopo l'emissione remota, l'esito è
  `unknown` (`error_kind: issued_not_saved`, uscita 4, avviso esplicito di non ripetere,
  arresto del batch anche con `--continue-on-error`) e `--keep-unverified` conserva il
  CMS ricevuto/assemblato per diagnosi.

Tutte le firme della CLI (CAdES, PAdES, cosign e controfirma) sono ora esclusivamente
`hash_only`: `document_transfer: hash_only` è il default dei nuovi profili (i profili
esistenti con `full` restano compatibili) e `capabilities` dichiara `hash-only-sign`
implementata.

Verificato in automatico (`internal/app/cades_test.go`) con PKI sintetiche a 3
livelli, `aruba-sign verify` (`--policy integrity` e `--policy trusted`),
`openssl cms -verify` e `openssl ts -verify` su file testuali, binari con byte NUL,
file vuoti, risposte ARSS in BER a lunghezza indefinita, cosign tra CA distinte con
controfirme/marche/OCSP preesistenti e controfirma successiva; verifica esplicita che
né il documento né la sua codifica base64 compaiano mai nelle richieste SOAP.
L'endpoint `pkcs7signhash` è stato provato live su ARSS il 23 novembre 2026 per PAdES
(`excludeSigningTime=true`); la prova live dedicata per CAdES (`excludeSigningTime=false`)
con profilo personale non è ancora stata registrata.

## PAdES assemblato in locale (23 novembre 2026)

Dopo il difetto descritto sotto, la CLI non usa più `pdfsignatureV2`: scrive da sé la
revisione di firma (campo, widget, aspetto con immagine e Helvetica, ByteRange,
spazio di 16 KB per il CMS) e chiede ad Aruba solo `pkcs7signhash` sull'impronta
SHA-256, con `excludeSigningTime=true`. Una sola chiamata di firma per documento;
un CMS troppo grande, non detached o su un'impronta diversa fa fallire l'emissione
senza ripetere la firma. Revisioni con xref a tabella o a stream; `/Info`, `/ID`
iniziale e tutto il resto del documento restano intatti.

Prova live con profilo personale su PDF sintetico Chrome headless:
- `requiredmark=true` → rifiuto `0001` (Generic error), nessuna firma emessa;
- `requiredmark=false` → CMS in BER (lunghezze indefinite), convertito in DER: il
  primo tentativo lo scartava senza conservarlo, ora è gestito con test;
- terzo tentativo pubblicato: firma valida, marca ArubaPEC TSA EQ A aggiunta
  dall'account, CMS con contentType, messageDigest, signingCertificateV2, senza
  signing-time; nessuna revisione dopo la firma (`latest_revision_covered: passed`);
  qpdf e poppler (`pdfsig`) senza errori.

Revisione indipendente (due revisori, PDF sintetici): corretti riferimenti
non risolvibili riscritti come `null` (file ibridi, `/Size` troppo basso), pagine
trovate con `/Type` e `/Count` inesatti, array `/Annots` condiviso fra pagine,
numeri reali arrotondati negli oggetti riscritti, chiavi duplicate, nomi di campo,
caratteri fuori WinAnsi, riquadri fuori dalla CropBox o troppo piccoli, pagine
ruotate e immagini danneggiate scoperte solo dopo le credenziali, CMS validato dopo
la normalizzazione, eccezione `/Info` legata al numero esatto dell'oggetto. Ogni
caso ha un test; prima della chiamata remota la revisione preparata viene riletta.
Spazio per il CMS portato a 32 KB; immagine ridotta a 300 dpi del riquadro.

Dopo la revisione:
- Aspetto in Lato (OFL) incorporato come sottoinsieme TrueType CID con ToUnicode e
  CIDSet; immagine sempre opaca su bianco (niente SMask). Glifi verificati con
  fontTools; poppler li rende incorporati.
- Pagine ruotate: aspetto dritto per chi legge tramite `/Matrix` del form.
- DSS aggiunto dalla CLI dopo la firma: catene del firmatario e della TSA (emittenti
  mancanti dall'AIA), OCSP verificato o CRL. Senza dati di revoca del firmatario il
  file resta B-T con avviso in `warnings`.
- Prova live del 23 novembre 2026 su PDF/A-2b sintetico (Ghostscript), profilo
  personale: firma valida, marca ArubaPEC, DSS con 4 certificati e 2 OCSP, `/Info`,
  XMP e OutputIntent intatti, Lato incorporato.
- veraPDF 1.30.4 (23 novembre 2026, PDF/A-1b e PDF/A-2b sintetici da Ghostscript,
  firmati con PKI di prova, testo con glifi composti e logo con trasparenza): input
  e firmati conformi, nessuna violazione introdotta dalla firma. Servite tre
  correzioni al CIDSet: il sottoinsieme conserva la numerazione dei 3023 glifi di
  Lato, quindi il CIDSet li elenca tutti (6.3.5-3, 6.2.11.4.2-2). Logo fuso su
  bianco solo in PDF/A-1; in PDF/A-2/3 e fuori da PDF/A resta la trasparenza.

## Revisione DSS rifiutata dopo firma PAdES (23 novembre 2026)

Firme PAdES visibili valide venivano rifiutate con `latest_revision_covered: failed`.
Riprodotto con il profilo personale su un PDF sintetico di Chrome headless (output
in `test-output/go-live/info-collision.signed.pdf.unverified`, locale): Aruba ora
riscrive il trailer della revisione firmata con `/Info N 0 R`, dove N è il `/Size`
di quella revisione e l'oggetto non viene scritto; la revisione DSS successiva
assegna lo stesso numero al dizionario `/DR` dell'AcroForm. Il documento firmato
perde quindi i metadati Info (titolo incluso) e alla fine `/Info` punta alle risorse
del modulo. Fino al 20/11 Aruba lasciava `/Info 1 0 R` invariato.

La verifica accetta solo questa forma: Info inesistente nella revisione firmata,
Info finale identico all'oggetto `/DR` già ammesso, con sole chiavi di risorse.
Qualunque altro cambio di Info resta rifiutato. Per i rifiuti la verifica ora
indica i byte dopo l'ultima firma e il primo punto di differenza (percorso, chiavi
aggiunte `+` o tolte `-`, mai i valori).

## Test automatici

`go test ./... -race` e `go vet ./...`. PKI temporanee generate nei test; vault
simulato, SOAP e TSA simulati; nessuna operazione reale implicita.

- Vettori TOTP RFC 6238 SHA-1/256/512, parametri errati e HOTP rifiutato.
- CMS, BER a lunghezza indefinita, evidenze OCSP ARSS, contenuti alterati e target
  di controfirma selettivi. Conservazione firme, ID, controfirme e token esistenti.
- Timestamp TSR/TSD/CAdES/DocTimeStamp: nonce, imprint, firma TSA, dati diversi,
  selezione della controfirma, TSA EKU, manomissioni.
- Catena fidata/ignota, revoca OCSP positiva e revocata, materiale offline mancante.
- Batch con una sessione, errore parziale, nessun retry, chiusura della sessione;
  `--placements` con pagina e riquadro per file in una sessione, validato nel
  dry-run; OTP mai riusato fra comandi successivi dello stesso profilo;
  manifest di marcatura senza acquisizione di credenziali di firma.
- PDF: gap Contents/ByteRange, confronto ristretto delle revisioni DSS,
  rifiuto di modifica estranea al DSS; file di regressione live opzionale.
  Object stream condivisi decodificati una volta, budget per documento proporzionali
  alla dimensione; PDF con 200.000 oggetti verificabile. Firme PAdES di
  certificazione (`--certify 1|2|3`, DocMDP `/Reference` e `/Perms`) verificate
  con PKI sintetica, round-trip `verify`/`inspect`, DSS e struttura su fixture
  PDF/A sintetiche (controlli incrociati `qpdf` e `pdfsig` eseguiti in locale
  quando presenti nel PATH; nessuna prova veraPDF su PDF/A certificati, Acrobat
  o Aruba live). Questa CLI rifiuta comunque `cosign` e `timestamp --format pades`
  su PDF certificati (exit 8) anche per P=2/P=3.
- `--data` rifiutato sui PDF e confrontato col contenuto dei TSD; OCSP scaricato in
  linea valutato all'ora corrente anche per marche passate; per certificati già
  scaduti OCSP e CRL correnti non valgono come prova di non revoca.
- `--credentials-fd` con `--otp-fd` nella stessa invocazione (descriptor 3 e 4 di
  un'applicazione server) su sign, cosign e countersign, per profili server,
  keychain e 1Password: nessuna lettura del vault né chiamata a `op`, credenziali
  usate per tutto il batch; rifiuto di `otp_uri`, campi mancanti o sconosciuti,
  descriptor < 3 o condiviso, assenza di OTP, profilo server senza descriptor, tutti
  con codice 2 prima della rete; dry-run che valida senza leggere i descriptor; lock
  per username; `profile add --store none` con e senza `--tsa-url`
  (`internal/app/credentials_fd_test.go`).
- Pubblicazione senza sovrascrittura, collisioni, dry-run senza segreti/rete,
  protezioni SSRF, parser malformati. Fuzzing ASN.1/CMS limitato eseguito senza panic.

## Verifica di PDF firmati da altri (19 dicembre 2026)

80 PDF firmati reali (fatture, contratti, notifiche PA), confrontati con pyHanko,
OpenSSL e il visualizzatore di tools.16bit.cloud; revisione indipendente di due
modelli. Prima `verify --policy integrity` ne rifiutava 49, ora 6: i 4 modificati
dopo la firma, ciascuno per il motivo giusto, e 2 con chiave RSA 1024. Correzioni,
ognuna con test sintetico in `verify_interop_test.go`:

- CMS in BER a lunghezza indefinita dentro `/Contents` (19 file);
- un byte 0xFF dopo il CMS e prima degli zeri, scritto da InfoCert GoSign (10);
- marche RFC 3161 firmate RSASSA-PSS, incorporate e DocTimeStamp (10): verificate
  in proprio, la libreria non conosce PSS;
- PDF cifrati AES-128 (V 4, R 4) con password vuota (5): `/EncryptMetadata false`,
  decifratura AES delle stringhe, `/Contents` della firma mai decifrato;
- firma di certificazione con `/Reference /Data` che punta al catalogo (DocuSign):
  il catalogo raggiunto di nuovo ammetteva DSS solo dal trailer;
- DSS che aggiorna `Info.ModDate`; spazi o a capo dopo l'ultimo `%%EOF`;
- firme RSA con DigestInfo senza NULL (4, fra cui PagoPA): non conformi a RFC 8017,
  accettate con avviso confrontando l'intero blocco (decisione dell'utente);
- certificati con seriale negativo (Adobe autofirmati): `godebug
  x509negativeserial=1` in go.mod, accettati con avviso;
- firme cercate dai campi AcroForm, non da ogni dizionario `/Sig` del file;
  ByteRange che deve finire su `%%EOF`; DocTimeStamp riconosciuto anche da
  `/SubFilter /ETSI.RFC3161`;
- report testuale: controlli non superati o non determinati e avvisi per firma.

Trovato e non corretto: `timestamp --format pades` su un PDF già firmato da questa
CLI fallisce dopo aver ottenuto la marca. pdfsign cerca il proprio segnaposto come
prima sequenza di zeri del file e trova il riempimento della firma precedente; la
verifica finale rifiuta il risultato, ma la marca è consumata. Allo stesso modo
una TSA che firma RSASSA-PSS non funziona per `--format pades`: pdfsign rilegge la
risposta con la propria libreria, che non conosce PSS. Le marche PSS si verificano,
e la loro catena entra nel DSS, ma non si appongono come DocTimeStamp.

Revisione del fix (stesso giorno): una catena di segnalibri superava il limite di
profondità 64, sia fra firme sia nella revisione DSS finale (ora 10.000, il lavoro
resta limitato dal budget di oggetti) e `cosign` scartava la firma già emessa; un
confronto non concluso fra firme ora segue la stessa tolleranza documentata di
`revision_modifications`. Accettati anche: seconda firma in un campo raggruppato,
campo firmato reso di sola lettura (solo il bit 1 di `/Ff`), `/Info` creato dal DSS
con la sola `ModDate`; la catena di una marca PSS entra nel DSS.

## Contratto della CLI (19 dicembre 2026)

Rivista con la checklist `cli-best-practices`. Corretti: errori JSON su stderr con
stdout vuoto (prima finivano su stdout come falso report e anche in testo su
stderr); stderr vuoto quando c'è già un report; comandi, opzioni e valori sbagliati
nominati con la correzione al posto di `operazione interrotta (*pflag...)`; codice 1
per gli errori imprevisti (prima 2); 130/143 su Ctrl-C/SIGTERM con 5 secondi di
chiusura e uscita immediata al secondo segnale; prefissi `error:`/`hint:`;
`--no-input`, `ARUBA_SIGN_NO_INPUT` e `CI` disattivano i prompt, che chiedono anche
stderr su terminale e sono vietati con `--json` (`--manual-otp --json` esce 2); `-`
come stdin/stdout; colori nell'output testuale (`--color`, `NO_COLOR`, `FORCE_COLOR`,
`TERM=dumb`). L'attesa della finestra OTP non scrive più su stderr in modalità JSON.
Test sul binario compilato in `internal/app/cli_contract_test.go`, compilato con
`-race` quando la suite gira con `-race`.

Due giri di revisione di Astra (stesso giorno). Corretti:
- modalità JSON: decisa da quello che il parser ha letto, con la scansione degli
  argomenti solo come ripiego quando il parsing fallisce (prima `--json` dopo
  un'opzione sbagliata si perdeva); `Main` e il comando condividono solo atomici e
  stato sotto mutex (prima race segnalate dal race detector);
- esito incerto: risposta Aruba troncata, XML illeggibile, HTTP 5xx, TSA senza
  risposta dopo l'invio danno `outcome: unknown` con avviso nel report ed uscita 4,
  che prevale su batch parziale e manifest non salvato (prima `failed` e 7);
- uscita forzata: la richiesta di input riservato è annullabile e l'eco del terminale
  è gestito sotto un lock che `Main` chiude prima di uscire, quindi nessun prompt può
  spegnerlo dopo il ripristino (verificato su pseudoterminale, anche con il buffer del
  terminale pieno); il lock del profilo si rilascia una sola volta (`sync.Once`); la
  chiusura della sessione dura al più 2 secondi dopo un segnale, anche se era già
  iniziata;
- stampa: il codice nell'errore JSON coincide con l'uscita; la stampa finale non può
  trattenere il processo su uno stderr pieno se arriva un segnale; SIGPIPE non uccide
  più il processo (le scritture falliscono con EPIPE, i defer girano); gli errori di
  scrittura del report, anche testuale, non vengono ignorati (4 se c'era un invio);
- messaggi: opzioni brevi (`-x`), `--policy`, `--format`, `--session`, `--timestamp`
  con le scelte valide; `-` ripetuto rifiutato prima di leggere stdin; conferme JSON
  di `profile add`, `profile import-otp`, `extract`.

Terzo giro, corretti:
- marche: una risposta TSA illeggibile o vuota dopo l'invio, o la TSA senza risposta
  dietro il ponte locale usato per le marche PAdES, è ora `unknown` (uscita 4);
  solo un rifiuto RFC 3161 esplicito resta un fallimento (5); l'avviso dice se è la
  TSA o Aruba che potrebbe aver agito; un indirizzo privato o un nome non risolto
  resta un rifiuto locale (`network`), perché nulla è partito;
- segreti: la lettura usa `poll` e si ferma all'annullamento senza lasciare un
  lettore attivo; quanto digitato senza Invio viene scartato (`tcflush`) prima di
  riattivare l'eco, quindi non arriva alla shell (verificato su pseudoterminale con
  SIGINT, doppio SIGINT e SIGTERM); su Windows lo stato della console è salvato e
  ripristinato anche in un'uscita forzata;
- uscita: dopo un segnale anche l'ultimo messaggio rispetta la finestra di 5 secondi;
  l'uscita forzata scrive al più per 50 ms;
- `-` non è accettato da `sign`, `cosign`, `countersign`, `timestamp` (un file con
  quel nome si indica come `./-`); `--otp-fd` sotto 3 rifiutato anche in dry-run;
  `inspect --policy` rifiutato; `--store` nomina l'opzione;
- stdout: il manifest si scrive anche quando stdout non è più scrivibile; le conferme
  testuali e `--version` controllano la scrittura; su Windows riconosciuti anche
  `ERROR_BROKEN_PIPE` e `ERROR_NO_DATA`; con parsing riuscito la modalità JSON è
  sempre quella letta dal parser.

Non coperti da test automatici: lo pseudoterminale (verificato a mano) e lo stderr
pieno. Su sistemi diversi da macOS e Linux la richiesta di input non è annullabile;
Windows è verificato solo compilando.

Quarto giro, corretti:
- descriptor privati (`--credentials-fd`, `--secret-fd`, `--otp-fd`): accettati solo se
  davvero passati al comando (aperti, senza close-on-exec, entro 32 bit) e non un
  terminale; prima un descriptor mancante poteva leggere quelli interni del runtime
  (attesa infinita o crash) o, troncato, lo standard input; il controllo avviene
  prima del dry-run;
- TSA: è un rifiuto solo una risposta RFC 3161 ben formata con stato 2 e senza token;
  stato 3 (in attesa), stati di revoca e strutture anomale restano `unknown` (4);
- HTTP 2xx diverso da 200 dopo l'invio, da Aruba o dalla TSA, è `unknown`;
- la directory di destinazione si prova prima di firmare; se il salvataggio fallisce
  dopo l'emissione, o una controfirma viene scartata perché manca la marca richiesta,
  il file è `unknown` con `error_kind: issued_not_saved` e uscita 4;
- `--tsa-url`: solo https, con un host, senza utente o password; `profile list`
  nasconde l'intera query e l'eventuale utente dei profili esistenti;
- verifica finale di Astra: un rifiuto TSA con elementi in più (per esempio un NULL
  dopo lo stato) ora resta `unknown`, perché ogni livello della risposta è letto
  per intero, e un motivo del rifiuto che non è UTF-8 valido rende la risposta anomala.

Punti minori del quarto giro e della checklist, chiusi in 0.2.0:
- le risposte pubbliche (TSA) lette a metà hanno tipo `no_response`, quindi l'avviso
  cita la TSA; il messaggio finale del batch è generico;
- Windows: l'eco della console si spegne sotto lo stesso lock usato dall'uscita
  forzata (`secret_windows.go`), quindi non può più essere ripristinata troppo presto;
- `--help` e `--version` su stdout chiuso escono 1 in silenzio; su stdout non
  scrivibile escono 1 con errore `stdout`;
- `--credentials-fd` e `--secret-fd` negativi espliciti sono rifiutati;
- con un errore di parsing la modalità JSON si ricava saltando i valori delle opzioni
  che ne prendono uno (`--profile --json=false` è un nome di profilo);
- `--color` non valido è rifiutato anche con `--no-color`;
- JSON indentato solo sul terminale, su una riga nelle pipe;
- tabelle sul terminale e TSV nelle pipe per `profile list`, `appearance list`,
  `doctor`, `capabilities`; liste vuote con suggerimento su stderr;
- i comandi di configurazione confermano la modifica o restituiscono l'oggetto;
- aiuto in italiano con gruppi, esempi, valori ammessi e codici di uscita; panoramica
  senza argomenti; `version --json`;
- versione dal tag git (`-ldflags`), rilascio in un passo con `make release`.

Ancora aperti, di proposito: completamento della shell e pagine man non incluse negli
archivi; nessuna firma o attestazione degli archivi né `aruba-sign upgrade`, perché
lo strumento non è distribuito ad altri; i sottocomandi di `completion` hanno l'aiuto
di cobra in inglese; le tabelle sul terminale sono verificate solo a mano.

## Limiti espliciti


- `verify --policy trusted` richiede root PEM esplicite, senza CA TLS implicite, catena e
  revoca OCSP/CRL con download limitati. Se mancano intermedi, revoche o fiducia,
  risponde indeterminato. Non scarica automaticamente intermedi AIA, non usa EU
  Trusted Lists, non ricostruisce uno stato storico completo. Non è un certificatore
  della validità legale. `qualified`, LT/LTA e rinnovi sono non supportati.
- Verifica PDF su ogni firma/revisione. Fra una firma e le successive sono ammesse
  solo le aggiunte di firme successive valide (campo, widget, campo vuoto riempito),
  DSS, XMP, `/Extensions` e `/Version`; una certificazione P=1 non ammette altre
  firme. È più restrittivo di DocMDP P=2/P=3: compilazione di moduli o annotazioni
  fra due firme risultano modifiche (`later_revisions: failed`). Se il confronto non
  si può fare, `revision_modifications=unknown` e l'emissione può completarsi come
  prima. PDF cifrati, certificati o con lock/Reference sono rifiutati prima di
  modificarli.
- Eccezione DSS stretta: confronto dell'intero grafo raggiungibile e Info fra
  revisione firmata e finale, escludendo solo DSS, `Info.ModDate` (stringa) e
  default DA/DR di campi firma invisibili. Non equivale a una validazione generale
  delle modifiche PDF.
- TSD: un documento incorporato e una prova RFC 5544; niente dataURI, metadati,
  Evidence Record o rinnovi concatenati. CMS: CAdES attached; formati avanzati e
  attributi non supportati falliscono, senza conversione implicita.
- Tutte le firme (`sign`/`cosign` CAdES e PAdES via `pkcs7signhash`, controfirma via
  `signhash`) e le marche TSA inviano solo impronte SHA-256; il documento originale
  non lascia il dispositivo (`document_transfer: hash_only`). La prova live su ARSS di
  `pkcs7signhash` con `excludeSigningTime=false` (CAdES) resta da registrare accanto a
  quella PAdES del 23 novembre 2026.
- Batch seriale con sessione; metodi SOAP `_multiple` non usati. Le capacità
  dell'account non sono dedotte dal WSDL. Nessun retry automatico o resume automatico.
- 1Password provato live su macOS. Vault nativo provato con simulazione e lettura
  dell'implementazione; nessun seed reale importato. Build Linux/Windows/macOS x64
  compilate, non eseguite su tali piattaforme. Nessun supporto token USB/smartcard.
- Binari di sviluppo non firmati/notarizzati. Il lock di profilo resta dopo un crash
  anomalo: verificare che non ci siano operazioni attive prima di rimuoverlo.

## Per la distribuzione (20 dicembre 2026)

Repository pubblico, licenza MIT. Le release le costruisce
`.github/workflows/release.yml` sul tag spinto da `make release`: test, archivi
`aruba-sign_<os>_<arch>` (macOS, Linux, Windows; amd64 e arm64) con licenza e
completamenti, `checksums.txt`, attestazione di provenienza (`attestations.intoto.jsonl`).
`install.sh`, `install.ps1` e `aruba-sign upgrade` controllano SHA-256 e attestazione
con `gh attestation verify --bundle` (nessun login: il bundle arriva con la release),
legata a repository, workflow di rilascio e tag, e controllano che il binario nuovo
risponda con la versione del tag; senza `gh` o con un controllo fallito non installano
nulla. Il workflow testa e costruisce senza permessi di scrittura; attestazione e
pubblicazione stanno in un job separato che non esegue codice del progetto. La
sostituzione del binario è atomica; su Windows l'eseguibile in uso viene spostato con
un nome univoco e ripristinato in caso di errore (se anche il ripristino fallisce,
l'errore dice dove si trova la copia, che nessuna pulizia successiva cancella). Un solo
`upgrade` o `install.ps1` alla volta per cartella, con lo stesso lock. Una versione
esplicita inesistente esce con 2, un errore di rete con 4. Con `--json` un mancato
aggiornamento delle skill dopo `upgrade` è nel risultato (`skill_update`), non su stderr.
`upgrade` si rifiuta per le build dai sorgenti (canale diverso da `release`, impostato
solo negli archivi di `scripts/dist.sh`) e per Homebrew. Skill e file di stato si
scrivono con file temporaneo e rinomina, mai attraverso link simbolici (né il file né
la cartella `aruba-sign`); file non regolari o illeggibili vengono rifiutati, e un
registro `skills.json` illeggibile ferma `skill` invece di essere azzerato. Avviso di versione nuova una volta
al giorno, solo sul terminale, mai con `--json`, `CI` o `ARUBA_SIGN_NO_UPDATE_CHECK`.
La skill è inclusa nel binario; `aruba-sign skill` la installa e `upgrade` aggiorna le
copie non modificate (hash in `~/.local/state/aruba-sign/skills.json`).

Verificati in automatico, con un server di release e un `gh` simulati: installazione
dell'ultima versione e di una precisa, versione mancante, checksum errato,
attestazione fallita, `gh` assente (nessun binario lasciato); `upgrade` riuscito,
`--check`, rifiuti con l'installazione intatta; skill installata, aggiornata e copie
modificate a mano conservate. Il job `install` del workflow di rilascio installa
la release appena pubblicata (versione del tag) su Linux, macOS e Windows, amd64 e
arm64, la reinstalla sopra sé stessa e controlla che una versione mancante lasci il
binario intatto e nessun file temporaneo.

Ancora aperti: eseguibili non firmati Developer ID né Authenticode (con curl macOS
non mette in quarantena; dal browser sì, e Windows SmartScreen può avvisare);
nessun pacchetto Homebrew, WinGet o Scoop, per scelta; niente pagine man.

Release 0.3.0 (20 dicembre 2026): prima pubblicata dal workflow, tutti i job verdi
(installazione su Linux, macOS e Windows, amd64 e arm64); attestazione verificata in
locale con `gh attestation verify --bundle`, installazione da `install.sh` pubblico.
Il rifiuto delle cartelle skill collegate con un link simbolico vale anche per
`~/.claude/skills/aruba-sign` quando punta a `~/.agents/skills/aruba-sign`: in quel
caso installare con `--target agents`, che Claude Code legge attraverso il link.

Limiti tecnici che restano dichiarati: verifica AdES/PDF indipendente più ampia,
matrice reale Windows/Linux e vault, account TSA operativi, audit mirato di parser e
verificatore.

## Bridge locale CSC API v2

Implementato `aruba-sign csc serve`: server locale su solo loopback conforme a
CSC API v2.0.0.0 (`info`, `credentials/list`, `credentials/info`,
`credentials/authorize`, `signatures/signHash`) + `POST /oauth2/token`
(`client_credentials`), TLS opzionale effimero (`--tls`, `--tls-cert-out`) o da
file (`--tls-cert`/`--tls-key`), token effimero generato o da `--token-fd` /
`--token-env`, cache certificati + catena AIA senza consumo OTP, SAD monouso
SCAL2 con scadenza breve e protezione finestra TOTP (`0004`).

Verificato in automatico (`go test -race ./...`):
- Test unitari e di integrazione Go (`internal/app/csc_test.go`): rifiuto bind
  non-loopback, Bearer + OAuth2 `client_credentials`, cache certificati e catena
  AIA, SCAL2 (SAD scaduto, riutilizzato, replay concorrente, mismatch hash /
  `credentialID`, algoritmi non supportati), multi-hash in una sola sessione
  ARSS, modalità OTP (`any`, `auto`, `explicit`), separazione finestre TOTP,
  nessun retry su errori remoti, PAdES end-to-end su HTTPS locale, contratto CLI
  su binario reale con `--token-fd` e spegnimento pulito su SIGTERM.
- Test end-to-end con client CSC indipendente reale (`internal/app/csc_pyhanko_e2e_test.go`
  + `scripts/e2e_csc_pyhanko.py`): `pyHanko` `CSCSigner` firma un PDF PAdES
  passando da `aruba-sign csc serve` contro mock ARSS (sia HTTP + OAuth2 + campi
  v2 sia HTTPS `--tls` + Bearer + compatibilità campi v1), verificato da tre
  validatori indipendenti: validatore PDF di `pyHanko` (`INTACT:TRUSTED`),
  `aruba-sign verify --policy integrity` e Poppler `pdfsig` (`Signature is Valid.`).

- Prova live (24 dicembre 2026, PDF sintetico locale in `test-output/csc-live/`,
  profilo 1Password esplicito): `aruba-sign csc serve --tls` con OAuth2
  `client_credentials` + `pyHanko CSCSigner` (`scripts/e2e_csc_pyhanko.py`) contro
  ARSS Aruba reale (`SignHash` sulla sola impronta SHA-256, catena a 2 certificati
  risolta via AIA senza OTP, chiusura pulita su SIGTERM); PDF firmato validato da
  `pyHanko` (`INTACT`, `valid: true`, `UNTOUCHED`), `aruba-sign verify --policy
  integrity --offline` (uscita 0, tutti i controlli `passed`) e Poppler `pdfsig`
  (`Total document signed`, `Signature is Valid.`). Nessun dato personale committato.

### CSC v2 OOB (`authorizeCheck`), Sidetone e container Coolify (29 dicembre 2026)

Esteso `aruba-sign csc serve` con:
- Flusso asincrono CSC API v2.0 OOB compatibile con Darkline `v1.9.1+`:
  `POST /csc/v2/credentials/authorize` → `HTTP 202 Accepted` (`{"handle"}`) +
  `POST /csc/v2/credentials/authorizeCheck` (`202` pendente, `200` `{"SAD","expiresIn"}`
  con consumo atomico monouso e binding SCAL2 completo, `403 access_denied` su rifiuto/OTP
  non valido, `400 invalid_request` su scadenza/replay), discovery `credentials/authorizeCheck`
  in `/csc/v2/info` e `auth.mode: "implicit"` in `/csc/v2/credentials/info`.
- Backend **Sidetone** puro in Go (`internal/app/sidetone.go`, zero dipendenze esterne):
  supporta token webhook (`whk_...`, `/hooks/:token`) e token agente (`hark_...`,
  `/api/agent/interactions`), modalità `approval` (1-tap + auto-OTP lato server solo dopo
  approvazione) e `reply` (OTP Aruba 6/8 cifre nella risposta push, senza seed sul server),
  polling + webhook callback opzionale (`POST /csc/v2/oob/sidetone/callback` con Bearer
  constant-time), cancellazione/ritiro notifiche su scadenza/errore/shutdown, segreti
  solo via `--sidetone-token-env` / `--sidetone-token-fd`.
- Modalità container/reverse-proxy opt-in (`--allow-non-loopback`, `--public-url`,
  `--state-dir`, `--store env` e `--env-profile`, `GET /healthz`, `csc healthcheck`) e
  `Dockerfile` multi-stage minimale `FROM scratch` (`USER 65532:65532`, `CGO_ENABLED=0`).

Verificato in automatico (`internal/app/csc_oob_sidetone_test.go`, `go test -race ./...`):
- Flusso completo Darkline-compatibile OOB `approval` + auto-OTP e `reply` (webhook API
  e agent API) contro mock Sidetone e mock ARSS, verifica che ARSS non venga mai contattato
  prima dell'approvazione e rifiuto di bypass via OTP in-band.
- Callback webhook Sidetone con controllo Bearer constant-time, idempotenza su redelivery,
  consumo concorrente atomico su 12 goroutine, SCAL2 mismatch, rifiuto utente, scadenza con
  `/cancel` + `/withdraw` e sanitizzazione errori (nessun leak di token/URL o testo OTP).
- Sicurezza flag container/reverse-proxy, `--store env`, `--env-profile`, `/healthz`,
  contratto su binario reale con `--token-fd` / `--sidetone-token-fd` /
  `--sidetone-callback-secret-fd`, `csc healthcheck` e cross-compilazione statica
  Linux (`CGO_ENABLED=0`, binario ~12 MB).
- Vault multi-utente cifrato AES-256-GCM (`internal/app/csc_vault.go`,
  `internal/app/csc_web.go`, `internal/app/csc_webauthn.go`,
  `internal/app/csc_vault_passkey_test.go`): persistenza e reload, rifiuto chiave
  errata, isolamento token Bearer/OAuth2 per singolo firmatario, inviti monouso
  `/admin` → `/enroll/<token>` con rifiuto seed `otpauth://` in chiaro, pagina
  `/oob/<tx>` con CSP `script-src 'self'` e WebAuthn PRF + WebCrypto TOTP,
  portale firmatario self-service `/` con verifica crittografica WebAuthn ES256/RS256
  (sia SPKI diretto sia CBOR `attestationObject`), **OAuth 2.0 Authorization Code +
  PKCE (`S256`) + `refresh_token` a rotazione** (`/oauth2/authorize`, `oauth2code` in
  `/csc/v2/info`) con **Passkey a 2 livelli** (`signer` titolare vs `client` delegato
  solo-login con revoca istantanea dei token alla rimozione della Passkey), gestione
  autonoma token Darkline, Passkey e Sidetone, approvazione e rifiuto end-to-end
  contro mock Sidetone e mock ARSS.
- Non ancora provato live end-to-end con firma completa da Darkline iOS + approvazione
  Passkey PRF (da verificare su deploy HTTPS reale).

## Regressioni della review

I test in `internal/app/review_regression_test.go` verificano responder OCSP
non autorizzati, CertID errati, finestre enormi, CA mancanti, certificati TLS e
scaduti, --data diverso, policy non supportate, manifest preflight e race dopo
l’emissione, OTP-FD singolo, not_attempted, collisioni di nomi, SSRF NAT64/shared,
binding assente e TST nudo. La controfirma è verificata con OpenSSL sui byte degli
attributi estratti dal file, senza riordino; il caso alterato è rifiutato.
PDF annidati e object stream compressi oltre il limite causano errori gestiti.
I controlli non sostituiscono una validazione AdES/PDF indipendente completa.
