# Review Opus e correzioni — 0.1.1-dev

Review indipendente del progetto, seguita da riproduzioni sintetiche e correzioni.
Il primo round ha trovato tre P1, sei P2 e osservazioni P3. Questo registro distingue
le correzioni dalle estensioni ancora escluse. Il secondo round Opus ha confermato chiusi i P1 e segnalato tre P2 residui, corretti sotto.

| Finding | Correzione / stato |
|---|---|
| P1 OCSP non autorizzato | Issuer/delegato diretto, EKU OCSPSigning, KeyUsage, validità, ResponderID, issuer hashes, seriale univoco e finestra massima 7 giorni; test positivi e falsificazioni |
| P1 ordine attributi controfirma | Ordine DER prima della firma; controllo degli attributi originali sul file, anche nei nodi annidati; verifica indipendente OpenSSL sui raw bytes |
| P1 fiducia TLS implicita | Nessuna root di sistema; trusted richiede PEM esplicito; vincoli di uso documentale per leaf e CA |
| P2 manifest tardivo | Directory controllata prima del vault; stdout mantiene gli esiti anche se il manifest fallisce dopo emissione (exit 7) |
| P2 --data attached | Confronto byte per byte con il contenuto incluso |
| P2 scadenza certificato | Catena fuori validità => unknown/indeterminate, non falsa attestazione storica |
| P2 OTP-FD riutilizzato | Un solo codice; batch per-file rifiutato nel preflight; seconda lettura impossibile |
| P2 crash PDF | Copia locale del parser con limiti profondità, oggetti, byte e xref; test su oggetti raw e compressi |
| P2 policy/JSON | Policy non supportata exit 8 prima di leggere file; codici distinti; Verification omessa negli errori non crittografici |
| P3 PDF Type/dedup | Anche ByteRange+Contents senza Type; dedup sull’intero range e sul token. Ricerca nel grafo AcroForm completa ancora esclusa |
| P3 TST nudo | Non presentato come CAdES documentale; extract limitato a id-data/TSD |
| P3 binding | Assenza CMS => not_applicable; ESS v1 e v2 verificati, obbligatori per TSA |
| P3 batch/report | not_attempted per file non inviati; cancellazione prima dell’invio distinta da esito remoto sconosciuto |
| P3 certificato cosign | Controllo dei soli ID nuovi, non di un certificato presente in una vecchia firma |
| P3 collisioni | Preflight conservativo casefold/NFC su macOS e Windows |
| P3 TSA superflua | --tsa su sign/cosign rifiutato prima di leggere credenziali; usare timestamp separato |
| P3 password/OTP | Conservati spazi della password; attesa fino alla finestra TOTP anche per periodi 300 s |
| P3 rifiuti provider | Errore distinto aruba_rejected con codice provider sanitizzato, exit 4; non classificato automaticamente come OTP |
| P3 SSRF | Rifiutati anche shared space, NAT64 e tunnel IPv6 comuni; TSA private restano intenzionalmente non supportate |
| P3 unknown | La tolleranza di pubblicazione riguarda solo revision_modifications PDF; ogni altra unknown continua a bloccare |
| P3 documentazione | Limiti ACL keyring, nessun controllo quantitativo dello spazio libero, prototipo senza ID personale hardcoded |

## Secondo round

| Finding | Correzione / stato |
|---|---|
| P2 OCSP online per le marche | Le risposte scaricate in linea sono valutate all'ora corrente; le evidenze incorporate restano legate all'istante verificato |
| P2 object stream PDF | Ogni object stream è decodificato una sola volta per documento, con indice degli offset e budget complessivo; oggetti risolti in cache, cicli rifiutati |
| P2 `--data` ignorato | Rifiutato sui PDF (exit 2); sui TSD il contenuto incorporato deve coincidere (exit 5) |

## Terzo round

Confermati chiusi i tre P2 del secondo round; la cache del parser non mostra errori
di correttezza fra revisioni, generazioni e cicli.

| Finding | Correzione / stato |
|---|---|
| P2 revoca di certificati scaduti | Per un certificato già scaduto oggi, OCSP e CRL correnti non sono prova: revoca unknown salvo evidenze incorporate |
| P2 budget PDF per documento | Limiti proporzionali alla dimensione del file; un PDF con 200.000 oggetti resta verificabile e firmabile |
| P3 header object stream | Accettato un header che termina esattamente a First |
| P3 cache di oggetti non validi | In cache solo valori di tipo ammesso |
| P3 vet del parser | `make check` esegue vet anche su `third_party/pdf` |
| P3 OCSP revocato dopo la marca | Aperto, conservativo: una revoca successiva a genTime rende la marca invalid senza valutare data e motivo |
| P3 memoria e ID duplicati | Accettati: cache in memoria proporzionale al documento; ID duplicati negli object stream rifiutati |

## Quarto round

Confermate chiuse tutte le correzioni del terzo round; nessun percorso con budget
del parser a zero.

| Finding | Correzione / stato |
|---|---|
| P2 confronto revisioni DSS quadratico | Memoizzate solo le coppie di oggetti indiretti, senza serializzarli; i valori inline restano confrontati a ogni occorrenza |
| P2 exit 3 che copre un esito remoto ignoto | In un batch l'errore con exit 4 non viene sostituito dagli errori successivi |
| P3 dry-run e controfirma con marca | La mancanza di `--tsa` è rilevata anche nel dry-run, prima delle credenziali |
| P3 skill Claude | Nessun retry automatico dopo una firma reale fallita; dry-run nello stesso formato; controllo di `input_sha256`; consenso solo dall'utente; codici di uscita precisati |
| P3 revoca di certificati scaduti | Accettato: anche una revoca online viene ignorata, esito indeterminato e non invalido |

## Quinto round (firma visibile e aspetti)

| Finding | Correzione / stato |
|---|---|
| P2 DA/DR e widget fuori da Fields | La deroga richiede anche che ogni widget su ogni pagina sia di firma e si disegni da sé; NeedAppearances la esclude |
| P2 aggiramento degli aspetti consentiti | Con un elenco nel profilo, `--image` libero è rifiutato e senza predefinito serve `--appearance` |
| P3 flag Invisible | Solo Hidden e NoView nascondono un widget; aspetto per stati valido solo con `/AS` |
| P3 `set-appearances` | Modifica soltanto le opzioni indicate |
| P3 collegamento rotto | Il salvataggio rifiuta un collegamento alla configurazione non risolvibile |
| P3 memoria predictor PNG | Riga limitata a 4 MB |
| P3 ora visibile dall'orologio locale | Resta locale come nell'app, ma oltre 1 minuto di scarto dall'header `Date` di Aruba compare l'avviso `clock_skew` |
| P3 aperti | Nessun lock sulle modifiche concorrenti della configurazione; il dry-run non mostra il testo composto |

## Artefatti precedenti

Le controfirme della 0.1.0-dev non sono state riparate, riscritte o rifirmate.
Il nuovo verificatore le rifiuta se gli attributi non hanno ordine DER. Una marca
aggiunta a una controfirma difettosa non risolve il difetto. Le firme semplici
CAdES/PAdES emesse dal server non erano create dal codice di assemblaggio della
controfirma. I campioni personali sono locali e non distribuiti.

## Validazione e limiti

`go test -race ./...`, `go vet ./...`, `go mod verify`; OpenSSL sui raw attributes.
Nessuna operazione live implicita, nessuna acquisizione di segreti durante i fix.
Il parser locale conserva la licenza BSD ed è documentato in
`third_party/pdf/PATCHES.md`; non promette isolamento generale delle risorse.
Non sono aggiunti QES, EU Trusted Lists, validazione storica, LT/LTA o analisi
semantica generale PDF. I binari restano build di sviluppo non notarizzate.
