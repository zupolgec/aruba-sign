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
| Batch CAdES + marca | Tre file: testo, binario NUL/FF e PDF; una sessione, tre output verificati, tre marche |
| Interoperabilità CAdES | OpenSSL verifica le firme e recupera esattamente i tre contenuti originali |
| Cosign CAdES | Due SignerInfo sul medesimo contenuto; conservate firma e marca precedenti |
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
  alla dimensione; PDF con 200.000 oggetti verificabile.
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

## Limiti espliciti


- `verify --policy trusted` richiede root PEM esplicite, senza CA TLS implicite, catena e
  revoca OCSP/CRL con download limitati. Se mancano intermedi, revoche o fiducia,
  risponde indeterminato. Non scarica automaticamente intermedi AIA, non usa EU
  Trusted Lists, non ricostruisce uno stato storico completo. Non è un certificatore
  della validità legale. `qualified`, LT/LTA e rinnovi sono non supportati.
- Verifica PDF su ogni firma/revisione, ma analisi semantica generale DocMDP/FieldMDP
  incompleta: più revisioni producono `revision_modifications=unknown` ed esito
  indeterminato. Un'emissione può completarsi se i controlli crittografici sono
  passati: il report di verifica conserva l'indeterminazione. PDF cifrati, certificati
  o con lock/Reference sono rifiutati prima di modificarli.
- Eccezione DSS stretta: confronto dell'intero grafo raggiungibile e Info fra
  revisione firmata e finale, escludendo solo DSS e default DA/DR di campi firma
  invisibili. Non equivale a una validazione generale delle modifiche PDF.
- TSD: un documento incorporato e una prova RFC 5544; niente dataURI, metadati,
  Evidence Record o rinnovi concatenati. CMS: CAdES attached; formati avanzati e
  attributi non supportati falliscono, senza conversione implicita.
- `sign`/`cosign` inviano l'intero documento ad ARSS; controfirma firma soltanto
  l'hash degli attributi CMS. `hash_only` generale non implementato.
- Batch seriale con sessione; metodi SOAP `_multiple` non usati. Le capacità
  dell'account non sono dedotte dal WSDL. Nessun retry automatico o resume automatico.
- 1Password provato live su macOS. Vault nativo provato con simulazione e lettura
  dell'implementazione; nessun seed reale importato. Build Linux/Windows/macOS x64
  compilate, non eseguite su tali piattaforme. Nessun supporto token USB/smartcard.
- Binari di sviluppo non firmati/notarizzati. Il lock di profilo resta dopo un crash
  anomalo: verificare che non ci siano operazioni attive prima di rimuoverlo.

## Per la distribuzione

Prima di una release pubblica: verifica indipendente AdES/PDF più ampia, matrice
reale Windows/Linux e vault, conferma degli account TSA operativi, audit mirato
parser/verificatore, firma/notarizzazione degli eseguibili. Il Go module e le licenze
delle dipendenze sono fissati; build e manifest delle dipendenze non includono
profili o campioni personali. Questo elenco non impedisce l'uso locale esplicito
entro i limiti riportati.

## Regressioni della review

I test in `internal/app/review_regression_test.go` verificano responder OCSP
non autorizzati, CertID errati, finestre enormi, CA mancanti, certificati TLS e
scaduti, --data diverso, policy non supportate, manifest preflight e race dopo
l’emissione, OTP-FD singolo, not_attempted, collisioni di nomi, SSRF NAT64/shared,
binding assente e TST nudo. La controfirma è verificata con OpenSSL sui byte degli
attributi estratti dal file, senza riordino; il caso alterato è rifiutato.
PDF annidati e object stream compressi oltre il limite causano errori gestiti.
I controlli non sostituiscono una validazione AdES/PDF indipendente completa.
