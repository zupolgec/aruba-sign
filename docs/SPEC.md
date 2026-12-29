# Specifica di riferimento — Aruba Sign CLI

Versione: **0.1.1**, 2026-10-22. Stato: **CLI Go 0.1.1-dev implementata; requisiti di completamento espliciti**.
Lo stato vincolante delle capacità effettive e delle prove è in [STATUS.md](STATUS.md).
Le prescrizioni non ancora soddisfatte restano obiettivi, non garanzie della versione corrente.

Questo file è la fonte normativa per il nuovo client. `README.md` spiega la CLI corrente;
`research/arss-capabilities.json` registra il contratto SOAP osservato. Ogni modifica
ai comandi, agli output o alla gestione dei segreti deve aggiornare questa specifica.
DEVE indica un requisito; una funzione non verificata non può essere dichiarata supportata.

## 1. Decisione e confronto

**Direzione scelta: CLI in Go, indipendente dall'app ArubaSign, con backend Aruba
separati dal trattamento locale dei documenti.** Python resta il prototipo per
esplorare e confrontare le risposte, non un secondo prodotto da mantenere.

| Approccio | Vantaggi osservati | Limiti | Decisione |
|---|---|---|---|
| Python + SOAP ARSS | CAdES provato; nessun pacchetto esterno nel client; semplice | Un file per invocazione nel prototipo; upload completo; verifica attuale limitata | Base del protocollo e riferimento per test |
| Go + SOAP ARSS | Distribuzione come eseguibile; integrazione con vault e TOTP; firma di sola impronta per CAdES, PAdES e controfirma | Validazione AdES qualificata ancora da completare | Percorso principale |
| Go + firma remota di hash | Documenti elaborati localmente: CAdES (`pkcs7signhash`), PAdES (`pkcs7signhash`) e controfirma (`signhash`) | CMS/PDF gestiti localmente | Percorso unico implementato per tutte le firme |

La scelta Go riguarda manutenzione e distribuzione, non una presunta maggiore
validità crittografica. SOAP/XML non impone Java. La distribuzione non include
componenti proprietari dell'app, trust store dell'app o account personali.

Il client Go deve usare librerie mantenute per CMS, PDF e RFC 3161, con versioni
bloccate e licenze registrate. Dipendenze fissate nel modulo e verificate nei test: `digitorus/pkcs7`,
`digitorus/pdfsign`, `digitorus/timestamp`, `pquerna/otp`, `zalando/go-keyring`.
La loro presenza non dimostra supporto ETSI completo. pyHanko è un candidato per
la verifica indipendente nei test; non è una dipendenza runtime implicita della CLI.
Se la verifica richiesta non è realizzabile con le librerie Go scelte, si deve
documentare la lacuna e rivalutare un motore Python esplicito prima della release.

## 2. Stato effettivamente verificato

| Funzione | Evidenza | Stato |
|---|---|---|
| Login e certificato | `doctor`, profilo 1Password personale | Provato live |
| CAdES batch | Busta `.p7m` assemblata in locale, solo impronta SHA-256 via `pkcs7signhash` (`excludeSigningTime=false`); OpenSSL `cms -verify` e `ts -verify` | Test automatici (prova live precedente era su `pkcs7signV2`) |
| PAdES e marca | PDF assemblato in locale, solo l'impronta firmata da ARSS; ByteRange, qpdf, poppler e OpenSSL | Provato live (23/11/2026) |
| Cosign CAdES/PAdES | Due firmatari e conservazione firme/marche; CAdES assemblato in locale via `pkcs7signhash` | PAdES live; CAdES hash-only in test automatici |
| Controfirma selettiva | Due firme, controfirmata solo la prima; `signhash` + CMS locale | Provato live |
| TSR/TSD/DocTimeStamp | TSA RFC 3161 pubblica di test; documento semplice e p7m | Provato live; non prova qualificazione TSA |
| Timestamp CAdES selettivo | Target di primo livello e controfirma, PKI sintetica | Test automatici; prova live nel registro stato |
| Vault/TOTP | 1Password live; vault nativo simulato; vettori RFC 6238 | Supportati con limiti di piattaforma in STATUS |
| Verifica trusted | Catena, OCSP/CRL, evidenze incorporate, errori espliciti | Implementata, non validazione AdES/QES completa |
| Policy qualified, LT/LTA, analisi PDF generale | Requisiti estesi | Non implementati |

Correzione importante: la prova SOAP contiene una marca anche se la richiesta aveva
`requiredmark=false`. Il parametro non è quindi un interruttore affidabile della
politica effettiva del servizio. Prova offline registrata in
`research/timestamp-check.json`; nessuna nuova firma o marca richiesta per questa analisi.
La presenza di un token non dimostra da sola né fiducia nella TSA né validità a lungo termine.

## 3. Operazioni richieste

### F-01 — Firma nuova

- CAdES attached `.p7m` per qualunque contenuto binario; nessuna conversione del file.
- PAdES per PDF: firma invisibile di approvazione come default; firma di
  certificazione opzionale con `--certify 1|2|3` (DocMDP: `1` nessuna modifica,
  `2` moduli e firme, `3` moduli, firme e commenti), consentita solo su `sign
  --format pades` come prima firma del documento (`/Reference` `/DocMDP` e
  `/Perms << /DocMDP ... >>` nel catalogo). Questa CLI non modifica PDF già
  certificati (`cosign --format pades` e `timestamp --format pades` rifiutano con
  codice 8 anche su P=2/P=3). Firma visibile con `--rect`, `--page`,
  `--text`, `--image` e aspetti con nome per profilo (`--appearance`), impostazione
  dell'app Aruba Sign, disegnata dalla CLI (provata live su documenti sintetici). In un batch,
  `--placements piano.json` assegna pagina e riquadro a ogni file con una sola
  sessione e un solo OTP.
- Una invocazione accetta più file; un formato esplicito per batch. `pades` rifiuta
  input non PDF prima di acquisire OTP. Nessuna conversione automatica DOCX/PDF.
- PAdES: obiettivo B-LT (firma, marca e DSS con catene e OCSP/CRL aggiunti dalla
  CLI), ripiego dichiarato a B-T se i dati di revoca non sono raggiungibili.
- CAdES: profilo obiettivo B-B o B-T. I nomi Aruba BES/BASIC/LTV non sono automaticamente
  equivalenti ai livelli Baseline ETSI: il livello dichiarato deriva dai controlli
  sul risultato. B-LT/B-LTA sono un'estensione separata, mai sinonimi di "con marca".
- File già firmati non devono ricevere accidentalmente una firma annidata. `sign`
  li rileva e rinvia a `cosign`/`countersign`; nessun `.p7m.p7m` involontario.
  Un PDF con firme PAdES (es. documenti emessi già firmati da una piattaforma) si
  può invece firmare in CAdES: la busta `.pdf.p7m` non annida firme CMS.

### F-02 — Firma parallela / aggiuntiva

- `cosign` su CAdES aggiunge un SignerInfo al medesimo contenuto originale.
  Le firme, controfirme e marche esistenti devono restare verificabili.
- `cosign` su PAdES aggiunge una firma di approvazione tramite revisione incrementale.
  Le firme precedenti restano associate alle rispettive revisioni. DocMDP/FieldMDP e
  modifiche successive devono essere analizzati e riportati.
- Una firma precedente può risultare valida sulla sua revisione senza coprire
  l'ultima: il report deve dirlo, non appiattire tutto in un booleano.
- Nessun editing del contenuto, flattening o risalvataggio distruttivo del PDF.

### F-03 — Controfirma

- `countersign` è richiesto per CAdES: firma il valore della firma selezionata,
  secondo CMS, non il documento e non l'intero contenitore `.p7m`.
- Selezione esplicita tramite ID stabile restituito da `inspect`; opzionale
  `--all-signatures` per le firme di primo livello. Nessun indice ASN.1 instabile.
- ID: SHA-256 di una codifica canonica documentata comprendente fingerprint del
  certificato, signed attributes e signature value; esclude gli unsigned attributes,
  così l'aggiunta di una marca non cambia l'ID. Include il percorso del genitore
  per disambiguare i nodi identici. La codifica va congelata prima della v1.
- Una controfirma non deve includere l'attributo signed `contentType`; deve essere
  verificata rispetto ai byte della signature value del genitore.
- Per PAdES il comando deve restituire `unsupported_operation`: un'ulteriore firma
  PDF si ottiene con `cosign` e non va presentata come controfirma CMS selettiva.
- Se il servizio remoto non consente il target richiesto, usare assemblaggio CMS
  locale + firma remota di hash, dopo test dedicati; nessuna emulazione annidata.

### F-04 — Marche temporali indipendenti

La marcatura è un'operazione autonoma e può riguardare un file **firmato o non firmato**.
Non richiede una nuova firma personale; richiede accesso a una TSA autorizzata.

| Tipo | Oggetto protetto | Output / comportamento |
|---|---|---|
| TSR | Byte del file completo | `file.tsr`, originale invariato e necessario per la verifica |
| TSD | Documento e relativo legame temporale | `file.tsd`, contenitore con documento e prove temporali |
| Signature timestamp CAdES | Signature value di una firma selezionata | Nuovo `.p7m`, senza rifirmare il contenuto |
| Document timestamp PAdES | Revisione PDF coperta dal ByteRange | Nuovo PDF con DocTimeStamp incrementale, anche su PDF non firmato |

TSR, TSD e marche incorporate sono implementati; TSD supporta il sottoinsieme
RFC 5544 con documento incorporato e una sola prova, senza metadati o catene di rinnovo.
Un TSR dell'intero `.p7m` non va dichiarato signature timestamp CAdES; un TSR esterno
di un PDF non lo trasforma in PAdES-B-T. Un DocTimeStamp da solo non è una firma personale.

Credenziali TSA e diritto alle marche devono essere separati dall'identità di firma.
La marca inclusa nella firma remota potrebbe essere limitata al relativo flusso:
non si assume che autorizzi marcature arbitrarie o che funzioni senza sessione OTP.
Il riferimento Java mostra un proxy TSA e un token derivato dalla sessione; è una
seconda integrazione da testare, non un account TSA generico già disponibile.

### F-05 — Verifica e ispezione

- `inspect` elenca formato reale, contenuto, firme, controfirme, marche e revisioni.
  Non firma, non consuma OTP e non attribuisce validità legale.
- `verify --policy integrity`: digest, firma CMS/PDF, binding del certificato,
  signed attributes, contenuto e legami delle controfirme e delle marche.
- `verify --policy trusted` (default): aggiunge chain building, usi del certificato,
  trust configurato e revoca, con policy e tempo di valutazione espliciti.
  La CLI richiede CA PEM esplicite (`--trust-roots`); non usa le CA TLS del sistema.
  EKU documentale se presente: RFC 9336 o Microsoft document signing; leaf TLS-only
  e anyEKU-only rifiutate. Certificato fuori validità alla valutazione: indeterminato,
  senza una ricostruzione storica affidabile.
- `verify --policy qualified`: estensione con liste fidate UE autenticate, stato
  del servizio alla data rilevante e qualificazione; deve fallire come non supportata
  finché non implementata. Una root nel sistema operativo non basta a dichiarare QES.
- Stato per controllo: `passed`, `failed`, `unknown`, `not_checked`, `not_applicable`.
  Esito complessivo: `valid`, `invalid`, `indeterminate`, `unsigned`.
- Report distinto per ogni firmatario, controfirma, marca e revisione. `signingTime`
  è dichiarato dal firmatario; `genTime` ha valore probatorio solo dopo verifica TSA.
- `--offline` non fa rete e restituisce `indeterminate` quando manca materiale
  necessario. Non ignora revoca mancante e non interpreta `-noverify` come trust.
- Verifica online: richieste limitate a CA/OCSP/CRL/trust list necessarie, con difesa
  SSRF e limiti di download; nessun upload del documento di default.
- `verify --provider aruba` può essere un secondo parere remoto **esplicito**,
  dichiarando upload e provider. Il generico `OK` del servizio non sostituisce il
  report locale dettagliato; non abilita da solo policy `qualified`.

### F-06 — Estrazione

`extract` recupera il contenuto CAdES/TSD in un percorso esplicito, senza eseguire
il contenuto. Nomi interni non devono consentire path traversal. PDF: non serve
"estrarre l'originale" per verificare la firma; l'esportazione di revisioni è separata.

## 4. Contratto CLI implementato (0.1.1-dev)

```sh
aruba-sign profile add personale --store 1password --account ACCOUNT --vault VAULT --item ITEM
aruba-sign profile add ufficio --store keychain
aruba-sign profile list
aruba-sign doctor --profile personale
aruba-sign capabilities --profile personale --json

aruba-sign sign --profile personale --format cades --timestamp required a.pdf b.xml
aruba-sign sign --profile personale --format pades --timestamp required a.pdf b.pdf
aruba-sign sign --profile personale --format pades --certify 1 a.pdf
aruba-sign cosign --format cades --timestamp required firmato.p7m
aruba-sign cosign --format pades --timestamp required firmato.pdf
aruba-sign inspect firmato.p7m --json
aruba-sign countersign --signature SIGNATURE_ID --timestamp required --tsa marche firmato.p7m

aruba-sign timestamp --tsa marche --format tsr a.pdf b.p7m
aruba-sign timestamp --tsa marche --format tsd file.bin
aruba-sign timestamp --tsa marche --format cades --signature SIGNATURE_ID firmato.p7m
aruba-sign timestamp --tsa marche --format pades documento.pdf

aruba-sign verify --policy trusted --trust-roots ca.pem file.p7m file.pdf --json
aruba-sign verify --policy integrity --offline file.p7m
aruba-sign verify --policy integrity --data originale.bin originale.bin.tsr
aruba-sign extract --output originale.bin firmato.p7m

aruba-sign csc serve --profile personale --listen 127.0.0.1:8080
aruba-sign csc serve --tls --tls-cert-out /tmp/csc-tls.pem --listen 127.0.0.1:8443
```

Il bridge `csc serve` implementa il profilo core **CSC API v2.0.0.0**
(`POST /csc/v2/info`, `credentials/list`, `credentials/info`,
`credentials/authorize`, `credentials/authorizeCheck`, `signatures/signHash`,
`POST /oauth2/token` `client_credentials` e `GET /healthz`). Di default ascolta
solo su loopback con HTTPS effimero e autenticazione Bearer obbligatoria; il bind
non-loopback dietro reverse proxy TLS è opt-in esplicito (`--allow-non-loopback` +
`--public-url` + `--token-env`/`--token-fd`, con supporto profili headless
`--store env` / `--env-profile`). Con approvazione push OOB Sidetone
(`--sidetone-mode approval|reply`, client Go HTTP puro), `credentials/authorize`
risponde `HTTP 202` con `handle` monouso SCAL2, verificato via
`credentials/authorizeCheck` (polling e/o webhook callback Bearer constant-time).
Cache certificati X.509 senza consumo OTP, SAD monouso SCAL2 legati a
`credentialID` + `hashes[]` + `numSignatures`, e firma remota tramite ARSS
`SignHash` con verifica crittografica locale del risultato prima della risposta.

Opzioni comuni: `--profile`, `--output-dir`, `--json`, `--no-input` (alias storico
`--non-interactive`), `--color auto|always|never` (anche `--no-color`),
`--continue-on-error`, `--dry-run`. Il default è interrompere al primo errore.
`--dry-run` prepara il manifest e controlla input/output senza firma, marche o OTP;
eventuali controlli di rete devono essere espliciti. La modalità timestamp è impostata dal comando; non viene ereditata dal profilo.

Timestamp mode: `auto` (default iniziale: accetta e riporta la politica del provider),
`required` (mancanza o legame errato = errore), `off` (se il provider non garantisce
assenza di marca = capacità non supportata, prima di firmare). Nessuna rimozione
silenziosa di una marca inserita dal server. La CLI deve rendere evidente se il
requisito marca è soddisfatto, fallito o non richiesto.

Nomi: firma CAdES `input.ext.p7m`; firma PAdES `input.signed.pdf`; cosign
`input.cosigned.p7m/pdf`; controfirma `input.countersigned.p7m`; timestamp incorporato
`input.timestamped.p7m/pdf`; TSR/TSD `input.ext.tsr/tsd`. Originali mai modificati.
Collisioni di nomi e destinazioni si rilevano per tutto il batch prima dell'OTP.
Nessuna sovrascrittura automatica e nessuna opzione `--in-place` nella v1.

Exit code: `0` operazione riuscita/policy soddisfatta; `1` errore imprevisto o
stdout chiuso prima della fine del risultato (in silenzio se il lettore se n'è
andato, come con `| head`); `2` uso/config/input errati;
`3` autenticazione/OTP; `4` trasporto, rifiuto provider o esito remoto sconosciuto; `5` verifica invalida;
`6` verifica indeterminata; `7` batch parziale; `8` operazione/capacità non supportata;
`130` Ctrl-C, `143` SIGTERM. Al primo segnale il comando annulla e ha 5 secondi per
chiudere riportando cosa è successo; un secondo segnale esce subito, ripristinando il
terminale e rilasciando il lock del profilo. Se il comando termina con successo
nonostante il segnale esce 0, perché un codice di errore inviterebbe a ripetere una
firma già fatta. In un batch, un file la cui risposta Aruba o TSA si è persa, non è
leggibile o è un 2xx diverso da 200 dopo l'invio ha `outcome: unknown` e l'uscita è 4
anche se altri file sono riusciti; lo stesso vale (`error_kind: issued_not_saved`) se il servizio ha emesso il risultato
ma non è stato possibile salvarlo, se una busta CAdES non supera l'assemblaggio o i
controlli locali dopo l'emissione (anche per marca richiesta mancante; `--keep-unverified`
conserva comunque il CMS grezzo o assemblato), oppure se una controfirma è stata
scartata perché la marca richiesta non è arrivata. Un errore `issued_not_saved` ferma
il batch anche con `--continue-on-error` per non emettere ulteriori firme inutilizzabili. Solo un rifiuto
RFC 3161 ben formato (stato 2, senza token) è un fallimento normale. La directory di
destinazione si prova prima di firmare (scrittura e hard link); se non si riesce a scrivere il report su stdout dopo un invio l'uscita è 4.
La policy `integrity` può uscire 0 con trust non verificato, ma il report deve dire
`policy=integrity` e non qualificare il documento come fidato.

JSON versionato (`schema_version=1`) su stdout; progressi sanitizzati su stderr.
Con `--json`: se il comando ha già prodotto un report (verifica, batch, anche
parziale o fallito) il report su stdout porta l'esito e stderr resta vuoto; un errore
prima del report lascia stdout vuoto e scrive su stderr un solo oggetto
`{"schema_version":1,"error":{"kind","message","hint","exit_code"}}`. Nessun prompt,
riga di stato o avviso isolato in modalità JSON. In modalità testo gli errori iniziano
con `error:` e, se c'è, la correzione con `hint:`; opzioni e valori sbagliati sono
nominati; il valore di un'opzione non riconosciuta non viene ripetuto e per le scelte
chiuse (`--policy`, `--format`, `--color`) sono elencate quelle valide. `--policy`
diversa da integrity/trusted esce 2, `qualified` 8. Con `--json` anche `profile add`,
`profile import-otp` ed `extract` restituiscono un oggetto (`extract --output -`
scrive i byte del contenuto). Input interattivi solo con stdin e stderr su
terminale e senza `--no-input`, `--json`, `ARUBA_SIGN_NO_INPUT` o `CI`; altrimenti
uscita 2 con il flag da usare (`--otp-fd`, `--credentials-fd`, `--secret-fd`).
`-` come file per `verify`, `inspect`, `extract` e `--data` legge lo standard input
(una volta per comando); `extract --output -` scrive sullo standard output. Le
operazioni di firma e marca rifiutano `-` (uscita 2): un file con quel nome si indica
come `./-`.
Colori solo nell'output testuale: `--color`, poi `NO_COLOR`, `FORCE_COLOR`,
`TERM=dumb`, infine terminale sì/no, valutati per stdout e stderr separatamente.
Schemi di riferimento: [configurazione](CONFIG.schema.json),
[report delle operazioni documentali](REPORT.schema.json). `doctor`, `capabilities`
e gestione profili producono oggetti diagnostici separati, non report documentali.
Il report contiene operation ID, backend, policy, risultati per file, hash input/output,
signature ID, revisioni, esito di ogni controllo, timestamp mode richiesto/osservato,
error kind e tempo di valutazione. I file non inviati sono `not_attempted`;
`--otp-fd` è un singolo codice, non un flusso riutilizzabile; `--credentials-fd` su
`sign`/`cosign`/`countersign` porta username e password di una sola invocazione
(senza `otp_uri`), esclude la lettura dei segreti del profilo e richiede `--otp-fd`
o `--manual-otp`. Nessun segreto, documento in base64, SOAP grezzo
o URL con token. Nomi e soggetti dei certificati sono dati personali: compaiono solo
nei report richiesti, non nella telemetria (disabilitata).

Codifica signature ID v1: SHA-256 della concatenazione di cinque campi,
ciascuno prefissato dalla lunghezza uint64 big-endian: stringa UTF-8
`aruba-sign/signature-id/v1`, ID esadecimale UTF-8 del genitore (vuoto alla radice),
certificato DER completo, signed attributes come DER SET OF, signature value.
Il risultato è esadecimale minuscolo; aggiungere unsigned attributes non lo cambia.

## 5. Credenziali e OTP

**SEC-01** — Nessun ID di account personale hardcoded. Config pubblica per profili
contiene solo endpoint, dominio, certificato atteso e riferimenti ai segreti. Un
profilo server (`--store none` senza TSA) non ha riferimenti: le credenziali arrivano
solo da `--credentials-fd`.

**SEC-02** — Provider obbligatori: 1Password e vault nativo del sistema
(Keychain macOS, Credential Manager Windows, Secret Service Linux quando disponibile).
Su sistemi senza vault si possono usare segreti da file descriptor/secret manager
esterno. Un semplice file con permessi 0600 non equivale a cifratura.

**SEC-03** — 1Password: di default genera l'OTP in `op`, senza esportare il seed.
Il programma cattura stdout internamente e usa argv strutturati, mai `sh -c`.
Account/vault/item/field sono selettori del profilo; nessuna scansione di tutti gli
account durante ogni firma. Si devono supportare campi non standard selezionati
durante il setup. Nessun `op inject` che scriva i segreti in file permanenti.

**SEC-04** — TOTP autonomo opzionale: seed memorizzato nel vault nativo o in un
secret manager, mai nella configurazione. Import da input privato o FD, inclusi URI
`otpauth://totp`; nessun seed negli argomenti o nella chat. Supportare SHA-1/256/512,
6/8 cifre, periodo esplicito; non assumere i default dell'app di autenticazione.
Il riferimento locale usa TOTP SHA-256/8 cifre/30 secondi secondo l'indagine precedente:
va verificato con test vector e confronto in memoria prima di usare seed importati.
HOTP non viene reinterpretato come TOTP. Nessuna registrazione/sostituzione del
dispositivo OTP Aruba automatica durante l'import.

**SEC-05** — Non esportare seed da 1Password per convenienza senza un'azione di
import esplicita. Conservare password e seed nello stesso vault abilita l'automazione,
ma la protezione operativa dipende dal vault e dalla sua policy di sblocco.
Supportare anche password nel vault + OTP manuale per chi vuole mantenere due fattori separati.

**SEC-06** — Password, seed, OTP e session ID non passano in argv, log, manifest,
eccezioni o report. Env con segreti è compatibilità opt-in, non default; preferire
FD e API vault. Se un bridge usa `/usr/bin/security`, controllare che la scrittura
avvenga via stdin e non con il segreto nell'argv. Nessun comando shell arbitrario
in `otp_command`. I prompt e gli errori del provider vanno sanitizzati.

**SEC-07** — Sessioni in memoria per il solo processo/batch; chiusura best effort
anche su interruzione. Nessun token sul disco. Lock per profilo durante autenticazione,
OTP generato all'ultimo istante, attesa della prossima finestra se quasi scaduto.
Un OTP non si riusa nemmeno fra comandi distinti: la CLI registra accanto alla
configurazione solo l'istante dell'ultimo OTP del profilo (mai il codice) e attende
la finestra successiva se quella corrente è già stata usata.
Massimo un rinnovo dopo un rifiuto OTP esplicito durante l'apertura della sessione;
nessun retry cieco delle firme. Nessuna promessa di cancellazione perfetta delle
copie in memoria di runtime con garbage collector.

**SEC-08** — Setup, test diagnostici e copia del profilo non devono stampare segreti.
Import/export di profili trasferisce solo riferimenti: la migrazione di segreti è
un'operazione separata verso un vault, mai un file JSON in chiaro.

## 6. Backend e protocollo

Interfacce separate: `CredentialProvider`, `OTPProvider`, `RemoteSigner`, `TimestampProvider`,
`DocumentEngine`, `Verifier`. Il coordinatore batch decide autenticazione e policy;
il modulo documenti non deve sapere come il vault conserva i segreti.

ARSS SOAP: endpoint HTTPS verificato; `listCert`, `pkcs7signhash` (CAdES e PAdES:
la busta `.p7m` e il PDF sono assemblati in locale, ARSS firma solo l'impronta
SHA-256 con `excludeSigningTime=false` per CAdES e `excludeSigningTime=true` per
PAdES), `signhash` (controfirma), `opensession`/`closesession`. `pkcs7signV2`,
`addpkcs7sign` e `pdfsignatureV2` non sono più usati dal client. Mappatura basata
sullo snapshot del WSDL, non su nomi inventati. Il namespace è
`http://arubasignservice.arubapec.it/`; HTTP nel namespace XML non indica un
trasporto non cifrato.

Non confondere questo contratto con il gateway usato dall'app: `certlistop`,
`create_session`, `close_session`, proxy TSA e autenticazione estesa sono un'altra
famiglia di messaggi. L'estensione `.webresources` non prova né REST né SOAP:
ogni adapter deve dichiarare e testare il wire format effettivo. L'errore HTTP 500
osservato con una chiamata non implica che il gateway sia inutilizzabile.

Il documento rimane sempre locale per tutte le operazioni di firma e marcatura:
ad ARSS viene inviata solo l'impronta SHA-256 (32 byte) dei dati da firmare
(contenuto originale per CAdES, ByteRange per PAdES, attributi CMS firmati per
controfirma). Il profilo dichiara `document_transfer=hash_only` (i profili
esistenti con `full` restano accettati perché `hash_only` è un vincolo più forte).

Capacità dichiarate per backend **e account**: `unknown`, `observed`, `tested`,
`unsupported`, con data e prova. WSDL presente != entitlement dell'account.
`capabilities`/`doctor` non eseguono firme o consumano marche per rilevarle.
Le sonde con effetti hanno un comando di test esplicito.

TSA RFC 3161: richiesta SHA-256, nonce casuale, `certReq`, controllo dello status,
nonce, algorithm/imprint, firma TSA, EKU e trust/policy. TSD richiede la semantica
di RFC 5544, non semplicemente uno ZIP di documento+TSR. Credenziali TSA distinte.
Proxy con token derivati dalla sessione è una capacità separata, da provare prima
di offrirla come alternativa all'account marche.

## 7. Batch, affidabilità e file

- Preflight completo: file regolari leggibili, formati reali, limiti, destinazioni,
  directory destinazione scrivibili e certificato scelto. Il controllo quantitativo
  dello spazio libero resta un requisito futuro, non una capacità attuale. Se più certificati sono disponibili,
  selezione esplicita/pin del profilo; non prendere sempre il primo.
- Snapshot coerente dei byte: ciò che viene firmato deve coincidere con ciò che è
  stato elencato e verificato, anche se il percorso viene modificato nel frattempo.
- Sessione per batch se il backend la supporta e l'account la ammette. Durata letta
  da risposte/metadati o gestita con errori espliciti, mai fissata a "3 minuti" per tutti.
- Metodi `_multiple` solo se relazione input/risposta ed esiti parziali sono provati.
  Altrimenti seriale nella stessa sessione. Mai assumere riusabilità dello stesso OTP.
- Un risultato per file. Non esiste rollback delle firme o delle marche già emesse.
  Se manca una marca richiesta, il file non è un successo completo; l'eventuale firma
  parziale si conserva solo come artefatto esplicitamente identificato e protetto.
- Timeout dopo invio = `remote_outcome_unknown`, nessun retry automatico. Manifest
  per riprendere esplicitamente solo i file selezionati; non promettere exactly-once.
- Output verificato in file temporaneo privato nella directory destinazione, flush
  e pubblicazione atomica senza sovrascrivere; niente file troncati considerati validi.
- Default sequenziale; eventuale parallelismo non condivide ingenuamente TOTP/sessioni.
  Nessun recursive glob implicito, nessun symlink seguito senza policy esplicita.
- Endpoint HTTPS allowlist, no redirect autenticati, limiti XML/base64/ASN.1/PDF,
  niente DTD/entity expansion o download illimitati. Trust TLS distinto da trust firma.
- I limiti 20 MB/64 MB del prototipo sono locali, non limiti Aruba dimostrati.
  La release documenta limiti reali e overhead base64; capacità streaming solo dopo test.

## 8. Verifica indipendente e criteri di accettazione

La v1 completa richiede F-01..F-06, esclusa policy `qualified` e B-LT/B-LTA che
rimangono estensioni dichiarate. Le capacità mancanti devono essere visibili e
non possono essere presentate come funzionalità già pronte. Non basta una risposta HTTP 200.

| Test | Criterio |
|---|---|
| T01 CAdES | File binario incluse sequenze NUL e file vuoto; estrazione identica; firma e attributi verificati |
| T02 PAdES | PDF invisibile, certificato previsto, ByteRange corretto, contenuto e struttura preservati |
| T03 Batch | Almeno 3 file; sessione/OTP verificati; ordine e mapping input/output inequivocabili |
| T04 Firma+marca | Token corretto e fidato, imprint della firma; assenza/errore richiesto non è successo |
| T05 Autonomo | TSR su file non firmato e p7m; verifica con originale, fallimento con originale alterato |
| T06 TSD/PDF timestamp | Documento recuperabile; DocTimeStamp e revisioni verificati separatamente |
| T07 Cosign | Due firme CAdES sul contenuto originale; due firme PDF incrementali; nessuna precedente persa |
| T08 Counter | Due firme di primo livello; controfirmarne solo una; verifica del target e dei nodi restanti |
| T09 Manomissioni | Digest, signature value, PDF ByteRange, signed attrs e timestamp corrotti sempre rilevati |
| T10 Trust | Certificato scaduto/revocato, CA ignota, OCSP non disponibile, TSA non fidata: esiti distinti |
| T11 Credenziali | TOTP RFC 6238 SHA-1/256/512 e zeri iniziali; vault bloccato; nessun segreto in argv/log/temp |
| T12 Affidabilità | OTP scaduto, timeout dopo POST, sessione scaduta, batch parziale, nomi duplicati, crash output |
| T13 Interoperabilità | Controllo con motore indipendente (OpenSSL, pyHanko, GUI Aruba su campioni locali) |

I test live usano documenti sintetici e profili espliciti: nessuna firma periodica o
acquisto/consumo di marche nascosto nei test unitari/CI. I campioni pubblici usano
PKI di test; i file firmati col certificato personale restano locali, esclusi dalle release.

## 9. Percorso verso la release e migliorie

Le prime tre fasi sono implementate e provate come registrato in STATUS:
contratto SOAP/sessioni, CLI e credenziali, TSA/controfirma/verifica locale.
Le release pubbliche (dalla 0.3.0) sono costruite e attestate da GitHub Actions per
macOS, Linux e Windows, amd64 e arm64, con `checksums.txt`, licenze incluse e
[inventario delle dipendenze](DEPENDENCIES.json); installer e `upgrade` verificano
checksum e attestazione (vedi STATUS, "Per la distribuzione"). Gli eseguibili non
sono firmati Developer ID né Authenticode; SBOM standard e validazione reale su
tutte le piattaforme restano miglioramenti aperti, insieme ai limiti di STATUS.

Migliorie previste: controlli di rinnovo certificato, validazione qualificata e
estensione LT/LTA con evidenze di revoca e rinnovo marche.
Un server MCP non è necessario per la prima versione: la CLI basta all'agente.

Il prodotto non deve includere firme demo personali, componenti proprietari o seed.
Il supporto a token USB/smartcard, XAdES e ASiC è fuori dalla v1 e richiede adapter dedicati.

## 10. Fonti e limiti della valutazione

- Contratto osservato: [WSDL ARSS](https://arss.arubapec.it/ArubaSignService/ArubaSignService?wsdl),
  snapshot locale `research/endpoint-2.xml`, checksum e tipi in `research/arss-capabilities.json`.
- Evidenza locale disponibile: `aruba_probe.py`, fixture e
  `research/timestamp-check.json`. Le prove storiche del backend Java sono riportate
  come confronto; quel prototipo non fa parte della cartella di progetto.
- [Aruba: TSR/TSD](https://guide.aruba.it/trust-services/firma/firma-digitale/as-windows-mac/as-marche-temporali-utilizzo-verifica/verifica-tsr-tsd),
  [verifica e firme aggiuntive](https://guide.aruba.it/trust-services/firma/firma-digitale/ak-windows-mac/ak-verifica-file-firmati-e-mt/verifica-file-firmati),
  [controfirma](https://guide.aruba.it/trust-services/firma/firma-remota/utilizzo-fr-as/as-firma-documenti/controfirma).
- [EKU documentale RFC 9336](https://www.rfc-editor.org/rfc/rfc9336.html),
  [Microsoft document signing EKU](https://learn.microsoft.com/security/trusted-root/program-requirements),
  [CMS RFC 5652](https://www.rfc-editor.org/rfc/rfc5652.html),
  [timestamp RFC 3161](https://www.rfc-editor.org/rfc/rfc3161.html),
  [ESSCertIDv2 RFC 5816](https://www.rfc-editor.org/rfc/rfc5816.html),
  [TSD RFC 5544](https://www.rfc-editor.org/rfc/rfc5544.html),
  [TOTP RFC 6238](https://www.rfc-editor.org/rfc/rfc6238.html).
- [1Password secret references](https://www.1password.dev/cli/secret-references),
  [go-keyring](https://github.com/zalando/go-keyring),
  [OTP Go](https://github.com/pquerna/otp),
  [CMS Go](https://github.com/digitorus/pkcs7),
  [PDF Go](https://github.com/digitorus/pdfsign),
  [timestamp Go](https://github.com/digitorus/timestamp),
  [pyHanko validation](https://docs.pyhanko.eu/en/latest/lib-guide/validation/index.html).

I metodi del WSDL sono possibilità del protocollo, non garanzie di disponibilità
contrattuale per ogni account. Le prove live del client Go hanno creato firme e marche su documenti sintetici,
con profilo personale esplicito. Nessun seed è stato importato nel vault reale.
[STATUS.md](STATUS.md) distingue prove live, test simulati e capacità ancora aperte.

## 11. Correzioni 0.1.1 e limiti del verificatore

[REVIEW.md](REVIEW.md) registra i finding e le risposte. Gli attributi firmati devono
essere DER canonici nel file originale, anche all’interno di BER, controfirme e
token. Nessun riordino durante la verifica deve rendere valido un encoding errato.

OCSP: firma dell’issuer oppure delegato diretto valido con EKU OCSPSigning,
KeyUsage e ResponderID corretti; CertID legato a nome/chiave issuer e seriale univoco.
ThisUpdate e NextUpdate devono definire una finestra non oltre 7 giorni, con
ThisUpdate non più vecchio di 7 giorni; ProducedAt controllato e skew massimo
5 minuti. Evidenze non accettabili sono ignorate: revoca rimane unknown se non
ci sono altre prove valide. Questi limiti conservativi non garantiscono
compatibilità con ogni policy di responder.

Il parser PDF è una copia locale BSD di digitorus/pdf v0.1.2, con limiti documentati
in `third_party/pdf/PATCHES.md`. La patch copre anche la ricorsione negli object
stream compressi. Non costituisce un sandbox generale di memoria/CPU. Le firme
PDF sono ricercate nella xref, anche senza Type se hanno ByteRange/Contents:
la validazione generale dell’intero grafo AcroForm rimane fuori dalla versione.
`extract` estrae byte e non implica verifica: usare `verify` separatamente.
