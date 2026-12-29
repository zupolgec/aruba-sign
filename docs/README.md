# Aruba Sign CLI

CLI Go per firma remota Aruba, marche temporali e verifica locale. Non richiede
Java, Python, OpenSSL o l'app Aruba Sign a runtime. 1Password CLI (`op`) serve solo
per i profili 1Password. Versione iniziale **0.1.1-dev**, con prove reali su documenti
sintetici: [stato e limiti](STATUS.md), [specifica di riferimento](SPEC.md).

## Avvio

Il binario macOS Apple Silicon è in `bin/aruba-sign`; `./aruba-sign` lo avvia da
qualsiasi directory. La configurazione dei profili è in
`~/.config/aruba-sign/profiles.json` (`$XDG_CONFIG_HOME/aruba-sign/` se impostata;
su Windows la cartella di configurazione dell'utente). Contiene solo riferimenti ai
segreti, mai i segreti. `./aruba-sign` usa invece `profiles.local.json` nella cartella
del progetto, se presente: utile per provare una configurazione separata.

```sh
./aruba-sign --help
./aruba-sign profile list
./aruba-sign doctor --profile personale
./aruba-sign sign --format cades --timestamp required documento.pdf altro.xml
./aruba-sign sign --format pades --timestamp required documento.pdf altro.pdf
```

Per compilare: Go 1.27, `make build` (la versione viene dal tag git). Per verificare:
`make test check`. Per rilasciare: aggiungere la sezione in `CHANGELOG.md`, poi
`make release VERSION=X.Y.Z` (test, archivi `aruba-sign_<os>_<arch>`, `checksums.txt`,
tag e release GitHub in un solo passo).
`make -j4 release` genera quattro build e `dist/SHA256SUMS`.
[Inventario e licenze delle dipendenze](DEPENDENCIES.json).
Le build autonome Linux/Windows/macOS sono in `dist/`; non includono profili,
credenziali o documenti personali. L'integrazione con il vault nativo è stata
controllata sul codice e nei test simulati, non provata su ogni piattaforma.

## Profili e credenziali

```sh
./aruba-sign profile add personale --store 1password \
  --account ACCOUNT --vault VAULT --item ITEM_ID
./aruba-sign profile add ufficio --store keychain
./aruba-sign profile import-otp ufficio
./aruba-sign doctor --profile ufficio
```

`keychain` richiede username/password con input nascosto e conserva i segreti nel
vault del sistema. Su macOS questo backend non garantisce un prompt a ogni lettura:
un processo dello stesso utente può accedere agli elementi tramite `security`. Per
autorizzazione desktop interattiva usare il profilo 1Password. `import-otp` richiede un URI `otpauth://totp/...` con input
nascosto e lo conserva nel vault nativo; non registra un nuovo dispositivo Aruba.
Sono supportati SHA-1/256/512, 6/8 cifre e periodo esplicito. Se il campo OTP
1Password ha un periodo diverso da 30 secondi, configurare `--otp-period`.

Il setup accetta anche `--credentials-fd` e `--secret-fd` (descriptor >=3) per
integrazioni con input privato. La firma accetta `--manual-otp` oppure `--otp-fd`. Quest’ultimo contiene un solo
codice ed è consumato una sola volta: non è ammesso un batch `--session per-file`
con quel descriptor. Per OTP distinti usare input manuale o il generatore del vault.
Non inserire password, seed o OTP nei comandi o nella chat. Con 1Password, `op`
genera il codice: il seed non viene esportato. Sblocco e autorizzazione desktop
restano necessari secondo la policy 1Password; il processo ha timeout finiti.

Per un server che firma per conto dei titolari (es. un'applicazione Laravel) si
crea un profilo senza segreti, con solo endpoint, dominio e certificato:
`profile add server --store none --certificate ID`. Username e password arrivano a
ogni invocazione su `--credentials-fd`, come JSON `{"username": ..., "password": ...}`,
e l'OTP su `--otp-fd` (o `--manual-otp`):

```sh
./aruba-sign sign --profile server --credentials-fd 3 --otp-fd 4 --json a.pdf b.pdf \
  3<credenziali.pipe 4<otp.pipe
```

Vale per `sign`, `cosign` e `countersign`. Con `--credentials-fd` i segreti salvati
nel profilo non vengono letti (né 1Password né vault nativo) e l'OTP non viene
generato: senza `--otp-fd` o `--manual-otp` il comando esce con codice 2 prima di
contattare Aruba. Il descriptor è letto una sola volta e vale per tutto il batch. Il
JSON non può contenere `otp_uri`: il seed non deve arrivare al server. Un profilo
`--store none` senza `--tsa-url` non firma senza `--credentials-fd`. Il lock e il
registro dell'ultimo OTP sono per username, così titolari diversi sullo stesso
profilo non si bloccano a vicenda. `--dry-run` non legge i descriptor ma controlla
le combinazioni di opzioni.

Usare `--config PATH` per una configurazione distinta e `--profile NOME` per
scegliere l'identità. `--certificate ID_O_SHA256` nel setup fissa il certificato;
se la risposta contiene certificati diversi serve una selezione esplicita.

## Firma visibile nel PDF

```sh
./aruba-sign sign --format pades --page 4 --rect 225,448,405,503 documento.pdf
./aruba-sign sign --format pades --page 4 --rect 225,448,405,503 --appearance semplice documento.pdf
```

Senza `--rect` la firma PAdES è invisibile. `--rect x1,y1,x2,y2` indica il
riquadro in punti PDF (1 punto = 1/72 di pollice; A4 = 595×842), con origine
nell'angolo in basso a sinistra della pagina. `--page` vale 1 se omesso. Vale per
`sign` e `cosign`. Pagina, riquadro (almeno 60×20 punti, dentro l'area visibile
della pagina), aspetto, testo e immagine sono controllati prima di chiedere
credenziali, anche nel dry-run. Sulle pagine ruotate il riquadro si indica sulla
pagina non ruotata e la firma appare dritta a chi legge. L'immagine viene ridotta
alla risoluzione utile per il riquadro.

Il PDF firmato è scritto dalla CLI: ad Aruba arriva solo l'impronta SHA-256 da
firmare, e tornano la firma e la marca temporale dell'account. Il documento
originale resta intatto byte per byte, metadati compresi. Subito dopo la firma
la CLI aggiunge i dati per la verifica a lungo termine (catene dei certificati e
stato di revoca del firmatario e della marca, PAdES-LT): così il file si verifica
anche fra anni, senza collegarsi alla CA. Se questi dati non sono raggiungibili il
PDF esce comunque, firmato e marcato, con un avviso in `warnings`.

Il riquadro riprende l'impostazione dell'app Aruba Sign: eventuale immagine a sinistra,
a destra tre righe con nome del titolare (maiuscole e minuscole), data e ora locali
e fuso orario (`GMT+02:00`), in Lato incorporato e adattato al riquadro. Il
carattere e l'immagine (senza trasparenza) sono compatibili con PDF/A, e i nomi con
lettere di altri alfabeti latini, greco o cirillico vengono resi correttamente. `--text` sostituisce
solo la riga del nome. `--image` usa un'immagine qualsiasi (PNG o JPEG, massimo 1 MB).

### Aspetti con nome

```sh
./aruba-sign appearance add logo --image /percorso/logo.png
./aruba-sign appearance add semplice
./aruba-sign appearance list
./aruba-sign profile set-appearances personale --allow logo,semplice --default logo
```

Ogni profilo può limitare gli aspetti utilizzabili (`--allow`, vuoto = tutti) e
sceglierne uno predefinito, usato quando si indica solo `--rect`. Con un elenco
non sono ammessi `--image` liberi; senza predefinito serve `--appearance`.
`set-appearances` modifica solo le opzioni indicate.

### Firma di certificazione PAdES (DocMDP)

Di default `sign --format pades` appone una firma di approvazione (senza DocMDP).
Con `--certify 1|2|3` appone invece una firma di certificazione conforme a
ISO 32000 (`/Reference` `/DocMDP` con `/Data` al catalogo e `/Perms << /DocMDP ... >>`):

```sh
./aruba-sign sign --format pades --certify 1 documento.pdf   # nessuna modifica ammessa
./aruba-sign sign --format pades --certify 2 documento.pdf   # compilazione moduli e firme
./aruba-sign sign --format pades --certify 3 documento.pdf   # moduli, firme e commenti
```

`--certify` è ammesso solo con `sign --format pades` e solo come prima firma del
documento (i PDF già firmati o marcati vengono rifiutati prima delle credenziali,
anche in `--dry-run`). È combinabile con firma visibile (`--rect`, `--page`,
`--placements`) e dati DSS. Dry-run, report, manifest, `verify` e `inspect`
riportano `doc_mdp`.

Limiti noti: questa CLI rifiuta di modificare PDF già certificati (`cosign --format pades`
e `timestamp --format pades` escono con codice 8 anche per P=2/P=3, perché la validazione
generale DocMDP/FieldMDP non è implementata). Quando sono raggiungibili i dati di revoca,
la CLI aggiunge una revisione DSS (PAdES-LT) anche dopo una certificazione P=1, come
ammesso da ISO 32000-2 §12.8.2.2.2 e accettato da `aruba-sign verify`; validatori
strettamente limitati a ISO 32000-1 possono segnalarla come modifica successiva.

### Posizione diversa per ogni file

Per firmare più PDF con una sola chiamata (una sessione, un OTP), ciascuno nella
propria pagina e nel proprio riquadro:

```sh
./aruba-sign sign --format pades --appearance logo --placements piano.json --dry-run a.pdf b/c.pdf
./aruba-sign sign --format pades --appearance logo --placements piano.json --manifest esito.json a.pdf b/c.pdf
```

`piano.json` associa a ogni PDF pagina e riquadro, con le stesse regole di `--page`
e `--rect`:

```json
{
  "a.pdf":   {"page": 2, "rect": [316, 158, 486, 206]},
  "b/c.pdf": {"page": 1, "rect": [190, 230, 350, 275], "nota": "accanto alla firma autografa"}
}
```

I percorsi relativi partono dalla cartella del file JSON; altre chiavi (note) sono
ignorate. Si firmano solo i file indicati sulla riga di comando: ognuno deve avere
una posizione, le voci in più non sono usate. Non si combina con `--page`/`--rect`;
`--appearance`, `--image` e `--text` valgono per tutti i file. Dry-run, report e
manifest riportano `placement` (pagina e riquadro) per ogni file.

L'ora nel riquadro e il `signingTime` vengono dall'orologio del Mac, come nell'app.
Prima di generare l'OTP l'orologio è confrontato con il server Aruba: oltre un
minuto di scarto il report riporta l'avviso `clock_skew` (`doctor` mostra sempre
`clock_skew_seconds`). `--appearance`
ne sceglie un altro fra quelli consentiti. La configurazione salva il percorso
dell'immagine, non l'immagine: se il file si sposta, l'aspetto va aggiornato.

## Firma aggiuntiva, controfirma, verifica

```sh
./aruba-sign cosign --format cades firmato.p7m
./aruba-sign cosign --format pades firmato.pdf
./aruba-sign inspect firmato.p7m --json
./aruba-sign countersign --signature ID firmato.p7m
./aruba-sign countersign --all-signatures --timestamp required --tsa marche firmato.p7m

./aruba-sign verify --policy integrity --offline firmato.p7m firmato.pdf
./aruba-sign verify --policy trusted --trust-roots ca.pem firmato.p7m --json
./aruba-sign extract --output originale.bin firmato.p7m
```

La busta `.p7m` di `sign` e `cosign` CAdES è assemblata in locale: ad Aruba arriva
solo l'impronta SHA-256 del documento originale (`pkcs7signhash`), mai il file
completo. `cosign` controlla la busta in preflight prima di acquisire OTP (rifiutando
buste con attributi LTA/archive timestamp con codice 8, e buste con collisioni
issuer/seriale o vicine al limite ASN.1 con codice 5; il controllo sulle collisioni
del certificato vale anche per `countersign`). La controfirma CAdES firma il valore della firma selezionata (`signhash`).
Non crea un p7m annidato. Per una seconda firma PDF usare `cosign`. `inspect` mostra ID stabili,
anche delle controfirme; `--all-signatures` seleziona solo il primo livello.

`integrity` verifica digest, firme e legami delle marche; non dichiara fiducia nel
certificato. `trusted` è il default di `verify`, richiede `--trust-roots ca.pem`
e aggiunge catena e revoca. Non eredita le CA TLS del sistema. I certificati con
EKU limitato a TLS, codice o email non sono credenziali documentali accettate.
Un'evidenza mancante produce `indeterminate`, non un successo. `--offline`
impedisce i download. Qualificazione UE/QES, validazione storica completa e livelli
LT/LTA non sono implementati. Nei PDF con più firme ogni firma è verificata sulla
sua revisione, e le revisioni successive possono aggiungere solo altre firme valide
e dati di verifica: ogni altra modifica rende la firma precedente non valida
(`later_revisions`). Il report testuale elenca i controlli non superati e gli avvisi
di ogni firma, ad esempio forme RSA non conformi accettate per compatibilità.

## Marche autonome

Serve un profilo TSA RFC 3161 distinto. Le credenziali della firma Aruba non sono
necessariamente valide per un account marche.

```sh
./aruba-sign profile add marche --store keychain --tsa-url https://TSA/endpoint
# Solo per TSA pubblica senza credenziali:
./aruba-sign profile add tsa-pubblica --store none --tsa-url https://TSA/endpoint

./aruba-sign timestamp --tsa marche --format tsr documento.pdf firmato.p7m
./aruba-sign verify --policy integrity --data documento.pdf documento.pdf.tsr
./aruba-sign timestamp --tsa marche --format tsd file.bin
./aruba-sign timestamp --tsa marche --format cades --signature ID firmato.p7m
./aruba-sign timestamp --tsa marche --format pades documento.pdf
```

TSR marca l'intero file, anche non firmato: conservare l'originale per verificarlo.
TSD include il documento. Il timestamp CAdES protegge la signature value selezionata,
anche una controfirma; DocTimeStamp aggiunge una revisione PDF, senza firma personale.
Una firma già marcata non viene rimarcata: il rinnovo LTA è fuori ambito.
Tutte le operazioni di firma e marcatura (CAdES, PAdES, cosign, controfirma e TSA)
inviano ai server remoti soltanto l'impronta SHA-256: il documento originale non
lascia mai il dispositivo. I profili dichiarano `document_transfer: hash_only` (i
profili esistenti con `full` restano compatibili).

## Affidabilità e automazione

```sh
./aruba-sign sign --dry-run --format cades a.pdf b.xml --json
./aruba-sign sign --timestamp required --manifest risultato.json a.pdf b.xml
```

Originali invariati, output mai sovrascritti, controllo locale prima della
pubblicazione atomica. Limiti locali: 64 file, 20 MB per file, 64 MB complessivi.
Batch sequenziale con una sessione; `--session per-file` per codici distinti.
Aruba rifiuta un OTP già usato (codice 0004), anche se a usarlo è stato un comando
precedente: la CLI ricorda per ogni profilo quando ha generato l'ultimo OTP (solo
l'ora, mai il codice) e, se la finestra è la stessa, attende la successiva e lo
segnala su stderr (non con `--json`). Con `--manual-otp` attende prima di chiedere il codice; un codice
passato con `--otp-fd` non è controllabile. Per più file conviene comunque un unico
batch: un solo OTP per tutti.
Nessun retry automatico delle firme; un timeout può avere esito remoto sconosciuto.
`--continue-on-error` prosegue sugli altri file, tranne su `issued_not_saved` (dove il
batch si arresta comunque per non emettere ulteriori firme inutilizzabili). I file mai
inviati hanno esito `not_attempted`. Il manifest registra hash ed esiti,
non segreti; non riprende automaticamente un batch. Se il manifest diventa non scrivibile dopo
l’emissione, stdout conserva i risultati e l’uscita è 7: non ripetere le firme. Un file
con risposta Aruba persa dopo l'invio ha esito `unknown` e porta l'uscita a 4, che
prevale sul 7 del batch parziale o del manifest.
Una firma emessa non è annullabile.

La modalità marca `auto` riporta quanto inserisce il provider; `required` esige
una marca integra sulla nuova firma. `off` è rifiutato: Aruba può inserire marche
anche con `requiredmark=false`. `--keep-unverified` conserva esplicitamente un
risultato fallito con suffisso `.unverified`, mantenendo l'errore.

Exit code: 0 successo; 1 errore imprevisto; 2 uso/input/config; 3 autenticazione;
4 trasporto/esito remoto incerto; 5 verifica invalida; 6 indeterminata; 7 batch
parziale; 8 non supportato; 130 Ctrl-C; 143 SIGTERM.
Con `--json` gli errori prima di un report vanno su stderr come un solo oggetto JSON
e stdout resta vuoto; i report di verifica e batch restano su stdout con stderr vuoto.
`-` legge un file da stdin in `verify`, `inspect`, `extract`; `--no-input` (o
`ARUBA_SIGN_NO_INPUT`, `CI`) vieta ogni richiesta interattiva; colori con
`--color auto|always|never`, `NO_COLOR`, `FORCE_COLOR`.
JSON versione 1: un risultato per file, con verifiche e stati dei singoli controlli;
indentato sul terminale, su una riga nelle pipe. Senza `--json`, `profile list`,
`appearance list`, `doctor` e `capabilities` mostrano una tabella sul terminale e righe
separate da tabulazioni nelle pipe; i comandi di configurazione confermano la modifica
(con `--json` restituiscono l'oggetto modificato). `aruba-sign` senza argomenti mostra
versione, profilo predefinito e comandi principali; `aruba-sign version --json` dà
versione, commit e piattaforma.

Le controfirme prodotte da 0.1.0-dev avevano un errore di ordine DER e non vanno
consegnate a terzi; non vengono corrette o rifirmate automaticamente. La nuova
versione le rifiuta. [Correzioni della review](REVIEW.md).

Il prototipo `aruba_probe.py` resta un riferimento storico locale; richiede il
riferimento non segreto `ARUBA_OP_ITEM` e non è il comando
corrente. Il contratto SOAP osservato è in `research/endpoint-2.xml`.

## Uso da Claude e altri agenti

La skill in `skills/aruba-sign/SKILL.md` permette di chiedere a un agente "firma
questo file". Si installa con `npx skills add zupolgec/aruba-sign -g` e usa
`aruba-sign` dal PATH (`make build install`) con la configurazione predefinita.
Prevede prima un dry-run nello stesso formato, poi la firma dei soli file indicati
dall'utente, senza segreti nei comandi e senza alcun nuovo tentativo automatico
dopo una firma reale non riuscita. Va aggiornata se cambiano comandi o codici di uscita.

## Bridge CSC API v2 (locale e self-hosted su Coolify)

`aruba-sign csc serve` espone un server conforme a **Cloud Signature Consortium
(CSC) API v2.0.0.0** (ETSI TS 119 432), appoggiato a `SOAPClient.SignHash` di
Aruba ARSS: al servizio remoto arriva solo l'impronta SHA-256 da firmare.

Di default ascolta **solo su loopback** (`127.0.0.1` o `::1`) con **HTTPS attivo**
(`--tls=true`, CA effimera + leaf separato compatibile con `rustls-webpki` /
Darkline 1.9+).

```sh
# Avvio su loopback con HTTPS effimero e Bearer token generato automaticamente
aruba-sign csc serve --profile personale

# Esporta la CA effimera in un percorso fisso per configurarla nel client
aruba-sign csc serve --profile personale --tls-cert-out /tmp/csc-ca.pem --listen 127.0.0.1:8443

# Token fornito da descriptor privato >= 3 (mai in argv, mai stampato)
aruba-sign csc serve --token-fd 3 3< token.txt
```

Endpoint esposti:
- `GET /healthz` — healthcheck minimale non autenticato (`200 OK`, `ok`), senza dati interni.
- `POST /csc/v2/info` — discovery (`specs: "2.0.0.0"`, `authType`, `oauth2`, `methods`, `signAlgorithms`; include `credentials/authorizeCheck` quando l'approvazione OOB è attiva).
- `POST /oauth2/token` — OAuth 2.0 `grant_type=client_credentials` (Basic auth o form) per ottenere un Bearer token temporaneo.
- `POST /csc/v2/credentials/list` — profili di firma configurati come `credentialID` (esclude i profili `--store none`).
- `POST /csc/v2/credentials/info` — certificato X.509 e catena AIA dalla cache in memoria (`--cert-cache-ttl`, default `1h`) **senza consumare OTP**; `SCAL: "2"`, `key.algo`, `key.len`, `auth` (con `auth.mode: "implicit"` senza campi client quando l'approvazione OOB è attiva).
- `POST /csc/v2/credentials/authorize` — emette un **SAD** monouso SCAL2 con scadenza breve (`--sad-ttl`, default `60s`) legato esattamente a `credentialID` + `hashes[]` + `numSignatures`; quando l'approvazione OOB è attiva risponde **`HTTP 202 Accepted`** con `{"handle": "..."}`.
- `POST /csc/v2/credentials/authorizeCheck` — polling client CSC v2.0 (compatibile con Darkline `v1.9.1+`) sull'`handle` pendente (`HTTP 202` finché in attesa, `HTTP 200` con `{"SAD", "expiresIn"}` al consumo atomico monouso dopo l'approvazione, `403 access_denied` se rifiutato o OTP errato, `400 invalid_request` se scaduto o già usato).
- `POST /csc/v2/signatures/signHash` — verifica e consuma atomicamente il SAD, protegge la finestra TOTP (errore Aruba `0004`), apre una sessione ARSS, firma gli hash con `SignHash`, verifica localmente ogni firma contro la chiave pubblica e restituisce le firme base64. Nessun retry automatico dopo l'invio.

### Approvazione push OOB con Sidetone (`sidetone.page`)

`csc serve` integra un client HTTP puro in Go per **Sidetone** (nessuna dipendenza
dal binario esterno `sidetone`, compatibile con container `FROM scratch`). Supporta
sia token servizio webhook (`whk_...`) sia token agente (`hark_...`), passati
esclusivamente tramite `--sidetone-token-env` o `--sidetone-token-fd`:

- **Modalità 1 — Approval 1-tap (`--sidetone-mode approval`):** la notifica su iPhone
  mostra profilo, numero di impronte, fingerprint SHA-256 abbreviati ed eventuale
  `description`; l'utente tocca Approva/Rifiuta e il server genera l'auto-OTP **solo
  dopo l'approvazione esplicita**.
- **Modalità 2 — OTP in risposta (`--sidetone-mode reply`):** l'utente risponde alla
  notifica Sidetone inserendo il codice OTP Aruba (6 o 8 cifre); **nessun seed TOTP
  è richiesto sul server**.
- **Polling e Webhook:** il polling sull'`eventId` Sidetone funziona ovunque (anche in
  locale sul Mac senza porte esposte). Su deploy HTTPS pubblici con token `whk_...`,
  `--sidetone-webhook` registra anche `POST <public-url>/csc/v2/oob/sidetone/callback`
  protetto da `Authorization: Bearer <secret>` confrontato in constant-time
  (segreto generato automaticamente in memoria oppure via
  `--sidetone-callback-secret-env` / `--sidetone-callback-secret-fd`). Su scadenza,
  errore o spegnimento del server le notifiche pendenti vengono annullate/ritirate.

### Deploy self-hosted su Coolify (`Dockerfile` `FROM scratch`)

Il repository include un `Dockerfile` multi-stage minimale (`golang:1.27-alpine` →
**`FROM scratch`**, binario statico `CGO_ENABLED=0`, soli `ca-certificates.crt`,
utente non-root `65532:65532`, ~12 MB finali, `HEALTHCHECK` nativo tramite
`aruba-sign csc healthcheck`).

Senza `--allow-non-loopback`, il server rifiuta sempre qualsiasi bind non-loopback.
Dietro un reverse proxy TLS (Coolify/Traefik) si abilita in modo esplicito:

- `--allow-non-loopback --listen 0.0.0.0:8080 --tls=false --public-url https://sign.example.com`
  (richiede sempre `--token-env` o `--token-fd` e `--public-url https://...`).
- Credenziali headless senza Keychain né `profiles.json` nell'immagine: usare
  `--env-profile personale` (che legge `ARUBA_USERNAME`, `ARUBA_PASSWORD` e
  l'opzionale `ARUBA_OTP_URI` dalle variabili d'ambiente del container) oppure
  montare un `profiles.json` con `--store env` (`username_env`, `password_env`,
  `otp_uri_env`, solo nomi di variabili). Impostare `--state-dir /tmp` per i file
  di lock e finestra OTP.

Esempio di deploy su Coolify o OpenShip (Dockerfile build `FROM scratch`, porta
esposta `8080`, healthcheck HTTP `/healthz`, dominio HTTPS `https://sign.example.com`).
Il `CMD` del `Dockerfile` non richiede shell né override del comando: legge le
opzioni non segrete dalle variabili `ARUBA_CSC_*` e i segreti dalle variabili
indicate (`ARUBA_CSC_TOKEN`, `ARUBA_USERNAME`, `ARUBA_PASSWORD`, opzionale
`ARUBA_OTP_URI`, `SIDETONE_TOKEN`):

```env
# Modalità single-user via env (senza volume persistente)
ARUBA_CSC_PUBLIC_URL=https://sign.example.com
ARUBA_CSC_ENV_PROFILE=personale
ARUBA_CSC_SIDETONE_MODE=reply
ARUBA_CSC_SIDETONE_WEBHOOK=true
# Segreti: ARUBA_CSC_TOKEN, ARUBA_USERNAME, ARUBA_PASSWORD, SIDETONE_TOKEN (whk_...)
```

### Modalità multi-utente + Passkey WebAuthn PRF (zero seed TOTP sul server)

Per gestire più firmatari (ognuno con proprio username/password Aruba, proprio
token Darkline isolato, eventuale token Sidetone dedicato e una o più **Passkey
Face ID**) senza mai conservare il seed TOTP in chiaro sul server:

1. Montare un volume persistente su `/data` e impostare:
   - `ARUBA_CSC_PUBLIC_URL=https://sign.example.com`
   - `ARUBA_CSC_VAULT_DIR=/data`
   - `ARUBA_CSC_VAULT_KEY` *(Secret)* — chiave master AES-256-GCM per cifrare `/data/vault.json` a riposo
   - `ARUBA_CSC_ADMIN_TOKEN` *(Secret)* — Bearer token per `/admin`
   - `ARUBA_CSC_SIDETONE_MODE=reply`, `ARUBA_CSC_SIDETONE_WEBHOOK=true`, `SIDETONE_TOKEN` *(Secret, `whk_...`)*
2. Aprire `https://sign.example.com/admin`, autenticarsi con `ARUBA_CSC_ADMIN_TOKEN`
   e generare un link invito monouso (`https://sign.example.com/enroll/<token>`, valido 15 min).
3. Il firmatario apre il link su iPhone/Mac Safari, inserisce credenziali Aruba e
   l'URI `otpauth://totp/...`: il browser registra una **Passkey con estensione
   WebAuthn PRF** e cifra **sia la password Aruba sia il seed TOTP** in locale con
   AES-256-GCM. Il server verifica una tantum `listCert` per salvare il solo
   **certificato pubblico X.509 + catena AIA**, poi scarta la password e non salva
   mai né la password né il seed sul disco (zero-knowledge a riposo).
4. A ogni firma da Darkline (`HTTP 202` + `authorizeCheck`), la notifica Sidetone
   porta il link `https://sign.example.com/oob/<tx>`: un tocco apre Safari,
   Face ID / 1Password Passkey deriva la chiave PRF, decifra in memoria password e
   seed, calcola l'OTP TOTP via WebCrypto (`HMAC-SHA256`) e invia al server
   credenziali effimere usate solo in RAM per quella singola firma (e azzerate
   subito dopo `signHash`).
5. **Area firmatario self-service (`https://sign.example.com/`):** ogni firmatario
   registrato può accedere esclusivamente con la propria **Passkey Titolare** (verifica
   crittografica WebAuthn ES256/RS256 lato server con challenge monouso e `UV`
   obbligatorio) per vedere lo stato del certificato, generare o revocare i propri
   **Bearer Token Darkline**, gestire le Passkey su due livelli e configurare/testare
   le notifiche Sidetone.
6. **Login Browser OAuth 2.0 PKCE (`oauth2code`) e Passkey a 2 livelli:** in Darkline
   è possibile scegliere **Sign-in method: Browser** (Client ID `aruba-sign`,
   Client secret vuoto) senza incollare Bearer Token. Il flusso
   `/oauth2/authorize` (PKCE `S256`, callback solo loopback RFC 8252) e
   `/oauth2/token` (`authorization_code` + `refresh_token` a rotazione) accetta sia
   **Passkey Titolare** (`role: "signer"`, WebAuthn PRF zero-knowledge) sia
   **Passkey Accesso / Delegato** (`role: "client"`, sola chiave pubblica SPKI,
   zero password e zero seed TOTP): le Passkey delegate possono solo autenticarsi su
   Darkline e avviare richieste di firma, **non** possono approvare firme su
   `/oob/<tx>` né accedere a `/`. Rimuovendo la Passkey da `/`, tutti i token
   OAuth2 e refresh token associati vengono revocati immediatamente.

In alternativa è sempre possibile passare gli stessi parametri come flag espliciti
(`--public-url`, `--vault-dir`, `--vault-key-env`, `--admin-token-env`,
`--env-profile`, `--sidetone-mode`, `--sidetone-token-env`, `--sidetone-webhook`).

Su **Darkline** (Mac, desktop o iOS, `v1.9.1+`), configurare il provider CSC con URL
`https://sign.example.com`, autenticazione Bearer (`ARUBA_CSC_TOKEN`) oppure OAuth2
`client_credentials` (`client_id`: `aruba-sign`, `client_secret`: `ARUBA_CSC_TOKEN`)
e credenziale `personale`: alla firma Darkline riceve `HTTP 202`, attende il tocco
su Sidetone tramite `credentials/authorizeCheck` e conclude la firma PAdES.

### Prova con un client CSC indipendente (`pyHanko`)

Il repository include `scripts/e2e_csc_pyhanko.py` (eseguibile con `uv run`,
dipendenze inline), usato anche dalla suite automatica su mock ARSS. Per una prova
live su un PDF sintetico con un profilo reale (nessun segreto in argv):

```sh
# Terminale 1: avvia il bridge locale
aruba-sign csc serve --profile personale --tls --tls-cert-out /tmp/csc-tls.pem --listen 127.0.0.1:8443

# Terminale 2: esporta il token mostrato dal terminale 1 e firma con pyHanko CSCSigner
export ARUBA_CSC_TOKEN='...'
uv run scripts/e2e_csc_pyhanko.py \
  --url https://127.0.0.1:8443 --tls-ca /tmp/csc-tls.pem --use-oauth2 \
  --credential personale --input sintetico.pdf --output sintetico.csc.pdf
aruba-sign verify --policy integrity sintetico.csc.pdf
pdfsig sintetico.csc.pdf
```

## Integrazione in applicazioni

Progetto: [app companion e integrazione web](INTEGRATION.md). Della CLI sono già
disponibili `--credentials-fd` sulle firme, il profilo server senza segreti e il
bridge locale `aruba-sign csc serve`.
