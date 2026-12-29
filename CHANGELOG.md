# Changelog

Formato [Keep a Changelog](https://keepachangelog.com/it/1.1.0/); versioni
[SemVer](https://semver.org/lang/it/). Il tag git `vX.Y.Z` è la fonte della versione.

## [Unreleased]

### Aggiunto
- Flusso asincrono **CSC API v2.0 OOB** compatibile con Darkline `v1.9.1+`:
  `POST /csc/v2/credentials/authorize` restituisce `HTTP 202 Accepted` con `{"handle"}`
  e `POST /csc/v2/credentials/authorizeCheck` gestisce il polling client fino al
  rilascio atomico monouso del SAD SCAL2 (`200 OK`, `403 access_denied`, `400 invalid_request`);
  discovery `credentials/authorizeCheck` in `/csc/v2/info` e
  `auth.mode: "implicit"` in `/csc/v2/credentials/info`.
- Integrazione **Sidetone** (`sidetone.page`) pura in Go (`--sidetone-mode approval|reply`,
  `--sidetone-token-env`/`--sidetone-token-fd`, `--sidetone-url`, `--sidetone-title`,
  `--sidetone-device`, `--approval-timeout`): supporta sia token webhook (`whk_...`) sia
  token agente (`hark_...`), modalità 1-tap approval + auto-OTP lato server oppure OTP
  Aruba in risposta push (senza seed sul server), polling + webhook callback opzionale
  (`--sidetone-webhook`, `POST /csc/v2/oob/sidetone/callback` con Bearer constant-time)
  e ritiro/cancellazione automatica delle notifiche scadute o annullate.
- Modalità container/reverse-proxy opt-in per self-hosting (es. Coolify/OpenShip/Traefik):
  `--allow-non-loopback`, `--public-url`, `--state-dir`, profili headless `--store env`
  e `--env-profile`, fallback env non-segreti `ARUBA_CSC_*`, endpoint `/healthz` non
  autenticato minimale, sottocomando `aruba-sign csc healthcheck` e `Dockerfile`
  multi-stage minimale `FROM scratch` (`CGO_ENABLED=0`, `USER 65532:65532`).
- Modalità multi-utente cifrata (`--vault-dir` / `ARUBA_CSC_VAULT_DIR`, AES-256-GCM
  su `/data/vault.json` con `ARUBA_CSC_VAULT_KEY`, pannello `/admin` protetto da
  `ARUBA_CSC_ADMIN_TOKEN`, link di registrazione monouso `/enroll/<token>` con cache
  del certificato pubblico X.509 + catena AIA, token Darkline isolati per singolo
  `credentialID`), approvazione **Passkey WebAuthn PRF** (`/oob/<tx>` + WebCrypto
  TOTP lato browser, compatibile anche con l'estensione Passkey 1Password) che cifra
  lato client **sia la password Aruba sia il seed `otpauth://totp/...`** (zero-knowledge
  a riposo), **area firmatario self-service (`GET /`)** con accesso esclusivo via
  Passkey Titolare WebAuthn verificata crittograficamente (`ES256`/`RS256`, `UV`
  obbligatorio) per generare/revocare i propri token Darkline, gestire Passkey e
  testare Sidetone, e **OAuth 2.0 Authorization Code + PKCE (`S256`)**
  (`/oauth2/authorize`, `oauth2code` + `refresh_token` a rotazione) con **Passkey a
  2 livelli**: *Titolare* (`signer`, firma + gestione) e *Accesso Darkline / Delegato*
  (`client`, sola chiave pubblica per login OAuth2, nessuna firma né accesso a `/`,
  revoca immediata dei token alla rimozione).

## [0.6.2] - 2026-12-29

### Modificato
- `aruba-sign csc serve`: HTTPS locale attivo di default (`--tls=true`; usare
  `--tls=false` per HTTP in chiaro) con generazione di una **CA effimera (`CA:TRUE`)**
  e un **certificato leaf separato (`CA:FALSE`, SAN `127.0.0.1` / `::1` / `localhost`)**
  compatibile con verifier rigorosi come `rustls-webpki` (Darkline 1.9+).
- Selezione automatica della porta quando `--listen` è omesso: prova `127.0.0.1:8080`,
  poi `127.0.0.1:8443`, infine una porta libera casuale.
- Output di avvio reso più esplicito (`server url`, `certificato CA` con indicazione di
  caricarlo come "CA certificate" nel client, `bearer / secret` e campo JSON `tls_ca_cert`).

## [0.6.1] - 2026-12-26

### Modificato
- Skill per gli agenti: le firme PAdES sono sempre visibili, salvo richiesta esplicita
  di non mostrarle. Il default della CLI non cambia: senza `--rect` la firma è invisibile.

## [0.6.0] - 2026-12-24

### Aggiunto
- `aruba-sign csc serve`: bridge locale **CSC API v2.0.0.0** (ETSI TS 119 432) su
  solo loopback (`127.0.0.1` / `::1`), autenticato con Bearer token effimero (o
  `--token-fd` / `--token-env`) e `POST /oauth2/token` (`client_credentials`),
  supporto `--tls` effimero (`--tls-cert-out`) o certificato/chiave PEM, cache
  certificati X.509 + catena AIA senza consumo OTP, SAD monouso SCAL2 legati a
  `credentialID` + `hashes[]` + `numSignatures`, multi-hash su sessione ARSS
  `SignHash`, modalità OTP `any|auto|explicit` e protezione finestra TOTP (`0004`).
- `scripts/e2e_csc_pyhanko.py` e suite end-to-end con client indipendente `pyHanko`
  `CSCSigner` + verifica incrociata con `pyHanko`, `aruba-sign verify` e `pdfsig`.

## [0.5.0] - 2026-12-23

### Modificato
- Firma e cofirma CAdES (`.p7m`, `sign` e `cosign --format cades`): la CLI Go non
  invia più il documento originale né la busta `.p7m` ai server Aruba. Calcola
  localmente l'impronta SHA-256, invoca `pkcs7signhash` (`excludeSigningTime=false`),
  valida gli attributi CAdES (`contentType`, `messageDigest`, `signingCertificateV2`,
  `signingTime`) e assembla la busta `.p7m` in DER canonico in locale (preservando
  marche, catene e revoche restituite dal servizio); `pkcs7signV2` e `addpkcs7sign`
  non vengono più usati dalla CLI. Verificato con PKI sintetiche e OpenSSL (la prova
  live dedicata su ARSS con `excludeSigningTime=false` è tracciata in `docs/STATUS.md`).
- Preflight CAdES su `cosign` (e `countersign` per collisioni certificato): rifiuta
  prima di acquisire OTP buste con attributi LTA/archive timestamp (codice 8),
  collisioni issuer/seriale o margine insufficiente sul budget di oggetti ASN.1
  (codice 5).
- Un errore di assemblaggio o verifica locale dopo l'emissione remota CAdES produce
  `outcome: unknown`, `error_kind: issued_not_saved` e uscita 4, conservando il CMS
  ricevuto con `--keep-unverified`. Qualunque errore `issued_not_saved` arresta il
  batch anche con `--continue-on-error` (i file restanti risultano `not_attempted`).
- `document_transfer: hash_only` è ora supportato e predefinito per i nuovi profili
  (i profili esistenti con `full` restano compatibili); `capabilities` e `doctor`
  riportano `hash_only` / `hash-only-sign`.

## [0.4.0] - 2026-12-23

### Aggiunto
- Supporto opzionale alle firme PAdES di certificazione (DocMDP) su
  `aruba-sign sign --format pades` tramite `--certify 1|2|3` (`1` nessuna modifica,
  `2` moduli e firme, `3` moduli, firme e commenti), con `/Reference` `/DocMDP`
  e `/Perms << /DocMDP ... >>` conformi a ISO 32000 e firma di approvazione come
  default. Rifiutato su formati diversi da `pades`, altri comandi e PDF già firmati.
- Campo opzionale `doc_mdp` nei report JSON (`sign`, `--dry-run`, `--manifest`,
  `verify`, `inspect`) e indicazione testuale della certificazione.

## [0.3.1] - 2026-12-20

### Corretto
- `install.sh` e `install.ps1` accettano http in chiaro solo se l'host è davvero
  locale (prima bastava che l'indirizzo cominciasse così), e rifiutano archivio,
  checksum e attestazione oltre gli stessi limiti di dimensione di `upgrade`.

## [0.3.0] - 2026-12-20

### Aggiunto
- Installazione con `install.sh` (macOS, Linux) e `install.ps1` (Windows): controllano
  SHA-256 e attestazione di provenienza dell'archivio prima di installare.
- `aruba-sign upgrade` (anche `--check`, `--json`, una versione precisa): stessi
  controlli, sostituzione atomica del binario, aggiornamento della skill installata.
- Avviso su stderr, una volta al giorno e solo sul terminale, quando c'è una versione
  nuova (`ARUBA_SIGN_NO_UPDATE_CHECK=1` lo disattiva).
- La skill per gli agenti è inclusa nel binario: `aruba-sign skill` la installa per
  Claude Code, Codex, Gemini o in una cartella a scelta; `skill update` aggiorna le
  copie non modificate a mano.
- Release costruite e attestate da GitHub Actions, con archivi per macOS, Linux e
  Windows (amd64 e arm64) che includono licenze (anche delle dipendenze) e
  completamenti della shell.
- Licenza MIT.

## [0.2.0] - 2026-12-19

### Aggiunto
- `aruba-sign` senza argomenti mostra versione, profilo predefinito e comandi principali;
  aiuto in italiano, con comandi raggruppati, esempi per ogni comando, valori ammessi
  delle opzioni e codici di uscita.
- `aruba-sign version` (anche `--json`: versione, commit, sistema, architettura).
- Colori sul terminale (`--color auto|always|never`, `--no-color`, `NO_COLOR`,
  `FORCE_COLOR`).
- `-` come file legge lo standard input in `verify`, `inspect`, `extract` e `--data`;
  `extract --output -` scrive sullo standard output.
- `--no-input` (o `ARUBA_SIGN_NO_INPUT`, `CI`) vieta ogni richiesta interattiva.
- Tabelle sul terminale e righe separate da tabulazioni nelle pipe per `profile list`,
  `appearance list`, `doctor`, `capabilities`; alias `ls` e `rm`.
- I comandi di configurazione confermano la modifica; con `--json` restituiscono
  l'oggetto modificato.
- Rilascio in un solo passo (`make release VERSION=X.Y.Z`) con archivi per macOS,
  Linux e Windows e `checksums.txt`.

### Modificato
- Con `--json` un errore prima del report va su stderr come un solo oggetto JSON con
  `kind`, `message`, `hint` ed `exit_code`; stdout resta vuoto. Il JSON è su una riga
  nelle pipe.
- Ogni errore dice come rimediare; le opzioni sbagliate elencano i valori ammessi.
- Ctrl-C e SIGTERM: fino a 5 secondi per chiudere in ordine, poi uscita 130 o 143; un
  secondo segnale esce subito. Un segreto digitato a metà viene scartato e l'eco del
  terminale torna attivo.
- Esito `unknown` con uscita 4 e avviso di non ripetere quando la risposta di Aruba o
  della TSA si perde, è illeggibile o è un 2xx diverso da 200, o quando il risultato è
  stato emesso ma non salvato.
- `sign`, `cosign`, `countersign` e `timestamp` rifiutano `-` (un file con quel nome si
  indica come `./-`), una cartella di destinazione non scrivibile e un descriptor
  privato non passato davvero al comando.
- `--tsa-url` richiede https senza utente o password; `profile list` nasconde la query
  dell'indirizzo TSA.

