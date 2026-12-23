# Integrazione in applicazioni (pianificazione)

Stato: idea in discussione, 5 novembre 2026. Dalla CLI sono implementati solo i
primi due punti di "Lavoro necessario nella CLI"; app companion e backend no.

## Obiettivo

Un'applicazione (es. Laravel) chiede una firma; il titolare approva dal telefono.
Le aziende non gestiscono OTP, seed o credenziali Aruba dei firmatari.

## Flusso con app companion iOS/Android

1. Il backend crea una richiesta di firma: documento, hash SHA-256, richiedente.
2. Push al telefono del titolare ("Amministrazione chiede la tua firma su ...").
3. L'app mostra il documento, l'utente conferma con Face ID / biometria.
4. L'app genera il TOTP dal seed locale e invia `{request_id, sha256, otp}`
   (più username/password se non stanno sul server), firmato con una chiave del
   dispositivo (P-256 in Secure Enclave / StrongBox) registrata all'enrollment.
5. Il backend verifica firma del dispositivo e hash, poi avvia subito la CLI:
   il codice vale una finestra di 30 secondi. Un solo batch per approvazione.

Custodia del seed:
- iOS: la Secure Enclave conserva solo chiavi P-256, non segreti HMAC. Il seed va
  in Keychain con `biometryCurrentSet` + `ThisDeviceOnly`, oppure cifrato con una
  chiave della Secure Enclave. In memoria solo per il calcolo del codice.
- Android: il seed si importa come chiave HMAC nel Keystore (StrongBox se presente)
  con autenticazione utente obbligatoria: il TOTP si calcola senza esporre il seed.

L'approvazione va legata all'hash del documento mostrato, non solo alla richiesta:
è la prova, in caso di contestazione, che il titolare ha visto e voluto quella firma.

### Coda di approvazioni

L'app accumula le richieste. L'OTP non si genera in anticipo: vale una finestra di
30 secondi e Aruba rifiuta un codice già usato (0004). L'OTP nasce al momento
dell'approvazione; approvarne più insieme produce un solo OTP e un solo batch
(una sessione, fino a 64 file). Approvazioni separate nella stessa finestra vanno
accodate dal backend alla finestra successiva.

### Documenti cifrati

L'azienda cifra il documento; la chiave arriva al titolare fuori banda (QR) e il
nostro server conserva solo il testo cifrato. Sia CAdES (`sign`/`cosign`) sia PAdES
inviano ad ARSS soltanto l'impronta SHA-256 (`pkcs7signhash`, modalità
`hash_only`): Aruba non riceve mai il documento in chiaro. Per assemblare localmente
la busta `.p7m` o la revisione PDF, il server ha comunque bisogno dei byte in chiaro
in memoria (decifrati con la chiave inviata dall'app insieme all'approvazione, poi
subito ricifrati); per non esporre il testo in chiaro nemmeno al server servirebbe
spostare l'assemblaggio della busta sul dispositivo del titolare.

## Variante: seed cifrato nel database

Accettabile solo se la decifratura avviene sul client. Realizzazione proposta:
passkey WebAuthn con estensione PRF; il browser ricava la chiave dopo la verifica
utente, decifra il seed, calcola l'OTP e invia solo quello. Il server conserva solo
il testo cifrato. Se invece la chiave arriva al server, a ogni firma il server ha il
seed in chiaro e può conservarlo: equivale a custodirlo.

Sicurezza: la crittografia regge, il punto debole è il codice. Il JavaScript che
decifra il seed lo serve il nostro server: se server o frontend sono compromessi
(anche con un XSS), alla prossima approvazione quel codice può inviare il seed
altrove. L'app nativa, firmata e distribuita dagli store, protegge meglio. Le passkey
sincronizzate portano la chiave su iCloud o Google; il supporto PRF dipende da
browser e sistema. Mitigazioni: CSP rigida, nessuno script di terzi, pagina di
approvazione minima e separata dal resto dell'app.

## Perché non custodire seed altrui sul server

Con il proprio seed il titolare decide lui. Per un servizio usato da più aziende:
- chi gestisce il server diventa in grado di firmare al posto dei titolari;
- l'uso del dispositivo di firma qualificata si presume riconducibile al titolare
  salvo prova contraria (CAD art. 21): una fuga di seed ricade su di lui;
- condizioni Aruba ([condizioni generali titolare](https://www.pec.it/documents/tc-files/it/111_condizioniservizicertificazionedigitaletitolar.pdf),
  lette il 5 novembre 2026):
  - art. 8.2: massima diligenza su chiave, PIN "nonché degli ulteriori codici ad
    egli trasmessi dal Fornitore"; la chiave privata "non può essere per alcuna
    ragione ceduta o data in uso a terzi";
  - art. 15.1: violare l'art. 8 consente ad Aruba di risolvere il contratto e
    revocare il certificato, trattenendo quanto pagato;
  - art. 7 (firma remota attivata dopo la revoca di una CNS): uso "esclusivamente
    tramite gli applicativi messi a disposizione" da Aruba. Vale per quel caso, ma
    indica l'orientamento;
  - art. 8.3: la firma automatica passa da "apposite interfacce applicative", con
    certificati dedicati.
  Un seed custodito dal titolare sul proprio telefono resta nel suo controllo;
  custodirlo sul server per conto di altri è il caso più esposto.

## Mercato (ricerca del 5 novembre 2026)

- Aruba: firma automatica e massiva su HSM tramite ARSS (SOAP/REST), su
  piattaforma condivisa o dedicata. Nessun listino pubblico, solo su preventivo.
  Un rivenditore indica 50 € + IVA l'anno per la firma automatica a proprio nome,
  ma limitata alle fatture elettroniche.
- Namirial: sigillo elettronico qualificato per aziende, automatico, da 399 € + IVA
  l'anno (1.999 € per 6 anni).
- Openapi.com (CA Namirial): firma qualificata via API. Variante OTP: 29 € di
  attivazione del certificato per firmatario (3 anni, video riconoscimento
  incluso), poi 0,025 € a firma, fino a circa 0,0065 € in abbonamento. Il server
  invia username e password del titolare, il titolare fornisce l'OTP dall'app
  Namirial: è lo stesso modello dell'app companion, venduto come servizio.
  Esiste anche una variante automatica, senza prezzo pubblico.
- InfoCert, Intesi Group: nessun prezzo pubblico per firma automatica o API.

## Lavoro necessario nella CLI

- Fatto in 0.1.1-dev: `--credentials-fd` anche su `sign`/`cosign`/`countersign`:
  username e password per singola invocazione, senza profilo con segreti salvati
  sul server. Usabile insieme a `--otp-fd` (es. descriptor 3 e 4).
- Fatto in 0.1.1-dev: profilo "server" senza store (`--store none`, endpoint,
  dominio, certificato), credenziali solo da descriptor.
- Prova della build Linux sul server di destinazione.

## Punti aperti

- Enrollment del seed: [ArubaOTP-seed-extractor](https://github.com/andry08/ArubaOTP-seed-extractor)
  (MIT) esegue al posto dell'app Aruba lo scambio fra il numero sotto il QR di
  associazione e il seed (HMAC-SHA256, codici non a 6 cifre). Va fatto durante una
  nuova associazione, senza scansionare il QR con l'app Aruba. Da studiare per
  portare lo scambio nell'app companion o in `import-otp`.
- Firma automatica aziendale (senza titolare): utenza Aruba dedicata, da chiedere.
