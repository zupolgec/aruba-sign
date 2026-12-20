# Aruba Sign CLI

Vuoi solo usare la CLI? Installala con `install.sh` (vedi README), non clonare il repository.

Prima di lavorare leggere `docs/README.md`, `docs/SPEC.md` e `docs/STATUS.md`.
La specifica distingue requisiti e capacità implementate: non presentare obiettivi
futuri come funzionalità disponibili.

- `cmd/aruba-sign`, `internal/app`: CLI Go corrente. `./aruba-sign` avvia il binario
  `bin/aruba-sign`, usando il profilo locale se presente.
- `aruba_probe.py`: prototipo storico, non il prodotto corrente.
- `skills/aruba-sign/`: skill per agenti, inclusa nel binario (`skill.go`) e installata
  con `aruba-sign skill` o `npx skills add`. Aggiornarla, insieme a README, docs e
  CHANGELOG, nella stessa modifica di ogni comando, flag o codice di uscita.
- Rilascio: sezione in `CHANGELOG.md`, poi `make release VERSION=X.Y.Z`; il tag avvia
  `.github/workflows/release.yml`, che costruisce, attesta e pubblica. Mai tag a mano.
- `research/`: snapshot del contratto SOAP ed evidenze tecniche.
- `test-output/`, `profiles.local.json`, `bin/`, `dist/`: locali, ignorati.
  La configurazione reale dei profili è globale in `~/.config/aruba-sign/profiles.json`,
  non nel repository.

Non modificare l'installazione utente `~/.arubasign/`.
Mai scrivere segreti in file, log, history o argv: usare 1Password, vault nativo,
input nascosto o FD privati. Non stampare risposte SOAP complete.
I test automatici usano PKI sintetiche e servizi simulati; nessuna firma personale
o richiesta TSA live implicita. Le prove reali richiedono documenti sintetici e
profilo esplicito, e non devono duplicare operazioni con esito remoto incerto.

Verifica: `make test check`; build: `make build`. Nel sandbox impostare GOCACHE su
una directory temporanea consentita. I test PDF/TSA usano un bridge HTTP loopback.

Repository pubblico github.com/zupolgec/aruba-sign, licenza MIT: `docs/` si committa
insieme al codice. Prima di ogni push verificare che non entrino dati personali
(profili, documenti firmati, ID 1Password, nomi di persone o clienti, certificati reali).
