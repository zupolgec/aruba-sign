# aruba-sign

CLI per la firma remota Aruba (CAdES `.p7m` e PAdES), le marche temporali e la
verifica locale di firme, controfirme e marche, senza Java né l'app Aruba Sign.
I documenti restano sempre sul dispositivo: ad Aruba viene inviata soltanto
l'impronta SHA-256 da firmare (per CAdES, PAdES, cosign e controfirma).
Pensata per persone e agenti: `--json` su ogni comando, codici di uscita
documentati, nessuna richiesta interattiva con `--no-input`, segreti solo nel vault
(1Password o portachiavi del sistema).

Progetto indipendente, non affiliato ad Aruba S.p.A. né da essa supportato. Serve un
servizio di firma remota Aruba attivo: la firma la emette Aruba con il certificato del
titolare. Cosa è verificato e quali sono i limiti della verifica locale è in
[docs/STATUS.md](docs/STATUS.md).

## Installazione

macOS e Linux, in `~/.local/bin`:

```sh
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/zupolgec/aruba-sign/main/install.sh | sh
```

Windows (PowerShell), in `%LOCALAPPDATA%\aruba-sign\bin`:

```powershell
irm https://raw.githubusercontent.com/zupolgec/aruba-sign/main/install.ps1 | iex
```

L'installer controlla SHA-256 e attestazione di provenienza dell'archivio (costruito
da GitHub Actions in questo repository) e non installa nulla se un controllo fallisce.
Per l'attestazione serve [GitHub CLI](https://cli.github.com) (`gh`), senza login.
Si può anche scaricare lo script, leggerlo e poi eseguirlo. Opzioni:
`ARUBA_SIGN_VERSION=X.Y.Z` per una versione precisa, `ARUBA_SIGN_INSTALL_DIR` per
un'altra cartella.

Aggiornamento: `aruba-sign upgrade` (stessi controlli; `--check` per vedere soltanto
se c'è una versione nuova). Una volta al giorno, sul terminale, la CLI segnala su
stderr una versione nuova; il controllo contatta solo github.com e si disattiva con
`ARUBA_SIGN_NO_UPDATE_CHECK=1`. Gli archivi delle
[release](https://github.com/zupolgec/aruba-sign/releases) contengono anche i
completamenti per bash, zsh, fish e PowerShell.

Dai sorgenti: Go 1.27, `make build install` (la versione viene dal tag git).

## Primi passi

```sh
aruba-sign profile add personale --store 1password --account mio.1password.com --vault Firma --item "Aruba firma"
aruba-sign doctor
aruba-sign sign --format pades contratto.pdf
aruba-sign sign --format pades --certify 1 contratto.pdf
aruba-sign verify --policy integrity contratto.pdf
aruba-sign csc serve --profile personale   # bridge CSC API v2 (locale o Coolify + Sidetone OOB)
```

`aruba-sign` senza argomenti mostra profilo e comandi principali; `aruba-sign help
<comando>` l'aiuto con esempi.

## Skill per agenti

La skill `aruba-sign` insegna a Claude Code, Codex, Gemini e altri agenti a firmare,
marcare e verificare file con questa CLI. È inclusa nel binario, quindi corrisponde
sempre alla versione installata:

```sh
aruba-sign skill              # Claude Code (~/.claude/skills)
aruba-sign skill --all        # tutti gli agenti supportati
```

`aruba-sign upgrade` aggiorna anche le copie installate, se nessuno le ha modificate.
In alternativa: `npx skills add zupolgec/aruba-sign -g`.

## Documentazione

[Guida](docs/README.md), [stato verificato e limiti](docs/STATUS.md),
[specifica](docs/SPEC.md), [registro delle review](docs/REVIEW.md),
[changelog](CHANGELOG.md). Test: `make test check`.

## Licenza

[MIT](LICENSE). Licenze delle dipendenze in
[docs/dependency-licenses](docs/dependency-licenses); il font Lato è distribuito
con licenza SIL OFL.
