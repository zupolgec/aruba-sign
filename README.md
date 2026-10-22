# aruba-sign

CLI Go per la firma remota Aruba (CAdES `.p7m` e PAdES), le marche temporali e la
verifica locale, senza Java né l'app Aruba Sign.

- [Guida](docs/README.md), [stato verificato e limiti](docs/STATUS.md),
  [specifica](docs/SPEC.md), [registro delle review](docs/REVIEW.md).
- Build e installazione: `make build install` (Go 1.27, binario in `~/.local/bin`).
- Test: `make test check`.

## Skill per agenti

La skill `aruba-sign` insegna a Claude Code e ad altri agenti a firmare, marcare e
verificare file con questa CLI:

```sh
npx skills add zupolgec/aruba-sign -g
```

Richiede `aruba-sign` nel PATH e un profilo configurato (vedi la guida).
