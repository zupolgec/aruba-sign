package app

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"
)

// unknownOutcomeWarning tells which service may have acted: the TSA errors
// are no_response, Aruba's are the others.
func unknownOutcomeWarning(e error) string {
	if errorKind(e) == "issued_not_saved" {
		return "il servizio ha già emesso il risultato, che non è stato pubblicato; non ripetere questo file prima di aver controllato"
	}
	if errorKind(e) == "no_response" {
		return "esito remoto sconosciuto: la TSA potrebbe aver emesso la marca; non ripetere questo file prima di aver controllato"
	}
	return "esito remoto sconosciuto: Aruba potrebbe aver firmato; non ripetere questo file prima di aver controllato"
}

func (c *CLI) operationCommand(operation string) *cobra.Command {
	var format, mode, target, tsaName, sessionMode, manifest, certify string
	var all, dry, keepGoing bool
	var otpFD, credentialsFD, page int
	var manualOTP bool
	var rect, text, imagePath, appearanceName, placementsPath string
	var keepUnverified bool
	cmd := &cobra.Command{Use: operation + " FILE...", Args: cobra.MinimumNArgs(1), Short: operationShort[operation], RunE: func(cmd *cobra.Command, args []string) error {
		if len(args) > 64 {
			return fail(2, "batch", "massimo 64 file per batch")
		}
		if mode != "auto" && mode != "required" && mode != "off" {
			return fail(2, "timestamp_mode", "valore non valido per --timestamp: usare auto, required oppure off")
		}
		if operation != "timestamp" && format != "cades" && format != "pades" {
			return fail(2, "format", "valore non valido per --format: usare cades oppure pades")
		}
		if operation == "timestamp" && format != "cades" && format != "pades" && format != "tsr" && format != "tsd" {
			return fail(2, "format", "valore non valido per --format: usare tsr, tsd, cades oppure pades")
		}
		certifyLevel := 0
		if cmd.Flags().Changed("certify") {
			if operation != "sign" || format != "pades" {
				return &Error{Code: 2, Kind: "certify", Message: "--certify è disponibile solo con sign --format pades", Hint: "usare aruba-sign sign --format pades --certify 1|2|3 su un PDF non firmato"}
			}
			switch certify {
			case "1":
				certifyLevel = 1
			case "2":
				certifyLevel = 2
			case "3":
				certifyLevel = 3
			default:
				return fail(2, "certify", "valore non valido per --certify: usare 1 (nessuna modifica), 2 (moduli e firme) oppure 3 (moduli, firme e commenti)")
			}
		}
		if operation == "countersign" && format != "cades" {
			return fail(8, "pades_counter", "per PDF usare cosign; controfirma PAdES non supportata")
		}
		if all && target != "" {
			return fail(2, "target", "scegliere --signature oppure --all-signatures")
		}
		if all {
			target = "all"
		}
		if (operation == "countersign" || operation == "timestamp" && format == "cades") && target == "" {
			return fail(2, "target", "specificare --signature oppure --all-signatures")
		}
		if mode == "off" && operation != "timestamp" {
			return fail(8, "timestamp_off", "il provider non garantisce assenza di marca; modalità off non supportata")
		}
		if sessionMode != "auto" && sessionMode != "per-file" {
			return fail(2, "session", "valore non valido per --session: usare auto oppure per-file")
		}
		if otpFD >= 0 && manualOTP {
			return fail(2, "otp", "scegliere --manual-otp oppure --otp-fd")
		}
		if manualOTP && !c.canPrompt() {
			return &Error{Code: 2, Kind: "otp", Message: "--manual-otp richiede un terminale interattivo", Hint: "passare l'OTP con --otp-fd N (descriptor privato >= 3)"}
		}
		if otpFD >= 0 && sessionMode == "per-file" && len(args) > 1 {
			return fail(2, "otp_fd", "--otp-fd contiene un solo codice: usare session auto o OTP manuali per file")
		}
		if cmd.Flags().Changed("otp-fd") && otpFD < 3 {
			return fail(2, "otp_fd", "valore non valido per --otp-fd: usare un descriptor privato >= 3")
		}
		// Check the descriptors now: the runtime owns some of them, and a
		// missing one must stop the command before anything is sent.
		if cmd.Flags().Changed("otp-fd") {
			if e := checkPrivateFD(otpFD); e != nil {
				return e
			}
		}
		if cmd.Flags().Changed("credentials-fd") && credentialsFD >= 3 {
			if e := checkPrivateFD(credentialsFD); e != nil {
				return e
			}
		}
		for _, a := range args {
			// "-" means stdin elsewhere: never let it silently pick a file of
			// that name for an irreversible operation.
			if a == "-" {
				return &Error{Code: 2, Kind: "input", Message: operation + " non legge lo standard input", Hint: "per un file che si chiama - usare ./-"}
			}
		}
		useCredentialsFD := cmd.Flags().Changed("credentials-fd")
		if useCredentialsFD {
			if credentialsFD < 3 {
				return fail(2, "credentials_fd", "usare un file descriptor privato >= 3")
			}
			if credentialsFD == otpFD {
				return fail(2, "credentials_fd", "credenziali e OTP richiedono descriptor distinti")
			}
			if otpFD < 0 && !manualOTP {
				return fail(2, "otp", "con --credentials-fd l'OTP va passato con --otp-fd o --manual-otp")
			}
		}
		if tsaName != "" && (operation == "sign" || operation == "cosign") {
			return fail(8, "tsa", "--tsa non supportato per sign/cosign: usare timestamp separatamente")
		}
		if placementsPath != "" && (rect != "" || page != 0) {
			return fail(2, "placements", "--placements indica già pagina e riquadro di ogni file: non usare --page o --rect")
		}
		resolvedImage, e := c.appearanceImage(appearanceName, imagePath, rect != "" || placementsPath != "")
		if e != nil {
			return e
		}
		var placements map[string]Placement
		if placementsPath != "" {
			if operation != "sign" && operation != "cosign" || format != "pades" {
				return fail(2, "appearance", "firma visibile disponibile solo per sign e cosign con --format pades")
			}
			if placements, e = loadPlacements(placementsPath); e != nil {
				return e
			}
		}
		var appearance *Appearance
		if placements == nil {
			if appearance, e = parseAppearance(operation, format, page, rect, text, resolvedImage, appearanceName); e != nil {
				return e
			}
		}
		inputs, e := prepare(args, c.OutputDir, operation, format)
		if e != nil {
			if certifyLevel > 0 && errorKind(e) == "already_signed" {
				msg := "PDF già firmato: una firma di certificazione può essere solo la prima firma del documento"
				if prefix, _, ok := strings.Cut(e.Error(), ": "); ok && strings.HasSuffix(strings.ToLower(prefix), ".pdf") {
					msg = prefix + ": " + msg
				}
				return fail(2, "already_signed", msg)
			}
			return e
		}
		if certifyLevel > 0 {
			for _, in := range inputs {
				if e := checkUncertifiedInput(in.Data); e != nil {
					return inFile(in.Path, e)
				}
			}
		}
		// appearances holds the visible signature of each input, nil when invisible.
		appearances := make([]*Appearance, len(inputs))
		for i, in := range inputs {
			appearances[i] = appearance
			if placements != nil {
				pl, ok := placements[in.Path]
				if !ok {
					return fail(2, "placements", "nessuna posizione in --placements per "+filepath.Base(in.Path))
				}
				if appearances[i], e = parseAppearance(operation, format, pl.Page, pl.rect(), text, resolvedImage, appearanceName); e != nil {
					return inFile(in.Path, e)
				}
			}
			if appearances[i] != nil {
				if e := checkAppearance(in.Data, appearances[i]); e != nil {
					return inFile(in.Path, e)
				}
			}
		}
		if manifest != "" {
			manifest, e = filepath.Abs(manifest)
			if e != nil {
				return e
			}
			for _, v := range inputs {
				if manifest == v.Output || manifest == v.Path {
					return fail(2, "manifest", "manifest in collisione con documenti")
				}
			}
			if e := preflightDestination(manifest); e != nil {
				return e
			}
			if _, statErr := os.Lstat(manifest); !os.IsNotExist(statErr) {
				return fail(2, "manifest", "manifest già presente")
			}
		}
		ctx := cmd.Context()
		opts := VerifyOptions{Policy: "integrity", Offline: true}
		for _, in := range inputs {
			if operation == "timestamp" && format == "pades" {
				r, e := Verify(ctx, in.Data, opts)
				if e != nil {
					return e
				}
				if r.Outcome != "unsigned" && !verifySucceeded(r) {
					return fail(5, "preflight", "PDF esistente non supera la verifica d'integrità")
				}
			}
			if (operation == "countersign" || operation == "timestamp" && format == "cades") && target != "all" {
				if e := uniqueSignatureTarget(ctx, in.Data, target); e != nil {
					return e
				}
			}
			if operation == "cosign" || operation == "countersign" || operation == "timestamp" && format == "cades" {
				r, e := Verify(ctx, in.Data, opts)
				if e != nil {
					return e
				}
				if !verifySucceeded(r) || r.Outcome == "unsigned" {
					return fail(5, "preflight", "input firmato non valido o analisi revisioni incompleta")
				}
				if format == "cades" && r.Format != "cades" || format == "pades" && r.Format != "pades" {
					return fail(2, "format", "formato input non corrispondente")
				}
				if operation == "cosign" && format == "cades" {
					if _, e := prepareCosignCAdES(ctx, in.Data); e != nil {
						return inFile(in.Path, e)
					}
				}
				if operation == "timestamp" && format == "cades" {
					var checkMarked func([]SignatureReport, bool) bool
					checkMarked = func(ss []SignatureReport, top bool) bool {
						for _, s := range ss {
							if (s.ID == target || target == "all" && top) && len(s.Timestamps) > 0 {
								return true
							}
							if checkMarked(s.CounterSignatures, false) {
								return true
							}
						}
						return false
					}
					if checkMarked(r.Signatures, true) {
						return fail(2, "timestamp_exists", "firma selezionata già marcata; rinnovo LTA non implementato")
					}
				}
			}
		}
		if operation == "countersign" && mode == "required" && tsaName == "" {
			return fail(2, "tsa", "la controfirma con marca richiede --tsa (profilo TSA)")
		}
		report := newReport(operation)
		report.Backend = "arss-soap"
		report.TimestampMode = mode
		report.DocMDP = certifyLevel
		if dry {
			for i, in := range inputs {
				report.Results = append(report.Results, FileResult{Input: in.Path, Output: in.Output, InputSHA256: fingerprint(in.Data), Outcome: "planned", Placement: appearances[i].placement()})
			}
			return c.printReport(report)
		}
		var tsa *TSAClient
		if operation == "timestamp" || tsaName != "" {
			p, e := c.selectProfile(tsaName)
			if e != nil {
				return e
			}
			if p.TSAURL == "" {
				return fail(2, "tsa", "configurare un profilo con --tsa-url per le marche autonome")
			}
			creds, e := p.Load(ctx)
			if e != nil {
				return e
			}
			tsa = &TSAClient{URL: p.TSAURL, User: creds.User, Password: creds.Password}
			if c.tsaFactory != nil {
				tsa = c.tsaFactory(p, creds)
			}
		}
		var p Profile
		var creds Credentials
		var client *SOAPClient
		var cert Certificate
		var session, otp, previous string
		var otpUsed string
		otpFDUsed := false
		getCode := func(previous string) (string, error) {
			lastUsed := lastOTPUse(otpUsed)
			notify := func(wait time.Duration) {
				if c.JSON {
					return
				}
				fmt.Fprintf(c.Err, "OTP di questa finestra già usato: attendo il prossimo codice (%s)\n", wait)
			}
			if manualOTP {
				// The authenticator shows the same code for the whole window:
				// ask only once the next window has started.
				period := int64(p.OTPPeriod)
				if period == 0 {
					period = 30
				}
				if next := time.Unix((lastUsed.Unix()/period+1)*period, 0); !lastUsed.IsZero() && time.Now().Before(next) {
					notify(time.Until(next).Round(time.Second))
					select {
					case <-ctx.Done():
						return "", ctx.Err()
					case <-time.After(time.Until(next)):
					}
				}
			}
			if otpFD >= 0 && otpFDUsed {
				return "", fail(3, "otp_fd", "descriptor OTP già consumato")
			}
			if otpFD >= 0 {
				otpFDUsed = true
			}
			if otpFD >= 0 || manualOTP {
				b, e := c.privateInput(otpFD, "OTP: ", "--otp-fd")
				if e != nil {
					return "", e
				}
				code := strings.TrimSpace(string(b))
				if (len(code) != 6 && len(code) != 8) || strings.Trim(code, "0123456789") != "" || code == previous {
					return "", fail(3, "otp", "OTP manuale non valido o già usato")
				}
				return code, recordOTPUse(otpUsed, time.Now())
			}
			code, e := p.Code(ctx, creds, previous, lastUsed, notify)
			if e != nil {
				return "", e
			}
			return code, recordOTPUse(otpUsed, time.Now())
		}
		if operation != "timestamp" {
			p, e = c.selectProfile("")
			if e != nil {
				return e
			}
			if p.DocumentTransfer != "" && p.DocumentTransfer != "hash_only" && p.DocumentTransfer != "full" {
				return fail(2, "config", "valore non valido per document_transfer nel profilo")
			}
			if p.Store == "none" && p.TSAURL != "" {
				return fail(2, "profile", "un profilo TSA pubblico non può eseguire firme personali")
			}
			if p.Store == "none" && !useCredentialsFD {
				return fail(2, "credentials", "profilo server senza segreti: passare username e password con --credentials-fd")
			}
			// Credentials from a descriptor replace the stored ones: the vault
			// is never read, and the lock belongs to the account they name.
			account := p.Account + "|" + p.Item + "|" + p.Key
			if useCredentialsFD {
				if creds, e = credentialsFromFD(credentialsFD, p.Domain); e != nil {
					return e
				}
				account += "|" + creds.User
			}
			unlock, e := profileLock(c.ConfigPath, account)
			if e != nil {
				return e
			}
			defer unlock()
			defer c.onForcedExit(unlock)()
			if otpUsed, e = otpUsedPath(c.ConfigPath, account); e != nil {
				return e
			}
			if !useCredentialsFD {
				if creds, e = p.Load(ctx); e != nil {
					return e
				}
			}
			client, e = c.soap(p.Endpoint)
			if e != nil {
				return e
			}
			cert, e = client.Certificate(ctx, creds, p.Certificate)
			if e != nil {
				return e
			}
			if w := clockSkewWarning(client); w != "" {
				report.Warnings = append(report.Warnings, w)
			}
			if !time.Now().Before(cert.Cert.NotAfter) || time.Now().Before(cert.Cert.NotBefore) {
				return fail(3, "certificate", "certificato non utilizzabile alla data corrente")
			}
			if (operation == "cosign" || operation == "countersign") && format == "cades" {
				for _, in := range inputs {
					p, e := cryptoCMS(in.Data)
					if e != nil {
						return inFile(in.Path, fail(5, "cms", "certificati CMS non leggibili"))
					}
					if e := checkCosignSignerCollision(p.Certificates, cert.Cert); e != nil {
						return inFile(in.Path, e)
					}
				}
			}
			if len(inputs) > 1 && sessionMode == "auto" || operation == "countersign" {
				otp, e = getCode("")
				if e != nil {
					return e
				}
				previous = otp
				session, e = client.Session(ctx, creds, otp)
				if e != nil {
					return e
				}
				defer func() {
					// Up to 10 s normally; once a signal arrives, even in the
					// middle of the close, at most 2 s more, inside Main's grace.
					closeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
					defer cancel()
					stop := context.AfterFunc(ctx, func() { time.AfterFunc(2*time.Second, cancel) })
					defer stop()
					client.Close(closeCtx, creds, session)
				}()
			}
		}
		hadError := false
		success := false
		unknownOutcome := false
		var lastError error
		for index, in := range inputs {
			if ctx.Err() != nil {
				for _, pending := range inputs[index:] {
					report.Results = append(report.Results, FileResult{Input: pending.Path, InputSHA256: fingerprint(pending.Data), Outcome: "not_attempted", ErrorKind: "cancelled"})
				}
				hadError = true
				lastError = fail(4, "cancelled", "operazione annullata prima dell'invio")
				break
			}
			result := FileResult{Input: in.Path, InputSHA256: fingerprint(in.Data), Outcome: "failed", Placement: appearances[index].placement()}
			var output []byte
			if operation != "timestamp" && session == "" {
				otp, e = getCode(previous)
				if e == nil {
					previous = otp
				}
			}
			if e == nil {
				switch operation {
				case "sign", "cosign":
					if format == "pades" {
						output, result.Warnings, e = localPAdES(ctx, client, in.Data, creds, cert, otp, session, withAppText(appearances[index], cert.Cert), certifyLevel, c.fetcher())
					} else {
						output, e = localCAdES(ctx, client, in.Data, creds, cert, otp, session, operation == "cosign")
					}
				case "countersign":
					var mark TokenMaker
					if tsa != nil {
						mark = tsa.Token
					}
					output, e = counterSignature(ctx, in.Data, target, cert.Cert, func(ctx context.Context, d []byte) ([]byte, error) {
						return client.SignHash(ctx, d, creds, cert.ID, otp, session)
					}, mark)
				case "timestamp":
					switch format {
					case "tsr":
						output, e = tsa.Stamp(ctx, in.Data)
					case "tsd":
						var token []byte
						token, e = tsa.Token(ctx, in.Data)
						if e == nil {
							output, e = makeTSD(in.Data, token)
						}
					case "cades":
						output, e = addCMSTimestamp(ctx, in.Data, target, tsa.Token)
					case "pades":
						output, e = pdfTimestamp(ctx, in.Data, *tsa)
					}
				}
			}
			if e == nil {
				vopts := opts
				if format == "tsr" {
					vopts.Data = in.Data
					vopts.HasData = true
				}
				var v Verification
				v, e = Verify(ctx, output, vopts)
				if e != nil {
					v.Outcome = "invalid"
				}
				result.Verification = &v
				if e == nil && !verifySucceeded(v) {
					e = fail(5, "output_verification", "risultato non supera i controlli locali")
				}
				if e == nil && format == "cades" && operation == "sign" {
					sd, pe := parseCMS(output)
					if pe != nil {
						e = pe
					} else {
						content, pe := contentBytes(sd)
						if pe != nil || !bytes.Equal(content, in.Data) {
							e = fail(5, "content", "contenuto restituito differente dall’input")
						}
					}
				}
				if e == nil && format == "pades" && !bytes.HasPrefix(output, in.Data) {
					e = fail(5, "pdf_preservation", "il servizio ha riscritto il PDF: preservazione byte per byte non dimostrata")
				}
				if e == nil && format == "cades" && operation == "cosign" {
					inSD, ie := parseCMS(in.Data)
					outSD, oe := parseCMS(output)
					if ie != nil || oe != nil {
						e = fail(5, "content", "contenuto restituito non leggibile")
					} else {
						want, ie := contentBytes(inSD)
						got, oe := contentBytes(outSD)
						if ie != nil || oe != nil || !bytes.Equal(want, got) {
							e = fail(5, "content", "contenuto restituito differente dall’originale")
						}
					}
				}
				if e == nil && operation == "cosign" {
					before, pe := Verify(ctx, in.Data, opts)
					if pe != nil {
						e = pe
					} else if len(v.Signatures) != len(before.Signatures)+1 || !preservesSignatures(before.Signatures, v.Signatures) {
						e = fail(5, "cosign", "le firme originali non sono tutte preservate")
					}
				}
				if e == nil && format == "pades" && (operation == "cosign" || operation == "timestamp") {
					before, pe := Verify(ctx, in.Data, opts)
					if pe != nil || !bytes.HasPrefix(output, in.Data) || !preservesSignatures(before.Signatures, v.Signatures) || !preservesTimestamps(before.Timestamps, v.Timestamps) {
						e = fail(5, "pdf_preservation", "revisione PDF originale o firme precedenti non preservate")
					}
				}
				if e == nil && (operation == "countersign" || operation == "timestamp" && format == "cades") {
					before, pe := Verify(ctx, in.Data, opts)
					if pe != nil {
						e = pe
					} else if !preservesSignatures(before.Signatures, v.Signatures) {
						e = fail(5, "preservation", "firme, controfirme o marche originali non preservate")
					}
				}
				if e == nil && mode == "required" && operation != "timestamp" && !newSignaturesMarked(ctx, in.Data, v, opts, operation) {
					e = fail(5, "timestamp_missing", "marca richiesta assente; risultato non pubblicato")
				}
				if e == nil && cert.Cert != nil && operation != "timestamp" && !newSignaturesUseCertificate(ctx, in.Data, v, opts, operation, fingerprint(cert.Cert.Raw)) {
					e = fail(5, "certificate", "il risultato non contiene il certificato atteso")
				}
				if e == nil && certifyLevel > 0 && (len(v.Signatures) != 1 || v.Signatures[0].DocMDP != certifyLevel) {
					e = fail(5, "certify", "il risultato non riporta la certificazione DocMDP richiesta")
				}
				if e != nil && format == "cades" && (operation == "sign" || operation == "cosign") {
					e = issuedNotSaved("firma emessa ma scartata dai controlli locali", e)
				}
				if e == nil {
					result.Verification = &v
					if e = publish(in.Output, output); e != nil {
						what := "firma emessa ma non salvata"
						if operation == "timestamp" {
							what = "marca emessa ma non salvata"
						}
						e = issuedNotSaved(what, e)
					}
				}
			}
			if e != nil {
				if keepUnverified && len(output) > 0 {
					quarantine := in.Output + ".unverified"
					if qe := publish(quarantine, output); qe == nil {
						result.Output = quarantine
						result.OutputSHA256 = fingerprint(output)
					}
				}
				result.Error = safeError(e)
				// An unknown remote outcome must stay visible: later errors in the
				// batch cannot replace it, or a retry could duplicate a signature.
				if lastError == nil || ExitCode(lastError) != 4 {
					lastError = e
				}
				if ae, ok := e.(*Error); ok {
					result.ErrorKind = ae.Kind
				}
				if remoteOutcomeUnknown(e) {
					result.Outcome = "unknown"
					result.Warnings = append(result.Warnings, unknownOutcomeWarning(e))
					unknownOutcome = true
				}
				hadError = true
			} else {
				result.Output = in.Output
				result.OutputSHA256 = fingerprint(output)
				result.Outcome = "completed"
				success = true
			}
			report.Results = append(report.Results, result)
			// Stop the batch when an already-issued signature could not be
			// assembled, verified or saved: that failure is systematic and
			// continuing would keep issuing unusable signatures.
			if hadError && (!keepGoing || errorKind(e) == "issued_not_saved") {
				for _, pending := range inputs[index+1:] {
					report.Results = append(report.Results, FileResult{Input: pending.Path, InputSHA256: fingerprint(pending.Data), Outcome: "not_attempted"})
				}
				break
			}
			e = nil
		}
		printError := c.printReport(report)
		// The manifest is the other way to recover the results: write it
		// even when stdout is gone.
		manifestLost := false
		if manifest != "" {
			b, _ := json.MarshalIndent(report, "", "  ")
			manifestLost = publish(manifest, append(b, '\n')) != nil
		}
		if printError != nil {
			for _, r := range report.Results {
				if r.Outcome != "not_attempted" && r.Outcome != "planned" {
					hint := "controllare i file di output prima di ripetere"
					if manifest != "" && !manifestLost {
						hint = "i risultati sono nel manifest " + manifest
					}
					return &Error{Code: 4, Kind: "report_output", Message: "risultato non scritto su stdout: le firme potrebbero essere già state emesse", Hint: hint}
				}
			}
			return printError
		}
		// An unknown remote outcome outranks every other failure, a lost
		// manifest included: it is the one that forbids a retry.
		if unknownOutcome {
			message := "esito remoto da controllare: il servizio potrebbe aver già firmato o marcato uno o più file"
			if manifestLost {
				message += "; anche il manifest non è stato salvato"
			}
			return &Error{Code: 4, Kind: "remote_outcome_unknown", Message: message, Hint: "non ripetere i file con outcome unknown prima di aver controllato il risultato con l'assistenza o sul servizio"}
		}
		if manifestLost {
			return fail(7, "manifest_output", "risultati già riportati; impossibile salvare il manifest, non ripetere le firme")
		}
		if hadError {
			if success {
				return fail(7, "partial", "batch completato parzialmente; nessun retry automatico")
			}
			return lastError
		}
		return nil
	}}
	f := cmd.Flags()
	defaultFormat := "cades"
	if operation == "timestamp" {
		defaultFormat = "tsr"
	}
	formats := "cades|pades"
	if operation == "timestamp" {
		formats = "tsr|tsd|cades|pades"
	}
	f.Var(choice(&format, defaultFormat, formats), "format", "formato del risultato")
	f.Var(choice(&mode, "auto", "auto|required|off"), "timestamp", "marca temporale sulle nuove firme")
	f.StringVar(&target, "signature", "", "ID della firma da controfirmare/marcare")
	f.BoolVar(&all, "all-signatures", false, "tutte le firme di primo livello")
	f.StringVar(&tsaName, "tsa", "", "profilo TSA per marche autonome")
	f.Var(choice(&sessionMode, "auto", "auto|per-file"), "session", "una sessione Aruba per il batch, o una per file")
	f.StringVar(&manifest, "manifest", "", "nuovo file JSON del risultato batch")
	f.BoolVar(&dry, "dry-run", false, "pianifica senza leggere credenziali, generare OTP o contattare servizi")
	f.BoolVar(&keepGoing, "continue-on-error", false, "continua sugli altri file dopo un errore (si ferma comunque su issued_not_saved)")
	f.IntVar(&otpFD, "otp-fd", -1, "OTP da descriptor privato >=3, senza seed")
	if operation != "timestamp" {
		f.IntVar(&credentialsFD, "credentials-fd", -1, `username e password da descriptor privato >=3: {"username": ..., "password": ...}`)
	}
	f.BoolVar(&manualOTP, "manual-otp", false, "richiedi OTP su terminale con input nascosto")
	f.Var(choice(&certify, "", "1|2|3"), "certify", "firma di certificazione PAdES (DocMDP): 1 nessuna modifica, 2 moduli e firme, 3 moduli, firme e commenti")
	if operation != "sign" {
		f.MarkHidden("certify")
	}
	if operation == "sign" || operation == "cosign" {
		f.IntVar(&page, "page", 0, "pagina della firma visibile PAdES (default 1)")
		f.StringVar(&rect, "rect", "", "firma visibile PAdES: x1,y1,x2,y2 in punti, origine in basso a sinistra")
		f.StringVar(&text, "text", "", "testo al posto del nome nella firma visibile PAdES")
		f.StringVar(&imagePath, "image", "", "immagine PNG o JPEG della firma visibile PAdES")
		f.StringVar(&appearanceName, "appearance", "", "aspetto della firma visibile configurato (default del profilo)")
		f.StringVar(&placementsPath, "placements", "", `JSON con pagina e riquadro per ogni file: {"file.pdf": {"page": N, "rect": [x1, y1, x2, y2]}}`)
	}
	f.BoolVar(&keepUnverified, "keep-unverified", false, "conserva un risultato fallito come .unverified, sempre con esito di errore")
	return cmd
}

func newSignaturesMarked(ctx context.Context, input []byte, result Verification, opts VerifyOptions, operation string) bool {
	added, ok := newlyAddedSignatures(ctx, input, result, opts, operation)
	if !ok || len(added) == 0 {
		return false
	}
	for _, s := range added {
		if len(s.Timestamps) == 0 {
			return false
		}
	}
	return true
}

func newlyAddedSignatures(ctx context.Context, input []byte, result Verification, opts VerifyOptions, operation string) ([]SignatureReport, bool) {
	if operation == "sign" {
		var all []SignatureReport
		var collect func([]SignatureReport)
		collect = func(ss []SignatureReport) {
			for _, s := range ss {
				all = append(all, s)
				collect(s.CounterSignatures)
			}
		}
		collect(result.Signatures)
		return all, true
	}
	before, e := Verify(ctx, input, opts)
	if e != nil {
		return nil, false
	}
	return matchExistingSignatures(before.Signatures, result.Signatures)
}

// signatureEqual reports whether two SignatureReports are structurally
// identical (same ID, same timestamp multiset and exact recursive equality of
// countersignatures). Because this is an equivalence relation, greedy pairing
// on CounterSignatures is both exact and fast at any nesting depth.
func signatureEqual(a, b SignatureReport) bool {
	if a.ID != b.ID || len(a.Timestamps) != len(b.Timestamps) || len(a.CounterSignatures) != len(b.CounterSignatures) {
		return false
	}
	if !preservesTimestamps(a.Timestamps, b.Timestamps) {
		return false
	}
	used := make([]bool, len(b.CounterSignatures))
	for _, x := range a.CounterSignatures {
		found := false
		for j, y := range b.CounterSignatures {
			if !used[j] && signatureEqual(x, y) {
				used[j], found = true, true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// matchExistingSignatures pairs each pre-existing signature (one-to-one) with
// a preserved entry in after and returns every signature newly added at any
// nesting level. Identical entries are paired first; any remaining entries are
// matched in polynomial time via augmenting-path bipartite matching (Kuhn).
func matchExistingSignatures(before, after []SignatureReport) ([]SignatureReport, bool) {
	if len(before) > len(after) {
		return nil, false
	}
	matchedB := make([]bool, len(before))
	usedA := make([]bool, len(after))

	// Phase 1: pair structurally identical entries first so identical
	// pre-existing signatures never consume a newly modified/timestamped copy.
	for i, b := range before {
		for j, a := range after {
			if !usedA[j] && signatureEqual(b, a) {
				matchedB[i] = true
				usedA[j] = true
				break
			}
		}
	}

	var remB, remA []int
	for i := range before {
		if !matchedB[i] {
			remB = append(remB, i)
		}
	}
	for j := range after {
		if !usedA[j] {
			remA = append(remA, j)
		}
	}

	var added []SignatureReport
	if len(remB) > 0 {
		if len(remB) > len(remA) {
			return nil, false
		}
		type edge struct {
			aIdx       int
			rank       int
			childAdded []SignatureReport
		}
		adj := make([][]edge, len(remB))
		for bi, origB := range remB {
			b := before[origB]
			for ai, origA := range remA {
				a := after[origA]
				if a.ID != b.ID || !preservesTimestamps(b.Timestamps, a.Timestamps) {
					continue
				}
				childAdded, ok := matchExistingSignatures(b.CounterSignatures, a.CounterSignatures)
				if !ok {
					continue
				}
				rank := 0
				if len(a.Timestamps) != len(b.Timestamps) {
					rank += 2
				}
				if len(a.CounterSignatures) != len(b.CounterSignatures) {
					rank += 1
				}
				adj[bi] = append(adj[bi], edge{aIdx: ai, rank: rank, childAdded: childAdded})
			}
			// Prefer exact timestamp/countersignature counts when augmenting.
			for p := 0; p < len(adj[bi]); p++ {
				for q := p + 1; q < len(adj[bi]); q++ {
					if adj[bi][q].rank < adj[bi][p].rank {
						adj[bi][p], adj[bi][q] = adj[bi][q], adj[bi][p]
					}
				}
			}
		}
		matchA := make([]int, len(remA))
		for i := range matchA {
			matchA[i] = -1
		}
		var augment func(u int, visited []bool) bool
		augment = func(u int, visited []bool) bool {
			for _, e := range adj[u] {
				if visited[e.aIdx] {
					continue
				}
				visited[e.aIdx] = true
				if matchA[e.aIdx] == -1 || augment(matchA[e.aIdx], visited) {
					matchA[e.aIdx] = u
					return true
				}
			}
			return false
		}
		for u := range remB {
			if !augment(u, make([]bool, len(remA))) {
				return nil, false
			}
		}
		for ai, bi := range matchA {
			if bi < 0 {
				continue
			}
			usedA[remA[ai]] = true
			for _, e := range adj[bi] {
				if e.aIdx == ai {
					added = append(added, e.childAdded...)
					break
				}
			}
		}
	}

	var collect func([]SignatureReport)
	collect = func(ss []SignatureReport) {
		for _, s := range ss {
			added = append(added, s)
			collect(s.CounterSignatures)
		}
	}
	for i, a := range after {
		if !usedA[i] {
			collect([]SignatureReport{a})
		}
	}
	return added, true
}
func profileLock(config, name string) (func(), error) {
	path, e := configPath(config)
	if e != nil {
		return nil, e
	}
	if e = os.MkdirAll(filepath.Dir(path), 0700); e != nil {
		return nil, e
	}
	// The same configuration reached through a symlink shares one lock.
	if resolved, e := filepath.EvalSymlinks(path); e == nil {
		path = resolved
	}
	lock := path + "." + fingerprint([]byte(name))[:12] + ".lock"
	return acquireLockFile(lock)
}

func profileLockInDir(dir, name string) (func(), error) {
	if e := os.MkdirAll(dir, 0700); e != nil {
		return nil, fail(2, "state_dir", "directory stato non scrivibile: "+dir)
	}
	lock := filepath.Join(dir, "aruba-sign."+fingerprint([]byte(name))[:12]+".lock")
	return acquireLockFile(lock)
}

func acquireLockFile(lock string) (func(), error) {
	f, e := os.OpenFile(lock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return nil, fail(3, "locked", "profilo già in uso o lock residuo; verificare prima di rimuoverlo")
	}
	f.Close()
	// Main's forced exit and the command's own defer may both release the
	// lock: only the first removal may run, or it could delete a lock that
	// another process took in between.
	var once sync.Once
	return func() { once.Do(func() { os.Remove(lock) }) }, nil
}
func preservesSignatures(before, after []SignatureReport) bool {
	_, ok := matchExistingSignatures(before, after)
	return ok
}
func containsCertificate(ss []SignatureReport, fp string) bool {
	for _, s := range ss {
		if s.CertificateSHA256 == fp || containsCertificate(s.CounterSignatures, fp) {
			return true
		}
	}
	return false
}

func preservesTimestamps(before, after []TimestampReport) bool {
	counts := map[string]int{}
	for _, current := range after {
		if current.TokenSHA256 != "" {
			counts[current.TokenSHA256]++
		}
	}
	for _, old := range before {
		if old.TokenSHA256 == "" || counts[old.TokenSHA256] == 0 {
			return false
		}
		counts[old.TokenSHA256]--
	}
	return true
}

func newSignaturesUseCertificate(ctx context.Context, input []byte, result Verification, opts VerifyOptions, operation, expected string) bool {
	added, ok := newlyAddedSignatures(ctx, input, result, opts, operation)
	if !ok || len(added) == 0 {
		return false
	}
	for _, s := range added {
		if s.CertificateSHA256 != expected {
			return false
		}
	}
	return true
}

// inFile names the file in a per-file check error of a batch.
func inFile(path string, e error) error {
	if ae, ok := e.(*Error); ok {
		return fail(ae.Code, ae.Kind, filepath.Base(path)+": "+ae.Message)
	}
	return e
}

func (a *Appearance) placement() *Placement {
	if a == nil {
		return nil
	}
	return &Placement{a.Page, a.Rect}
}

// withAppText composes the visible text at signing time, per file.
func withAppText(a *Appearance, cert *x509.Certificate) *Appearance {
	if a == nil || cert == nil {
		return a
	}
	filled := *a
	first := a.Text
	if first == "" {
		first = holderName(cert)
	}
	filled.Text = appText(first, time.Now())
	return &filled
}

// localPAdES writes the signature revision locally and has Aruba sign only
// its digest: exactly one remote signing call, never repeated. Validation
// data (DSS) follow when they can be gathered.
func localPAdES(ctx context.Context, client *SOAPClient, data []byte, creds Credentials, cert Certificate, otp, session string, a *Appearance, docMDP int, fetch fetchFunc) ([]byte, []string, error) {
	p, e := preparePAdES(data, a, holderName(cert.Cert), time.Now(), docMDP)
	if e != nil {
		return nil, nil, e
	}
	cms, e := client.SignPKCS7Hash(ctx, p.digest, creds, cert.ID, otp, session, true)
	if e != nil {
		return nil, nil, e
	}
	out, e := p.embed(cms)
	if e != nil {
		return nil, nil, e
	}
	der, _, _ := normaliseBER(cms, 0, 0)
	out, notes := addDSS(ctx, out, der, fetch)
	return out, notes, nil
}

// maxClockSkew is the drift beyond which the visible time, signingTime and OTP become unreliable.
const maxClockSkew = time.Minute

func clockSkewWarning(s *SOAPClient) string {
	if !s.ClockSkewKnown || s.ClockSkew.Abs() <= maxClockSkew {
		return ""
	}
	dir := "avanti"
	if s.ClockSkew < 0 {
		dir = "indietro"
	}
	return fmt.Sprintf("clock_skew: l'orologio locale è %s di %s rispetto al server Aruba; ora visibile, signingTime e OTP potrebbero essere errati", dir, s.ClockSkew.Abs())
}

// remoteOutcomeUnknown says whether Aruba may have acted on a request whose
// answer was lost or unreadable: such an item must not be signed again.
func remoteOutcomeUnknown(e error) bool {
	switch errorKind(e) {
	case "remote_outcome_unknown", "response", "xml", "no_response", "issued_not_saved":
		return true
	}
	return false
}

// issuedNotSaved marks a failure that came after the service had already
// signed: repeating would sign again, so it counts as an unknown outcome.
func issuedNotSaved(what string, e error) error {
	return &Error{Code: 4, Kind: "issued_not_saved", Message: what + ": " + safeError(e), Hint: "non ripetere prima di aver controllato; correggere la causa e firmare di nuovo solo se serve davvero"}
}
