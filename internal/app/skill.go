package app

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"

	"github.com/spf13/cobra"
)

// SkillFile is the agent skill embedded in the binary by cmd/aruba-sign.
var SkillFile []byte

// skillTargets maps an agent to its skills folder, under the home folder or,
// with --project, under the current repository.
var skillTargets = map[string]string{
	"claude": ".claude/skills",
	"codex":  ".codex/skills",
	"gemini": ".gemini/skills",
	"agents": ".agents/skills",
}

// stateDir holds what the CLI wrote and checked: installed skill hashes and
// the update check. It is not configuration.
func stateDir() (string, error) {
	if d := os.Getenv("XDG_STATE_HOME"); d != "" {
		return filepath.Join(d, "aruba-sign"), nil
	}
	if runtime.GOOS == "windows" {
		if d := os.Getenv("LOCALAPPDATA"); d != "" {
			return filepath.Join(d, "aruba-sign", "state"), nil
		}
	}
	home, e := os.UserHomeDir()
	if e != nil {
		return "", e
	}
	return filepath.Join(home, ".local", "state", "aruba-sign"), nil
}

// skillState records, per installed SKILL.md, the hash of what the CLI wrote,
// so an update never overwrites a copy someone edited.
type skillState struct {
	Installed map[string]string `json:"installed"`
}

func loadSkillState() (string, skillState, error) {
	dir, e := stateDir()
	if e != nil {
		return "", skillState{}, e
	}
	path := filepath.Join(dir, "skills.json")
	s := skillState{Installed: map[string]string{}}
	b, e := readSmallRegular(path, 1<<20)
	if errors.Is(e, fs.ErrNotExist) {
		return path, s, nil
	}
	// Anything else would lose the record of installed copies: stop instead.
	if e != nil || json.Unmarshal(b, &s) != nil {
		return "", skillState{}, &Error{Code: 2, Kind: "skill_state", Message: "registro delle skill installate non leggibile: " + path, Hint: "correggerlo o eliminarlo; aruba-sign skill lo ricrea"}
	}
	if s.Installed == nil {
		s.Installed = map[string]string{}
	}
	return path, s, nil
}

// readSkill reads an installed SKILL.md. Missing is fine; a symlink, a
// non-regular file or one that cannot be read is refused, so nothing is
// written outside the skills folder or over a file the CLI cannot check.
func readSkill(path string) ([]byte, bool, error) {
	// The aruba-sign folder must be a real folder too: a symlink there would
	// send the write anywhere.
	if st, e := os.Lstat(filepath.Dir(path)); e == nil && !st.IsDir() || e != nil && !os.IsNotExist(e) {
		return nil, false, fail(2, "skill", "non è una cartella normale, la lascio com'è: "+filepath.Dir(path))
	}
	st, e := os.Lstat(path)
	if os.IsNotExist(e) {
		return nil, false, nil
	}
	if e != nil || !st.Mode().IsRegular() {
		return nil, false, fail(2, "skill", "non è un file normale, lo lascio com'è: "+path)
	}
	b, e := readSmallRegular(path, 1<<20)
	if e != nil {
		return nil, false, fail(2, "skill", "non leggibile, lo lascio com'è: "+path)
	}
	return b, true, nil
}

func saveSkillState(path string, s skillState) error {
	if e := os.MkdirAll(filepath.Dir(path), 0700); e != nil {
		return e
	}
	b, _ := json.MarshalIndent(s, "", "  ")
	return writeFileAtomic(path, b, 0600)
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

type skillResult struct {
	Target string `json:"target,omitempty"`
	Path   string `json:"path"`
	// Status: written, unchanged, skipped_modified (someone edited the copy),
	// missing (recorded but deleted since).
	Status string `json:"status"`
}

// installSkill writes SKILL.md into dir/aruba-sign. An existing copy that
// differs from both the embedded one and what the CLI last wrote was edited
// by someone: it is kept unless force.
func installSkill(dir string, state *skillState, force bool) (skillResult, error) {
	path, e := filepath.Abs(filepath.Join(dir, "aruba-sign", "SKILL.md"))
	if e != nil {
		return skillResult{}, e
	}
	r := skillResult{Path: path}
	current, exists, e := readSkill(path)
	if e != nil {
		return r, e
	}
	switch {
	case exists && sha256Hex(current) == sha256Hex(SkillFile):
		r.Status = "unchanged"
		state.Installed[path] = sha256Hex(SkillFile)
		return r, nil
	case exists && !force && state.Installed[path] != sha256Hex(current):
		r.Status = "skipped_modified"
		return r, nil
	}
	if e := os.MkdirAll(filepath.Dir(path), 0755); e != nil {
		return r, fail(2, "skill", "cartella della skill non scrivibile: "+filepath.Dir(path))
	}
	if e := writeFileAtomic(path, SkillFile, 0644); e != nil {
		return r, fail(2, "skill", "skill non scritta: "+path)
	}
	state.Installed[path] = sha256Hex(SkillFile)
	r.Status = "written"
	return r, nil
}

// updateSkills refreshes every copy the CLI installed and nobody edited.
func updateSkills() ([]skillResult, error) {
	statePath, state, e := loadSkillState()
	if e != nil {
		return nil, e
	}
	results := []skillResult{}
	for _, path := range slices.Sorted(maps.Keys(state.Installed)) {
		current, exists, e := readSkill(path)
		if e != nil {
			results = append(results, skillResult{Path: path, Status: "skipped_unsafe"})
			continue
		}
		if !exists {
			delete(state.Installed, path)
			results = append(results, skillResult{Path: path, Status: "missing"})
			continue
		}
		if sha256Hex(current) == sha256Hex(SkillFile) {
			results = append(results, skillResult{Path: path, Status: "unchanged"})
			continue
		}
		if sha256Hex(current) != state.Installed[path] {
			results = append(results, skillResult{Path: path, Status: "skipped_modified"})
			continue
		}
		if e := writeFileAtomic(path, SkillFile, 0644); e != nil {
			saveSkillState(statePath, state)
			return results, fail(2, "skill", "skill non aggiornata: "+path)
		}
		state.Installed[path] = sha256Hex(SkillFile)
		results = append(results, skillResult{Path: path, Status: "written"})
	}
	return results, saveSkillState(statePath, state)
}

var skillStatusText = map[string]string{
	"written":          "installata",
	"unchanged":        "già aggiornata",
	"skipped_modified": "modificata a mano, lasciata com'è (--force per sovrascriverla)",
	"missing":          "non più presente, dimenticata",
	"skipped_unsafe":   "non è un file normale o non è leggibile, lasciata com'è",
}

func (c *CLI) printSkillResults(results []skillResult) error {
	if c.JSON {
		return c.emit(map[string]any{"schema_version": 1, "skills": results})
	}
	var rows [][]string
	for _, r := range results {
		rows = append(rows, []string{r.Path, skillStatusText[r.Status]})
	}
	if len(rows) == 0 {
		return c.hintEmpty("nessuna skill installata con aruba-sign skill")
	}
	return c.printTable([]string{"skill", "stato"}, rows)
}

func (c *CLI) skillCommand() *cobra.Command {
	var targets []string
	var all, project, print, force bool
	var dir string
	cmd := &cobra.Command{Use: "skill", Args: cobra.NoArgs, Short: "Installa la skill per gli agenti (Claude Code, Codex, Gemini)",
		Long: "Installa la skill aruba-sign, inclusa in questo binario, nella cartella delle skill\ndegli agenti: così la skill corrisponde sempre alla versione installata.\nUna copia modificata a mano non viene sovrascritta senza --force.",
		Example: `  aruba-sign skill                      # per Claude Code, in ~/.claude/skills
  aruba-sign skill --all                # per tutti gli agenti supportati
  aruba-sign skill --target codex --project
  aruba-sign skill --print > SKILL.md
  aruba-sign skill update               # aggiorna le copie installate`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if print {
				if _, e := c.Out.Write(SkillFile); e != nil {
					return stdoutError(e)
				}
				return nil
			}
			var dirs []string
			var names []string
			if dir != "" {
				dirs, names = []string{dir}, []string{""}
			} else {
				if all {
					targets = slices.Sorted(maps.Keys(skillTargets))
				}
				if len(targets) == 0 {
					targets = []string{"claude"}
				}
				base, e := os.UserHomeDir()
				if project {
					base, e = os.Getwd()
				}
				if e != nil {
					return e
				}
				for _, t := range targets {
					sub, ok := skillTargets[t]
					if !ok {
						return &Error{Code: 2, Kind: "usage", Message: "valore non valido per --target: usare claude, codex, gemini, agents"}
					}
					dirs = append(dirs, filepath.Join(base, filepath.FromSlash(sub)))
					names = append(names, t)
				}
			}
			statePath, state, e := loadSkillState()
			if e != nil {
				return e
			}
			// Every destination is checked before the first write: one unsafe
			// target leaves the others untouched.
			for _, d := range dirs {
				if _, _, e := readSkill(filepath.Join(d, "aruba-sign", "SKILL.md")); e != nil {
					return e
				}
			}
			var results []skillResult
			for i, d := range dirs {
				r, e := installSkill(d, &state, force)
				if e != nil {
					// Keep the record of the copies already written.
					saveSkillState(statePath, state)
					return e
				}
				r.Target = names[i]
				results = append(results, r)
			}
			if e := saveSkillState(statePath, state); e != nil {
				return fail(1, "state", "stato delle skill non salvato")
			}
			return c.printSkillResults(results)
		}}
	f := cmd.Flags()
	f.StringSliceVar(&targets, "target", nil, "agente: `claude|codex|gemini|agents` (anche più volte)")
	f.BoolVar(&all, "all", false, "tutti gli agenti supportati")
	f.BoolVar(&project, "project", false, "nella cartella corrente invece che nella home")
	f.StringVar(&dir, "dir", "", "cartella delle skill da usare al posto di quella dell'agente")
	f.BoolVar(&print, "print", false, "scrive la skill sullo standard output")
	f.BoolVar(&force, "force", false, "sovrascrive anche una copia modificata a mano")
	cmd.AddCommand(&cobra.Command{Use: "update", Args: cobra.NoArgs, Short: "Aggiorna le copie installate e non modificate",
		Example: "  aruba-sign skill update", RunE: func(cmd *cobra.Command, args []string) error {
			results, e := updateSkills()
			if e != nil {
				return e
			}
			return c.printSkillResults(results)
		}})
	return cmd
}
