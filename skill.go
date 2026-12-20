// Package arubasign holds what the binary embeds from the repository root:
// the agent skill, so the installed skill always matches the installed CLI.
package arubasign

import _ "embed"

//go:embed skills/aruba-sign/SKILL.md
var Skill []byte
