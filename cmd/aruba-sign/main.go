package main

import (
	"os"

	arubasign "aruba-sign"
	"aruba-sign/internal/app"
)

func main() {
	app.SkillFile = arubasign.Skill
	os.Exit(app.Main(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
