package main

import (
	"aruba-sign/internal/app"
	"os"
)

func main() {
	os.Exit(app.Main(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
