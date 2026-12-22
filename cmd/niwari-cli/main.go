package main

import (
	"os"

	"github.com/mijime-slops/niwari/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:]))
}
