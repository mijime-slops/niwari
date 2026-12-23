package main

import (
	"os"

	"github.com/mijime-slops/niwari/internal/modelsync"
)

func main() {
	os.Exit(modelsync.Run(os.Args[1:], modelsync.Options{}))
}
