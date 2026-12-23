package main

import (
	"os"

	"github.com/mijime-slops/niwari/internal/imageupdate"
)

func main() {
	os.Exit(imageupdate.Run(os.Args[1:], imageupdate.Options{}))
}
