package main

import (
	"log"
	"os"
	"strconv"
	"time"

	"github.com/git-pkgs/git-pkgs/cmd"
	"github.com/spf13/cobra/doc"
)

const dirPerm = 0755

func main() {
	if err := os.MkdirAll("man", dirPerm); err != nil {
		log.Fatal(err)
	}

	epoch := os.Getenv("SOURCE_DATE_EPOCH")
	var build_date time.Time
	if epoch == "" {
		build_date = time.Now().UTC()
	} else {
		seconds, err := strconv.ParseInt(epoch, 10, 64)
		if err != nil {
			log.Fatalf("invalid SOURCE_DATE_EPOCH: %v", err)
		}
		build_date = time.Unix(seconds, 0).UTC()
	}

	header := &doc.GenManHeader{
		Title:   "GIT-PKGS",
		Section: "1",
		Date:    &build_date,
		Source:  "git-pkgs",
		Manual:  "Git Pkgs Manual",
	}

	rootCmd := cmd.NewRootCmd()
	if err := doc.GenManTree(rootCmd, header, "man"); err != nil {
		log.Fatal(err)
	}
}
