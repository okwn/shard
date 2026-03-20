package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra/v2"

	"github.com/shardhq/shard-mvp/cli/internal/cli"
)

func main() {
	root := cli.NewRootCommand()
	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}
