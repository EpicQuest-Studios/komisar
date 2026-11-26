// komisarctl is the operator CLI and interactive terminal UI for Komisar.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/EpicQuest-Studios/komisar/apps/cli/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(cli.Run(ctx, os.Args[1:], nil))
}
