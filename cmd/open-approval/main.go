// Command open-approval runs the open-approval service and its tools.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/homelab-0/open-approval/internal/app"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := app.Run(ctx, os.Args[1:], os.Getenv, os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
