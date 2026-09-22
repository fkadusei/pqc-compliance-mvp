// pqcscan-quality measures only the embedded synthetic corpus. It accepts no
// target, credentials, network endpoint, custom source or approval authority.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"time"

	"github.com/example/pqcscan/internal/app"
	"github.com/example/pqcscan/internal/scanquality"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "quality measurement failed")
		os.Exit(1)
	}
}
func run(ctx context.Context, args []string, w io.Writer) error {
	if len(args) != 0 {
		return fmt.Errorf("usage: pqcscan-quality")
	}
	bounded, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	r, err := scanquality.Run(bounded, app.Version)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(r)
}
