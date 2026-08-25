package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/example/pqcscan/internal/app"
	"github.com/example/pqcscan/internal/enrollment"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, output, errorOutput io.Writer) error {
	if len(args) == 1 && args[0] == "version" {
		fmt.Fprintln(output, app.Version)
		return nil
	}
	if len(args) > 0 && args[0] == "project-broker-trust" {
		return runBrokerTrustProjector(ctx, args[1:], output, errorOutput)
	}
	if len(args) == 0 || args[0] != "run" {
		return errors.New("usage: pqcscan-enrollment-projector run --plan FILE --output FILE [--interval-seconds N] | pqcscan-enrollment-projector project-broker-trust --plan FILE [--interval-seconds N] | pqcscan-enrollment-projector version")
	}
	flags := flag.NewFlagSet("run", flag.ContinueOnError)
	flags.SetOutput(errorOutput)
	planPath := flags.String("plan", "", "operator-governed enrollment plan")
	outputPath := flags.String("output", "", "atomic control-plane registry output")
	intervalSeconds := flags.Int("interval-seconds", 30, "reload interval from 1 to 3600 seconds")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || strings.TrimSpace(*planPath) == "" ||
		strings.TrimSpace(*outputPath) == "" || *intervalSeconds < 1 || *intervalSeconds > 3600 {
		return errors.New("enrollment projector requires plan, output, and a bounded interval")
	}
	interval := time.Duration(*intervalSeconds) * time.Second
	for {
		if err := project(ctx, *planPath, *outputPath); err != nil {
			return err
		}
		fmt.Fprintln(output, "enrollment registry synchronized")
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return nil
		case <-timer.C:
		}
	}
}

func runBrokerTrustProjector(ctx context.Context, args []string, output, errorOutput io.Writer) error {
	flags := flag.NewFlagSet("project-broker-trust", flag.ContinueOnError)
	flags.SetOutput(errorOutput)
	planPath := flags.String("plan", "", "operator-governed broker public-trust projection plan")
	intervalSeconds := flags.Int("interval-seconds", 30, "reload interval from 1 to 3600 seconds")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || strings.TrimSpace(*planPath) == "" ||
		*intervalSeconds < 1 || *intervalSeconds > 3600 {
		return errors.New("broker trust projector requires a plan and bounded interval")
	}
	plan, err := enrollment.LoadTrustProjectionPlan(ctx, *planPath)
	if err != nil {
		return err
	}
	projector, err := enrollment.NewTrustProjector(plan, time.Now)
	if err != nil {
		return err
	}
	interval := time.Duration(*intervalSeconds) * time.Second
	for {
		err := projector.Project(ctx)
		if err != nil {
			if enrollment.IsTerminalTrustProjectionError(err) || !projector.CanRetainLastKnownGood() {
				_ = projector.Withdraw()
				return errors.New("broker trust projection failed closed")
			}
			fmt.Fprintln(output, "broker trust refresh deferred")
		} else {
			fmt.Fprintln(output, "broker trust synchronized")
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return nil
		case <-timer.C:
		}
	}
}

func project(ctx context.Context, planPath, outputPath string) error {
	plan, err := enrollment.LoadPlan(ctx, planPath)
	if err != nil {
		return err
	}
	body, err := enrollment.Render(ctx, plan, time.Now())
	if err != nil {
		return err
	}
	return enrollment.Publish(outputPath, body)
}
