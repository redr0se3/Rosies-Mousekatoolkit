// Command dbloot is a Go CLI for mapping loot and privilege-escalation
// paths on MySQL, MSSQL, and PostgreSQL instances reached during
// CPTS-style engagements — scoped for exam/lab use, not production
// pentests. See the feature spec for the full design; this file parses
// flags, loads the optional config file, and hands off to the
// orchestrator.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/config"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/logging"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/orchestrator"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/output"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "dbloot:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		engineFlag  = flag.String("engine", "", "database engine: mysql|mssql|postgres (required)")
		host        = flag.String("host", "", "target host (required)")
		port        = flag.Int("port", 0, "target port (defaults to the engine's standard port)")
		user        = flag.String("user", "", "database user (required)")
		pass        = flag.String("pass", "", "database password (omit to prompt, or to use a Phase 0 harvested/sprayed credential)")
		confirmFlag = flag.String("confirm-exploit", "false", "authorize state-changing actions: bare flag for all, or a comma-separated action list (e.g. xp_cmdshell,copy_from_program)")
		outPath     = flag.String("out", "findings.json", "path to write the JSON findings")
		reportPath  = flag.String("report", "", "path to write a Markdown report (optional)")
		configPath  = flag.String("config", "", "path to the optional YAML config file (loot keywords, timeouts, harvest/backup/web-root paths)")
	)
	flag.Parse()

	if *engineFlag == "" {
		flag.Usage()
		return fmt.Errorf("--engine is required")
	}
	engine, err := config.ParseEngine(*engineFlag)
	if err != nil {
		return err
	}

	if *host == "" {
		flag.Usage()
		return fmt.Errorf("--host is required")
	}
	if *user == "" {
		flag.Usage()
		return fmt.Errorf("--user is required")
	}

	fileCfg, err := config.LoadFileConfig(*configPath)
	if err != nil {
		return err
	}

	cfg := &config.RunConfig{
		Engine:     engine,
		Host:       *host,
		Port:       *port,
		User:       *user,
		Pass:       *pass,
		Confirm:    config.ParseConfirmExploit(*confirmFlag),
		OutPath:    *outPath,
		ReportPath: *reportPath,
		ConfigPath: *configPath,
		Timing:     fileCfg.ResolveTiming(),
	}
	if err := cfg.Validate(); err != nil {
		return err
	}

	log := logging.New()
	log.Infof("dbloot starting: engine=%s target=%s:%d user=%s confirm_exploit_all=%v",
		cfg.Engine, cfg.Host, cfg.Port, cfg.User, cfg.Confirm.All)
	if !cfg.Confirm.All && len(cfg.Confirm.Actions) == 0 {
		log.Infof("running in enumerate-and-report mode: no state-changing action will run (pass --confirm-exploit to change that)")
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	orch := orchestrator.New(cfg, fileCfg, log)
	results, err := orch.Run(ctx)
	if err != nil {
		return fmt.Errorf("run failed: %w", err)
	}

	if err := output.Save(cfg.OutPath, results); err != nil {
		return fmt.Errorf("saving findings: %w", err)
	}
	log.Infof("findings written to %s", cfg.OutPath)

	if cfg.ReportPath != "" {
		if err := output.WriteMarkdownReport(cfg.ReportPath, results); err != nil {
			return fmt.Errorf("writing report: %w", err)
		}
		log.Infof("report written to %s", cfg.ReportPath)
	}

	return nil
}
