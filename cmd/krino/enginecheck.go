package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/radmike78/scanner/internal/enginecheck"
)

func engineCheck(w, events io.Writer, args []string) error {
	var o enginecheck.Options
	fs := flag.NewFlagSet("engine-check", flag.ContinueOnError)
	fs.SetOutput(events)
	fs.StringVar(&o.Dir, "tools-dir", "/opt/krino/tools", "absolute directory of operator-installed executable pins")
	fs.IntVar(&o.Parallel, "parallel", 2, "maximum simultaneous version checks (1-4)")
	fs.IntVar(&o.MemoryMiB, "memory-mib", 5120, "admission budget including verified images and child address space")
	fs.IntVar(&o.ScratchMiB, "scratch-mib", 2, "aggregate temporary filesystem budget in MiB")
	fs.IntVar(&o.CPUSeconds, "cpu-seconds", 5, "per-process CPU time ceiling in seconds")
	fs.DurationVar(&o.Timeout, "timeout", 10*time.Second, "per-tool wall deadline")
	fs.IntVar(&o.Rounds, "rounds", 1, "repeat checks with retained verified bytes (1-20)")
	progress := fs.Bool("progress", false, "emit JSON state changes to stderr")
	if err := fs.Parse(args); err == flag.ErrHelp {
		return nil
	} else if err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("engine-check accepts no targets or commands")
	}
	if *progress {
		log := json.NewEncoder(events)
		o.Progress = func(r enginecheck.Result) { _ = log.Encode(r) }
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	s, err := enginecheck.Run(ctx, o, version)
	if len(s.Results) > 0 {
		if e := json.NewEncoder(w).Encode(s); e != nil {
			return e
		}
	}
	return err
}
