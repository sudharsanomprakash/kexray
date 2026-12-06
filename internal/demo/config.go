package demo

import (
	"time"

	"github.com/sudharsanomprakash/kexray/internal/flow"
)

func flowConfig() flow.Config { return flow.Config{IdleTimeout: time.Minute} }
