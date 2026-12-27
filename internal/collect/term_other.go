//go:build !darwin && !linux && !windows

package collect

import (
	"errors"
	"os"
	"time"
)

// IsTerminal: on other systems the collector never decorates.
func IsTerminal(*os.File) bool { return false }

func enableVTOutput(*os.File) (func(), bool) { return func() {}, false }

func termWidth(*os.File) int { return 0 }

func termHeight(*os.File) int { return 0 }

func makeRaw(*os.File) (func(), error) { return func() {}, errors.New("raw mode unsupported") }

func waitReadable(*os.File, time.Duration) bool { return true }

func waitEscReadable(*os.File, time.Duration) bool { return false }
