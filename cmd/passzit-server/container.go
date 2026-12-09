package main

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/max-zit/passzit/internal/helper"
)

// The server in the container image (the image sets PASSZIT_CONTAINER): it
// is updated by pulling a new image, not by the root helper; the console
// says so instead of offering Install. PASSZIT_CONTAINER=truenas (the
// TrueNAS app) is updated in TrueNAS instead.

func inContainer() bool { return os.Getenv("PASSZIT_CONTAINER") != "" }

func onTrueNAS() bool { return os.Getenv("PASSZIT_CONTAINER") == "truenas" }

// checkHealth is the container's HEALTHCHECK (the image has no shell or curl):
// the console of this data directory answers its sign-in page.
func checkHealth(dataDir string) error {
	info, err := helper.ReadServerInfo(dataDir)
	if err != nil {
		return errors.New("the server has not started yet")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return helper.ProbeConsole(ctx, dataDir, info)
}
