//go:build !windows

package winsvc

import (
	"context"
	"fmt"
	"io"
)

func Run(_ context.Context, _ []string, _ io.Writer, errw io.Writer, _ func(context.Context, []string, io.Writer, io.Writer) int) int {
	fmt.Fprintln(errw, ErrNeedsWindows)
	return 1
}
func Execute(context.Context, []string, io.Writer, io.Writer, func(context.Context, []string, io.Writer, io.Writer) int) error {
	return ErrNeedsWindows
}
