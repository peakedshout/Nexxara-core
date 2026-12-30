package command

import (
	"context"
	"errors"
	"io"

	"github.com/peakedshout/Nexxara-core/pkg/network/nxcmd"
)

// Serve starts the command server bound to a local SDK runtime.
func Serve(ctx context.Context, fp string) (err error) {
	if fp == "" {
		return errors.New("fp is nil")
	}
	cmd, err := Init(ctx, fp)
	if err != nil {
		return err
	}
	defer func() { _ = cmd.Close() }()
	err = cmd.AsyncServe()
	if err != nil {
		return err
	}
	return cmd.SDKServe()
}

// Client constructs a short-lived command client.
func Client(ctx context.Context) (*nxcmd.Client, error) {
	cmd, err := Init(ctx, "")
	if err != nil {
		return nil, err
	}
	return cmd.Client(), nil
}

// Call invokes a command endpoint and returns the response stream.
func Call(ctx context.Context, name string, data any) (io.ReadCloser, error) {
	cmd, err := Init(ctx, "")
	if err != nil {
		return nil, err
	}
	defer func() { _ = cmd.Close() }()
	return cmd.Call(ctx, name, data)
}

// CallBytes invokes a command endpoint and returns the raw response bytes.
func CallBytes(ctx context.Context, name string, data any) ([]byte, error) {
	cmd, err := Init(ctx, "")
	if err != nil {
		return nil, err
	}
	defer func() { _ = cmd.Close() }()
	return cmd.CallBytes(ctx, name, data)
}

// CallAny invokes a command endpoint and unmarshals the response into out.
func CallAny(ctx context.Context, name string, data any, out any) error {
	cmd, err := Init(ctx, "")
	if err != nil {
		return err
	}
	defer func() { _ = cmd.Close() }()
	return cmd.CallAny(ctx, name, data, out)
}
