//go:build !linux

package main

import "errors"

func launch(args []string) error {
	if _, err := parseLaunch(args); err != nil {
		return err
	}
	return errors.New("launch runs only on Linux")
}
