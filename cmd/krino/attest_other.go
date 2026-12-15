//go:build !linux

package main

import "errors"

func attestImages([]string) error { return errors.New("offline image attestation requires Linux") }

func assureImages([]string) error { return errors.New("independent image comparison requires Linux") }
