package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"

	plain "github.com/radmike78/scanner/pkg/explain"
	"github.com/radmike78/scanner/pkg/integrate"
	"github.com/radmike78/scanner/pkg/model"
)

// modelConfig reads a model connection's settings, without its credential.
func modelConfig(in integrate.Integration) model.Config {
	return model.Config{
		Name: in.Name, Provider: in.Setting("provider"), Endpoint: in.Endpoint, Model: in.Setting("model"),
		CAFile: in.Setting("ca_file"), AllowHTTP: in.Setting("allow_http") == "true", APIVersion: in.Setting("api_version"),
		Effort: in.Setting("effort"), NoFallback: in.Setting("fallback") == "off",
	}
}

// checkModelSettings refuses a model connection that could not be used
// safely, when it is added: an unknown provider, a missing model, or an
// address that would send findings across the network unencrypted.
func checkModelSettings(in integrate.Integration) error {
	if err := model.Validate(modelConfig(in)); err != nil {
		return err
	}
	for _, k := range []string{"allow_http", "send_names"} {
		if v := in.Setting(k); v != "" && v != "true" && v != "false" {
			return fmt.Errorf("%s must be true or false", k)
		}
	}
	if v := in.Setting("fallback"); v != "" && v != "on" && v != "off" {
		return errors.New("fallback must be on or off")
	}
	if v := in.Setting("max"); v != "" {
		if n, err := strconv.Atoi(v); err != nil || n < 1 || n > 500 {
			return errors.New("max must be a number from 1 to 500")
		}
	}
	return nil
}

// modelFor builds the client for a model connection, and the limits on what
// is sent that the connection sets. A model is only ever used when a command
// names one: there is no default connection.
func modelFor(st integrate.Store, name string) (model.Client, plain.EnrichOptions, error) {
	in, err := st.Get(name)
	if err != nil {
		return nil, plain.EnrichOptions{}, err
	}
	if in.Kind != integrate.KindModel {
		return nil, plain.EnrichOptions{}, fmt.Errorf("%s is a %s integration, not a model (add one with: krino integrate add model NAME ...)", in.Name, in.Kind)
	}
	if err := checkModelSettings(in); err != nil {
		return nil, plain.EnrichOptions{}, fmt.Errorf("%s: %w", in.Name, err)
	}
	cfg := modelConfig(in)
	if _, ok := in.Secrets["api_key"]; ok {
		if cfg.APIKey, err = in.Secret("api_key"); err != nil {
			return nil, plain.EnrichOptions{}, fmt.Errorf("%s: api_key: %w", in.Name, err)
		}
	}
	c, err := model.New(cfg)
	if err != nil {
		return nil, plain.EnrichOptions{}, fmt.Errorf("%s: %w", in.Name, err)
	}
	opt := plain.EnrichOptions{SendNames: in.Setting("send_names") == "true"}
	opt.Max, _ = strconv.Atoi(in.Setting("max"))
	return c, opt, nil
}

// checkModel proves a model connection works by asking it one harmless
// question. Nothing about the customer's systems is sent.
func checkModel(ctx context.Context, st integrate.Store, in integrate.Integration, w io.Writer) error {
	c, opt, err := modelFor(st, in.Name)
	if err != nil {
		return err
	}
	d := c.Describe()
	fmt.Fprintf(w, "connection  %s\nprovider    %s\nmodel       %s\nhost        %s\n", d.Name, d.Provider, d.Model, d.Host)
	started := time.Now()
	resp, err := c.Complete(ctx, model.Request{
		System:     "You are a connection test. Reply with a JSON object and nothing else.",
		User:       `Reply with exactly this JSON object: {"ok": true}`,
		Schema:     []byte(`{"type":"object","additionalProperties":false,"required":["ok"],"properties":{"ok":{"type":"boolean"}}}`),
		SchemaName: "connection_test",
	})
	if err != nil {
		return fmt.Errorf("the model did not answer the test question: %w", err)
	}
	fmt.Fprintf(w, "answered    yes, in %s, as %s\n", time.Since(started).Round(time.Millisecond), resp.Model)
	names := "replaced with neutral labels"
	if opt.SendNames {
		names = "sent as they are (send_names=true)"
	}
	max := opt.Max
	if max == 0 {
		max = 20
	}
	fmt.Fprintf(w, "\nUse it with:\n  krino assess IMAGE --model %s --chat            ask it questions in the report; nothing is sent until you ask\n  krino assess IMAGE --model %s --model-explain   save its explanation of the %d most urgent in the report\nImage and workload names are %s.\nSee what would be sent first: add --model-preview\n", in.Name, in.Name, max, names)
	return nil
}
