package main

import "crypto/tls"

func configs() []*tls.Config {
	return []*tls.Config{
		{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}},
		{
			CurvePreferences: []tls.CurveID{
				tls.CurveP384,
				tls.CurveP256,
			},
		},
	}
}
