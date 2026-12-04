package main

import "crypto/tls"

func configs() []*tls.Config {
	return []*tls.Config{
		{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.X25519, tls.CurveP256}},
		{
			CurvePreferences: []tls.CurveID{
				tls.X25519MLKEM768,
				tls.SecP256r1MLKEM768,
				tls.SecP384r1MLKEM1024,
				tls.CurveP384,
				tls.CurveP256,
			},
		},
	}
}
