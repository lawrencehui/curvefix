package main

import "crypto/tls"

var a = &tls.Config{
	MinVersion:       tls.VersionTLS12,
	CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP521, tls.CurveP384, tls.CurveP256},
}

var b = &tls.Config{
	CurvePreferences: []tls.CurveID{
		tls.X25519MLKEM768,
		tls.CurveP256,
		tls.CurveP384,
	},
}

var c = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
